# main.py
"""VulnSniper-AI 主入口调度脚本
负责组织工作区、调用静态分析、并行 AI 研判、持久化以及报告生成。
"""

import argparse
import hashlib
import json
import os
import re
import sys
import time
from collections import deque
from pathlib import Path
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait

from workspace import create_workspace
from analyzer import build_database, run_queries, select_query_manifest
from trailmark_analyzer import (
    TrailmarkUnavailableError,
    build_trailmark_graph,
    run_trailmark_queries,
    trailmark_query_plan,
)
from jev_screener import JevUnavailableError, jev_configured, screen_findings_with_jev
from config import (
    AGENT_ANALYZE_PROCESS_TIMEOUT_SECONDS,
    AGENT_PER_FINDING_TIMEOUT_SECONDS,
    AGENT_WORKER_COUNT,
)
from dashboard.quality_keep import decide_keep
from database import (
    fetch_all,
    fetch_all_api_endpoints,
    fetch_all_dependencies,
    fetch_all_dependency_advisories,
    init_db,
    insert_api_endpoint,
    insert_dependency,
    insert_dependency_advisory,
    insert_vulnerability,
)
from agent import TriageAgent, analyze_finding_with_timeout, close_finding_statically
from repro_note import compose_reproduction_note, extract_repro_fields, has_transport_noise
from alerter import (
    configure_feishu_alert_logging,
    send_feishu_alert,
    wait_for_pending_feishu_alerts,
)
from reporter import generate_report
from metrics import generate_metrics
from source_profile import classify_finding_path, evaluate_source_tree
from library_js import library_reason_for_finding, stage_first_party_tree
from artifact import attach_artifact, build_embed_graph, cluster_by_artifact
from fact_pack import (
    attach_fact_pack,
    fact_pack_json,
    is_qualification_alertable,
    issue_label,
    qualification_json,
    qualification_pre_ai_reason,
)
from verifier import (
    build_verification_fields,
    is_client_finding,
    is_alertable_verification_status,
    skipped_client_verification,
    verify_client_result,
)
from api_inventory import (
    scan_api_inventory,
    write_api_inventory,
    write_api_request_templates,
    write_api_test_input,
)
from dependency_inventory import scan_dependency_inventory, write_dependency_inventory
from dependency_advisories import (
    match_dependency_advisories,
    match_osv_advisories,
    write_dependency_advisory_matches,
    write_osv_advisory_matches,
)
from source_mirror import build_source_mirror

def should_run_jev(analyzer_engine: str) -> bool:
    """Jev is for Trailmark slices. CodeQL queries already name the issue class."""
    return str(analyzer_engine or "").strip().lower() == "trailmark"


def _funnel_dump_enabled() -> bool:
    return os.environ.get("VULNSNIPER_DUMP_FUNNEL", "").strip().lower() in {"1", "true", "yes"}


def _compact_funnel_finding(finding: dict, extra: dict | None = None) -> dict:
    screen = finding.get("jev_screen") if isinstance(finding.get("jev_screen"), dict) else {}
    row = {
        "rule_id": finding.get("rule_id"),
        "file_path": finding.get("relative_file_path") or finding.get("file_path"),
        "start_line": finding.get("start_line"),
        "message": str(finding.get("message") or "")[:240],
        "pre_ai_ignored_reason": finding.get("pre_ai_ignored_reason"),
        "jev_passed": finding.get("jev_passed"),
        "jev_fact_override": finding.get("jev_fact_override"),
        "jev_family": screen.get("family"),
        "vuln_exists": screen.get("vuln_exists"),
        "p_gate": screen.get("p_gate"),
        "source": screen.get("source"),
        "sink": screen.get("sink"),
        "reach": screen.get("reach"),
        "filter_present": screen.get("filter_present"),
        "bypassable": screen.get("bypassable"),
    }
    if extra:
        row.update(extra)
    return row


def write_funnel_stage(workspace_path: Path, stage: str, findings: list, extra: dict | None = None) -> None:
    if not _funnel_dump_enabled():
        return
    funnel_dir = workspace_path / "funnel"
    funnel_dir.mkdir(parents=True, exist_ok=True)
    payload = {
        "stage": stage,
        "count": len(findings or []),
        "findings": [_compact_funnel_finding(item) for item in findings or []],
    }
    if extra:
        payload["extra"] = extra
    (funnel_dir / f"{stage}.json").write_text(
        json.dumps(payload, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )


def append_funnel_ai_record(workspace_path: Path, record: dict) -> None:
    if not _funnel_dump_enabled():
        return
    funnel_dir = workspace_path / "funnel"
    funnel_dir.mkdir(parents=True, exist_ok=True)
    with (funnel_dir / "05_ai.jsonl").open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(record, ensure_ascii=False) + "\n")


_CONCLUSION_LOG_KEYS = (
    "entry_url",
    "input_source",
    "output_sink",
    "root_cause",
    "trigger_path",
)


def _clip_log(value, limit: int = 160) -> str:
    text = re.sub(r"\s+", " ", str(value or "")).strip()
    if not text:
        return "-"
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _llm_refusal_group_key(finding: dict) -> str:
    """Same rule + file share one grok 403 budget. Different rules on the same file still run."""
    rule = str(finding.get("rule_id") or "").strip()
    rel = str(finding.get("relative_file_path") or finding.get("file_path") or "").strip()
    if rule and rel:
        return f"{rule}|{rel}"
    return str(finding.get("cluster_key") or "")


def persist_ai_conclusion(
    workspace_path: Path,
    finding: dict,
    record: dict,
    *,
    keep_record: bool,
    keep_reason: str,
) -> dict:
    """Always keep 入口/输入/输出/根因/触发 on disk, including grok 403 fallbacks that are not kept."""
    repro = extract_repro_fields(finding, record)
    for key in _CONCLUSION_LOG_KEYS:
        current = str(record.get(key) or "").strip()
        if not current or has_transport_noise(current):
            record[key] = repro.get(key) or ""
    if not str(record.get("poc") or "").startswith("【入口】"):
        record["poc"] = compose_reproduction_note(finding, record)
    row = {
        "rule_id": finding.get("rule_id"),
        "file_path": record.get("file_path") or finding.get("relative_file_path") or finding.get("file_path"),
        "start_line": finding.get("start_line"),
        "analysis_status": record.get("analysis_status"),
        "vuln_type": record.get("vuln_type"),
        "severity": record.get("severity"),
        "exploitable": record.get("exploitable"),
        "verification_status": record.get("verification_status"),
        "confidence_score": record.get("confidence_score"),
        "keep": keep_record,
        "keep_reason": keep_reason,
        "entry_url": record.get("entry_url") or repro.get("entry_url") or "",
        "input_source": record.get("input_source") or repro.get("input_source") or "",
        "output_sink": record.get("output_sink") or repro.get("output_sink") or "",
        "root_cause": record.get("root_cause") or repro.get("root_cause") or "",
        "trigger_path": record.get("trigger_path") or repro.get("trigger_path") or "",
        "poc": str(record.get("poc") or "")[:2000],
        "reasoning_chain": str(record.get("reasoning_chain") or "")[:800],
    }
    path = workspace_path / "ai_conclusion.jsonl"
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(row, ensure_ascii=False) + "\n")
    print(
        "[Info] AI 结论: "
        f"keep={keep_record} reason={keep_reason} status={row['analysis_status']} "
        f"type={row['vuln_type']} sev={row['severity']} "
        f"入口={_clip_log(row['entry_url'])} "
        f"输入={_clip_log(row['input_source'])} "
        f"输出={_clip_log(row['output_sink'])} "
        f"根因={_clip_log(row['root_cause'])}",
        flush=True,
    )
    return repro


LOW_SIGNAL_TOKENS = {
    "a",
    "an",
    "and",
    "assignment",
    "credential",
    "credentials",
    "detected",
    "exposure",
    "false",
    "finding",
    "hardcoded",
    "issue",
    "likely",
    "maybe",
    "of",
    "or",
    "positive",
    "potential",
    "secret",
    "suspicious",
    "the",
    "token",
    "unconfirmed",
}


def should_ignore_finding(finding: dict, *, ignore_review_boundary: bool = False) -> bool:
    return ignore_reason(finding, ignore_review_boundary=ignore_review_boundary) is not None


def ignore_reason(finding: dict, *, ignore_review_boundary: bool = False) -> str | None:
    file_path = str(finding.get("file_path", "") or "")
    boundary = finding.get("_path_boundary") or classify_finding_path(file_path)
    finding["_path_boundary"] = boundary
    normalized = file_path.replace("\\", "/").lower()

    combined = " ".join([str(finding.get("rule_id", "")), str(finding.get("message", ""))]).lower()
    if any(keyword in combined for keyword in ("command", "code injection", "sql injection", "ssrf", "deserialization", "zip slip")):
        return None
    try:
        sec = finding.get("rule_security_severity")
        if sec is not None and float(sec) >= 8.0:
            return None
    except Exception:
        pass
    if boundary.get("boundary_decision") == "pre_ignore":
        return str(boundary.get("boundary_reason", "") or normalized or "pre_ignore")
    if ignore_review_boundary and boundary.get("boundary_decision") == "review_boundary":
        category = str(boundary.get("path_category", "") or "review_boundary")
        reason = str(boundary.get("boundary_reason", "") or "")
        return f"review_boundary:{category}:{reason}" if reason else f"review_boundary:{category}"
    return None


def normalize_text(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", value.lower()).strip()


def normalize_snippet(snippet: str) -> str:
    """移除行号与低价值空白，生成稳定代码片段指纹。"""
    lines = []
    for raw_line in snippet.splitlines():
        normalized_line = re.sub(r"^\s*\d+\s*:\s*", "", raw_line.rstrip())
        normalized_line = re.sub(r"\s+", " ", normalized_line).strip()
        if normalized_line:
            lines.append(normalized_line)
    return "\n".join(lines[:20])


def infer_issue_family(finding: dict) -> str:
    """提炼漏洞家族，用于通用去重，不依赖特定项目。"""
    rule_id = str(finding.get("rule_id", "") or "").lower()
    dom_xss_rule_ids = {
        "js/xss",
        "js/xss-through-dom",
        "js/stored-xss",
        "js/reflected-xss",
        "js/html-constructed-from-input",
        "js/xss-through-exception",
        "js/angular-unsafe-trust-bypass",
        "js/react-unsafe-html",
        "js/vue-unsafe-html",
        "js/html-fragment-parsing-from-input",
        "js/unsafe-jquery-plugin",
        "js/postmessage-to-dom-xss",
    }
    if rule_id in dom_xss_rule_ids:
        return "dom_xss"

    combined = " ".join(
        [
            rule_id,
            str(finding.get("message", "")),
        ]
    ).lower()

    family_patterns = (
        ("hardcoded_secret", ("hardcoded", "secret")),
        ("hardcoded_credential", ("hardcoded", "credential")),
        ("path_injection", ("path", "injection")),
        ("path_traversal", ("path", "traversal")),
        ("sql_injection", ("sql", "injection")),
        ("command_injection", ("command", "injection")),
        ("code_injection", ("code", "injection")),
        ("dynamic_import_injection", ("dynamic", "import")),
        ("request_forgery", ("request", "forgery")),
        ("ssrf", ("ssrf",)),
        ("prototype_pollution", ("prototype", "pollution")),
        ("unsafe_deserialization", ("deserialization",)),
        ("zip_slip", ("zip", "slip")),
        ("env_injection", ("env", "injection")),
    )
    for family, keywords in family_patterns:
        if all(keyword in combined for keyword in keywords):
            return family

    tokens = [
        token
        for token in normalize_text(combined).split()
        if token and token not in LOW_SIGNAL_TOKENS
    ]
    if tokens:
        return "_".join(tokens[:3])
    return "unknown"


def overlaps_or_is_near(first: dict, second: dict, tolerance: int = 0) -> bool:
    first_start = int(first.get("start_line", 0) or 0)
    first_end = int(first.get("end_line", first_start) or first_start)
    second_start = int(second.get("start_line", 0) or 0)
    second_end = int(second.get("end_line", second_start) or second_start)
    return not (first_end + tolerance < second_start or second_end + tolerance < first_start)


def deduplicate_findings(findings: list[dict]) -> tuple[list[dict], int, list[dict]]:
    """在进入 AI 前做通用去重，避免相同/近似结果重复研判。"""
    exact_groups: dict[tuple, dict] = {}
    exact_deduped: list[dict] = []
    exact_removed = 0
    grouped_summaries: list[dict] = []

    for finding in findings:
        exact_key = (
            finding.get("relative_file_path", finding.get("file_path", "")),
            finding.get("rule_id", ""),
            int(finding.get("start_line", 0) or 0),
            int(finding.get("end_line", 0) or 0),
            normalize_text(str(finding.get("message", ""))),
        )
        group = exact_groups.get(exact_key)
        if group is None:
            exact_groups[exact_key] = {"rep": finding, "count": 1}
            exact_deduped.append(finding)
        else:
            group["count"] += 1
            exact_removed += 1

    for exact_key, group in exact_groups.items():
        count = int(group["count"])
        if count <= 1:
            continue
        rep = group["rep"]
        key_hash = hashlib.sha1(repr(exact_key).encode("utf-8", errors="ignore")).hexdigest()[:12]
        grouped_summaries.append({
            "analysis_status": "dedup_grouped",
            "dedup_group_key": f"exact:{key_hash}",
            "dedup_count": count,
            "finding": rep,
        })

    family_groups: dict[tuple[str, str], list[dict]] = {}
    deduped: list[dict] = []
    family_removed = 0
    family_meta: dict[tuple[str, str, str], dict] = {}

    for finding in exact_deduped:
        snippet_signature = normalize_snippet(str(finding.get("code_snippet", "")))
        family = infer_issue_family(finding)
        finding["issue_family"] = family
        group_key = (
            finding.get("relative_file_path", finding.get("file_path", "")),
            family,
            snippet_signature,
        )
        group = family_groups.setdefault(group_key, [])
        if snippet_signature and group:
            family_removed += 1
            meta = family_meta.get(group_key)
            if meta is None:
                family_meta[group_key] = {"rep": group[0], "count": 2}
            else:
                meta["count"] += 1
            continue
        if not snippet_signature and any(overlaps_or_is_near(existing, finding) for existing in group):
            family_removed += 1
            meta = family_meta.get(group_key)
            if meta is None:
                family_meta[group_key] = {"rep": group[0], "count": 2}
            else:
                meta["count"] += 1
            continue
        group.append(finding)
        deduped.append(finding)

    for key, meta in family_meta.items():
        count = int(meta["count"])
        rep = meta["rep"]
        key_hash = hashlib.sha1(repr(key).encode("utf-8", errors="ignore")).hexdigest()[:12]
        grouped_summaries.append({
            "analysis_status": "dedup_grouped",
            "dedup_group_key": f"family:{key_hash}",
            "dedup_count": count,
            "finding": rep,
        })

    return deduped, exact_removed + family_removed, grouped_summaries


def derive_analysis_status(result: dict) -> str:
    reasoning = str(result.get("reasoning_chain", "") or "")
    lower = reasoning.lower()
    try:
        confidence = int(result.get("confidence_score", 0) or 0)
    except Exception:
        confidence = 0
    if "[ai不可用]" in lower:
        return "ai_unavailable"
    if "json 解析错误" in reasoning or "格式不符合" in reasoning:
        return "format_error"
    if "执行超时" in reasoning or "超时" in reasoning:
        return "timeout"
    if "toolerror" in lower or "tool error" in lower:
        return "tool_error"
    if "不在源码根目录范围内" in reasoning:
        return "tool_error"
    uncertainty_terms = (
        "超出最大轮次",
        "证据不足",
        "链路不完整",
        "上下文不足",
        "无法确认",
        "待复核",
        "无法完成取证",
        "未能完成研判",
        "模型未能完成",
        "不作为已验证漏洞",
        "缺少充分工具取证",
    )
    if any(term in reasoning for term in uncertainty_terms):
        if confidence >= 70:
            return "ok"
        return "evidence_insufficient"
    if "分析流程异常" in reasoning:
        return "tool_error"
    return "ok"


def enrich_finding_boundary(finding: dict) -> dict:
    boundary = classify_finding_path(str(finding.get("relative_file_path", finding.get("file_path", "")) or ""))
    finding["_path_boundary"] = boundary
    finding.update(boundary)
    return finding


def attach_scan_profile(finding: dict, scan_profile: dict) -> dict:
    finding["input_kind"] = scan_profile.get("input_kind")
    finding["input_tier"] = scan_profile.get("input_tier")
    finding["recovery_status"] = scan_profile.get("recovery_status")
    finding["recovery_score"] = scan_profile.get("recovery_score")
    finding["recommended_scan_mode"] = scan_profile.get("recommended_scan_mode")
    finding["query_profile_recommendation"] = scan_profile.get("query_profile_recommendation")
    finding["scan_profile_notes"] = list(scan_profile.get("notes") or [])
    finding["evidence_requirements"] = list(scan_profile.get("evidence_requirements") or [])
    finding["default_risk_explanation"] = str(scan_profile.get("default_risk_explanation") or "")
    finding["unresolved_import_count"] = scan_profile.get("unresolved_import_count")
    return finding


def parse_args():
    parser = argparse.ArgumentParser(description="VulnSniper-AI 主入口")
    parser.add_argument("source_dir", type=str, help="待分析的源码根目录")
    mode_group = parser.add_mutually_exclusive_group(required=True)
    mode_group.add_argument(
        "--client",
        action="store_true",
        help="仅执行客户端相关 CodeQL 查询",
    )
    mode_group.add_argument(
        "--server",
        action="store_true",
        help="仅执行服务端相关 CodeQL 查询",
    )
    mode_group.add_argument(
        "--all",
        action="store_true",
        help="同时执行客户端+服务端 CodeQL 查询",
    )
    parser.add_argument(
        "--respect-query-profile",
        action="store_true",
        help="按输入画像启用推荐的查询清单；默认仅记录推荐，不改变现有查询行为",
    )
    parser.add_argument(
        "--respect-scan-mode",
        action="store_true",
        help="按输入画像启用扫描模式降级策略（例如 candidate_only 时跳过 CodeQL/AI）；默认不改变现有行为",
    )
    parser.add_argument(
        "--fetch-osv",
        action="store_true",
        help="可选：查询 OSV 在线漏洞数据源（依赖需具备明确版本）；默认关闭避免引入网络依赖",
    )
    parser.add_argument(
        "--engine",
        choices=("codeql", "trailmark"),
        default="codeql",
        help="静态分析引擎：codeql（默认，现有流水线）或 trailmark（调用图切片，不跑 CodeQL）",
    )
    return parser.parse_args()


def main():
    args = parse_args()
    source_path = Path(args.source_dir).resolve()
    query_mode = "client" if args.client else "server" if args.server else "all"
    respect_query_profile = bool(args.respect_query_profile)
    respect_scan_mode = bool(args.respect_scan_mode)
    fetch_osv = bool(args.fetch_osv)
    analyzer_engine = str(args.engine or "codeql")
    project_name = source_path.name
    if not source_path.is_dir():
        print(f"[Error] 源码目录不存在: {source_path}")
        sys.exit(1)

    # 1. 创建工作区
    workspace_path = create_workspace(project_name)
    print(f"[Info] 工作区已创建: {workspace_path}")
    configure_feishu_alert_logging(workspace_path / "feishu_alerts.jsonl")
    scan_profile = evaluate_source_tree(source_path)
    print(
        "[Info] 输入画像: "
        f"kind={scan_profile['input_kind']}, "
        f"tier={scan_profile['input_tier']}, "
        f"recovery={scan_profile['recovery_status']}, "
        f"score={scan_profile['recovery_score']}, "
        f"mode={scan_profile['recommended_scan_mode']}, "
        f"query_profile={scan_profile['query_profile_recommendation']}, "
        f"js_like={scan_profile['js_like_files']}, "
        f"minified={scan_profile['minified_files']}, "
        f"unresolved_imports={scan_profile['unresolved_import_count']}"
    )
    if scan_profile.get("notes"):
        print("[Info] 输入限制: " + "；".join(str(note) for note in scan_profile["notes"]))

    if respect_scan_mode and scan_profile.get("recommended_scan_mode") == "candidate_only":
        print("[Info] scan_mode=candidate_only: 跳过 CodeQL/AI，仅输出资产情报与边界说明")
        source_profile_path = workspace_path / "source_profile.json"
        source_profile_path.write_text(
            json.dumps(scan_profile, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        db_file = workspace_path / "vuln_results.db"
        init_db(db_file)
        print(f"[Info] SQLite 数据库已初始化: {db_file}")
        findings_all = []
        query_plan = {}
        api_inventory_summary = None
        try:
            api_inventory = scan_api_inventory(source_path)
            api_inventory_json = workspace_path / "api_inventory.json"
            api_inventory_md = workspace_path / "API_Inventory.md"
            write_api_inventory(api_inventory_json, api_inventory_md, api_inventory)
            api_templates_json = workspace_path / "api_request_templates.json"
            api_templates_md = workspace_path / "API_Request_Templates.md"
            templates_payload = write_api_request_templates(api_templates_json, api_templates_md, api_inventory)
            api_test_input_json = workspace_path / "api_test_input.json"
            write_api_test_input(api_test_input_json, api_inventory, templates_payload)
            api_inventory_summary = {
                "endpoint_count": api_inventory.get("endpoint_count", 0),
                "scanned_files": api_inventory.get("scanned_files", 0),
                "json_path": str(api_inventory_json),
                "markdown_path": str(api_inventory_md),
                "templates_count": templates_payload.get("template_count", 0),
                "templates_json_path": str(api_templates_json),
                "templates_markdown_path": str(api_templates_md),
                "test_input_json_path": str(api_test_input_json),
            }
            print(
                "[Info] API 资产提取完成: "
                f"files={api_inventory.get('scanned_files', 0)}, "
                f"endpoints={api_inventory.get('endpoint_count', 0)}"
            )
            for entry in api_inventory.get("entries") or []:
                insert_api_endpoint(
                    {
                        "project": project_name,
                        "method": entry.get("method"),
                        "url": entry.get("url"),
                        "base_url": entry.get("base_url"),
                        "path": entry.get("path"),
                        "resolution": entry.get("resolution"),
                        "auth_signals": json.dumps(entry.get("auth_signals") or [], ensure_ascii=False),
                        "query_params": json.dumps(entry.get("query_params") or [], ensure_ascii=False),
                        "body_fields": json.dumps(entry.get("body_fields") or [], ensure_ascii=False),
                        "param_sources": json.dumps(entry.get("param_sources") or {}, ensure_ascii=False),
                        "response_field_signals": json.dumps(entry.get("response_field_signals") or [], ensure_ascii=False),
                        "test_hints": json.dumps(entry.get("test_hints") or {}, ensure_ascii=False),
                        "source_kinds": json.dumps(entry.get("source_kinds") or [], ensure_ascii=False),
                        "sources": json.dumps(entry.get("source_files") or [], ensure_ascii=False),
                    }
                )
        except Exception as e:
            print(f"[Warning] API 资产提取失败: {e}")
        dependency_inventory_summary = None
        try:
            dependency_inventory = scan_dependency_inventory(source_path)
            dependency_inventory_json = workspace_path / "dependency_inventory.json"
            dependency_inventory_md = workspace_path / "Dependency_Inventory.md"
            write_dependency_inventory(dependency_inventory_json, dependency_inventory_md, dependency_inventory)
            dependency_inventory_summary = {
                "dependency_count": dependency_inventory.get("dependency_count", 0),
                "package_json_files": dependency_inventory.get("package_json_files", 0),
                "lockfile_count": dependency_inventory.get("package_lock_files", 0)
                + dependency_inventory.get("yarn_lock_files", 0)
                + dependency_inventory.get("pnpm_lock_files", 0),
                "json_path": str(dependency_inventory_json),
                "markdown_path": str(dependency_inventory_md),
            }
            print(
                "[Info] 依赖识别完成: "
                f"dependencies={dependency_inventory.get('dependency_count', 0)}, "
                f"package_json={dependency_inventory.get('package_json_files', 0)}, "
                f"lockfiles={dependency_inventory.get('package_lock_files', 0) + dependency_inventory.get('yarn_lock_files', 0) + dependency_inventory.get('pnpm_lock_files', 0)}"
            )
            for entry in dependency_inventory.get("entries") or []:
                insert_dependency(
                    {
                        "project": project_name,
                        "package_name": entry.get("package_name"),
                        "package_version": entry.get("package_version"),
                        "version_confidence": entry.get("version_confidence"),
                        "is_runtime_dependency": entry.get("is_runtime_dependency"),
                        "detection_sources": json.dumps(entry.get("detection_sources") or [], ensure_ascii=False),
                        "evidence": json.dumps(entry.get("evidence") or [], ensure_ascii=False),
                        "usage_count": entry.get("usage_count"),
                        "usage_evidence": json.dumps(entry.get("usage_evidence") or [], ensure_ascii=False),
                    }
                )
            try:
                advisory_matches = match_dependency_advisories(dependency_inventory)
                advisory_json = workspace_path / "dependency_advisory_matches.json"
                advisory_md = workspace_path / "Dependency_Advisory_Matches.md"
                write_dependency_advisory_matches(advisory_json, advisory_md, advisory_matches)
                dependency_inventory_summary["advisory_match_count"] = advisory_matches.get("match_count", 0)
                dependency_inventory_summary["advisory_loaded"] = advisory_matches.get("advisory_source_loaded", False)
                dependency_inventory_summary["advisory_json_path"] = str(advisory_json)
                dependency_inventory_summary["advisory_markdown_path"] = str(advisory_md)
                dependency_inventory_summary["advisory_reason"] = advisory_matches.get("advisory_source_reason", "")
                print(
                    "[Info] advisory 匹配完成: "
                    f"loaded={advisory_matches.get('advisory_source_loaded', False)}, "
                    f"matches={advisory_matches.get('match_count', 0)}"
                )
                for item in advisory_matches.get("matches") or []:
                    insert_dependency_advisory(
                        {
                            "project": project_name,
                            "package_name": item.get("package_name"),
                            "package_version": item.get("package_version"),
                            "advisory_id": item.get("advisory_id"),
                            "advisory_source": item.get("advisory_source"),
                            "severity": item.get("severity"),
                            "summary": item.get("summary"),
                            "affected_versions": json.dumps(item.get("affected_versions") or [], ensure_ascii=False),
                            "match_confidence": item.get("match_confidence"),
                        }
                    )
            except Exception as e:
                print(f"[Warning] advisory 匹配失败: {e}")
            if fetch_osv:
                try:
                    osv_matches = match_osv_advisories(dependency_inventory)
                    osv_json = workspace_path / "dependency_osv_matches.json"
                    osv_md = workspace_path / "Dependency_OSV_Matches.md"
                    write_osv_advisory_matches(osv_json, osv_md, osv_matches)
                    dependency_inventory_summary["osv_query_count"] = osv_matches.get("query_count", 0)
                    dependency_inventory_summary["osv_match_count"] = osv_matches.get("match_count", 0)
                    dependency_inventory_summary["osv_reason"] = osv_matches.get("reason", "")
                    dependency_inventory_summary["osv_json_path"] = str(osv_json)
                    dependency_inventory_summary["osv_markdown_path"] = str(osv_md)
                    print(
                        "[Info] OSV 匹配完成: "
                        f"queries={osv_matches.get('query_count', 0)}, "
                        f"matches={osv_matches.get('match_count', 0)}"
                    )
                    for item in osv_matches.get("matches") or []:
                        insert_dependency_advisory(
                            {
                                "project": project_name,
                                "package_name": item.get("package_name"),
                                "package_version": item.get("package_version"),
                                "advisory_id": item.get("advisory_id"),
                                "advisory_source": item.get("advisory_source"),
                                "severity": item.get("severity"),
                                "summary": item.get("summary"),
                                "affected_versions": json.dumps(item.get("affected_versions") or [], ensure_ascii=False),
                                "match_confidence": item.get("match_confidence"),
                            }
                        )
                except Exception as e:
                    print(f"[Warning] OSV 匹配失败: {e}")
        except Exception as e:
            print(f"[Warning] 依赖识别失败: {e}")
        report_path = workspace_path / "Vulnerability_Report.md"
        generate_report(
            template_path=Path(__file__).parent / "templates" / "report_template.md",
            output_path=report_path,
            project_name=project_name,
            findings=findings_all,
            scan_profile=scan_profile,
            query_plan=query_plan,
            api_inventory_summary=api_inventory_summary,
            dependency_inventory_summary=dependency_inventory_summary,
            api_endpoints=fetch_all_api_endpoints(),
            dependencies=fetch_all_dependencies(),
            dependency_advisories=fetch_all_dependency_advisories(),
        )
        print(f"[Info] 报告已生成: {report_path}")
        generate_metrics(
            workspace_path / "metrics.json",
            project_name,
            findings_all,
            scan_profile=scan_profile,
            query_plan=query_plan,
        )
        wait_for_pending_feishu_alerts()
        return

    effective_respect_query_profile = respect_query_profile
    if respect_scan_mode and scan_profile.get("recommended_scan_mode") in {"degraded", "candidate_only"}:
        effective_respect_query_profile = True

    effective_source_path = source_path
    source_mirror_info = None
    if respect_scan_mode and scan_profile.get("recommended_scan_mode") == "degraded":
        mirror_dir = workspace_path / "source_mirror"
        source_mirror_info = build_source_mirror(
            source_path,
            mirror_dir,
            include_path_categories={"source"},
            include_boundary_decisions={"analyze"},
        )
        effective_source_path = mirror_dir
        scan_profile["source_mirror"] = source_mirror_info
        scan_profile["effective_source_root"] = str(effective_source_path)
        (workspace_path / "source_mirror.json").write_text(
            json.dumps(source_mirror_info, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        print(
            "[Info] 已构建源码镜像供降级扫描使用: "
            f"included={source_mirror_info.get('included_files', 0)}, "
            f"skipped={source_mirror_info.get('skipped_files', 0)}, "
            f"errors={source_mirror_info.get('errors', 0)}"
        )

    source_profile_path = workspace_path / "source_profile.json"
    source_profile_path.write_text(
        json.dumps(scan_profile, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )

    # 2. 静态分析：CodeQL（默认）或 Trailmark 调用图
    print(f"[Info] 静态分析引擎: {analyzer_engine}")
    db_path = workspace_path / "codeql-db"
    trailmark_graph: dict | None = None
    if analyzer_engine == "trailmark":
        graph_path = workspace_path / "trailmark-graph.json"
        try:
            stage_dir = workspace_path / "first_party_src"
            stage_stats = stage_first_party_tree(effective_source_path, stage_dir)
            print(
                "[Info] 已排除 jQuery/框架库与非 JS 垃圾: "
                f"kept={stage_stats['kept']} lib={stage_stats['skipped_lib']} junk={stage_stats['skipped_junk']}"
            )
            scan_profile["first_party_stage"] = stage_stats
            effective_source_path = stage_dir
            scan_profile["effective_source_root"] = str(effective_source_path)
            source_profile_path.write_text(
                json.dumps(scan_profile, ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
            trailmark_graph = build_trailmark_graph(effective_source_path, graph_path)
            print("[Info] Trailmark 调用图构建完成")
        except TrailmarkUnavailableError as e:
            print(f"[Error] Trailmark CLI 不可用，停止本站点以免把工具失败当成扫描完成: {e}")
            sys.exit(3)
        except Exception as e:
            print(f"[Error] Trailmark 构建失败: {e}")
            sys.exit(1)
    else:
        try:
            build_database(effective_source_path, db_path)
            print("[Info] CodeQL 数据库构建完成")
        except Exception as e:
            print(f"[Error] CodeQL 构建失败: {e}")
            sys.exit(1)

    # 3. 运行查询获取初始告警切片
    try:
        print(f"[Info] 当前查询模式: {query_mode}")
        print(f"[Info] 查询画像开关: {'enabled' if effective_respect_query_profile else 'disabled'}")
        if analyzer_engine == "trailmark":
            query_plan = trailmark_query_plan(query_mode)
        elif query_mode == "all":
            query_plan = {
                "server": select_query_manifest(
                    "server",
                    scan_profile=scan_profile,
                    respect_profile=effective_respect_query_profile,
                ),
                "client": select_query_manifest(
                    "client",
                    scan_profile=scan_profile,
                    respect_profile=effective_respect_query_profile,
                ),
            }
        else:
            query_plan = {
                query_mode: select_query_manifest(
                    query_mode,
                    scan_profile=scan_profile,
                    respect_profile=effective_respect_query_profile,
                )
            }
        (workspace_path / "query_selection.json").write_text(
            json.dumps(
                {
                    name: {
                        **plan,
                        "manifest_path": str(plan["manifest_path"]),
                    }
                    for name, plan in query_plan.items()
                },
                ensure_ascii=False,
                indent=2,
            ),
            encoding="utf-8",
        )
        if analyzer_engine == "trailmark":
            findings = run_trailmark_queries(
                trailmark_graph or {},
                effective_source_path,
                query_mode,
            )
        elif query_mode == "all":
            server_findings = run_queries(
                db_path,
                "server",
                effective_source_path,
                scan_profile=scan_profile,
                respect_profile=effective_respect_query_profile,
            )
            client_findings = run_queries(
                db_path,
                "client",
                effective_source_path,
                scan_profile=scan_profile,
                respect_profile=effective_respect_query_profile,
            )
            findings = server_findings + client_findings
            print(
                f"[Info] 合并 client+server 告警: server={len(server_findings)}, client={len(client_findings)}, total={len(findings)}"
            )
        else:
            findings = run_queries(
                db_path,
                query_mode,
                effective_source_path,
                scan_profile=scan_profile,
                respect_profile=effective_respect_query_profile,
            )
        print(f"[Info] 查询完成，发现 {len(findings)} 条潜在风险")
        write_funnel_stage(workspace_path, "01_trailmark", findings)
        embed_graph = build_embed_graph(effective_source_path)
        for finding in findings:
            finding["project"] = project_name
            attach_artifact(finding, embed_graph)
        ignored_findings: list[dict] = []
        active_findings: list[dict] = []
        dedup_summaries: list[dict] = []
        ignore_review_boundary = bool(respect_scan_mode and scan_profile.get("recommended_scan_mode") != "full")
        for finding in findings:
            enrich_finding_boundary(finding)
            attach_scan_profile(finding, scan_profile)
            if analyzer_engine == "trailmark":
                active_findings.append(finding)
                continue
            reason = ignore_reason(finding, ignore_review_boundary=ignore_review_boundary)
            if reason:
                finding["pre_ai_ignored_reason"] = reason
                ignored_findings.append(finding)
                continue
            active_findings.append(finding)
        if analyzer_engine == "trailmark":
            print(f"[Info] Trailmark 切片 {len(active_findings)} 条，由 Jev 按 source→filter→sink 估计漏洞存在概率")
            if not jev_configured():
                raise RuntimeError("Trailmark 流程需要 TYPESAFE_API_KEY 做 Jev 漏洞存在判断")
        else:
            if ignored_findings:
                print(f"[Info] 已在 AI 前忽略 {len(ignored_findings)} 条 mock/test/example 类结果")
            active_findings, dedup_removed, dedup_summaries = deduplicate_findings(active_findings)
            if dedup_removed:
                print(f"[Info] 已在 AI 前去重 {dedup_removed} 条重复/近重复结果")
        clustered, cluster_summaries = cluster_by_artifact(active_findings)
        extra_cluster = sum(max(int(item.get("dedup_count") or 1) - 1, 0) for item in cluster_summaries)
        if extra_cluster:
            print(f"[Info] 已按内容哈希聚合 {extra_cluster} 条同源切片")
            dedup_summaries.extend(cluster_summaries)
        active_findings = clustered
        for item in active_findings:
            attach_fact_pack(item)
        lib_skipped: list[dict] = []
        lib_kept: list[dict] = []
        for item in active_findings:
            lib_reason = library_reason_for_finding(item)
            if lib_reason:
                item["pre_ai_ignored_reason"] = f"library_js:{lib_reason}"
                lib_skipped.append(item)
            else:
                lib_kept.append(item)
        if lib_skipped:
            print(f"[Info] 已跳过 {len(lib_skipped)} 条 jQuery/框架库文件切片，不送后续研判")
            ignored_findings.extend(lib_skipped)
            active_findings = lib_kept
        write_funnel_stage(workspace_path, "02_after_lib", active_findings, extra={"skipped_lib": len(lib_skipped)})
        qual_kept: list[dict] = []
        qual_dropped: list[dict] = []
        for item in active_findings:
            reason = qualification_pre_ai_reason(item)
            if reason:
                item["pre_ai_ignored_reason"] = reason
                qual_dropped.append(item)
            else:
                qual_kept.append(item)
        if qual_dropped:
            print(f"[Info] 资格层预过滤 {len(qual_dropped)} 条常量参数/共现/低价值切片，不送后续研判")
            ignored_findings.extend(qual_dropped)
            active_findings = qual_kept
        write_funnel_stage(workspace_path, "03_after_qual", active_findings, extra={"dropped_qual": len(qual_dropped)})
        if should_run_jev(analyzer_engine) and active_findings:
            from config import JEV_RISK_THRESHOLD as _JEV_THR

            print(f"[Info] Jev 漏洞存在判定开始，共 {len(active_findings)} 条，阈值={_JEV_THR}")
            kept, dropped = screen_findings_with_jev(active_findings)
            ignored_findings.extend(dropped)
            active_findings = kept
            if kept:
                probs = [float((x.get("jev_screen") or {}).get("vuln_exists") or 0) for x in kept]
                n_thr = sum(1 for x in kept if x.get("jev_passed"))
                n_override = sum(1 for x in kept if x.get("jev_fact_override"))
                print(
                    f"[Info] Jev 判定完成: 交给后续研判 {len(kept)} 条 "
                    f"(阈值通过={n_thr}, 结构链豁免={n_override}, "
                    f"vuln_exists max={max(probs):.2f} min={min(probs):.2f})，"
                    f"丢弃 {len(dropped)} 条；按概率从高到低交给 DeepSeek 跨文件确认"
                )
            else:
                print(f"[Info] Jev 判定完成: 无条达到漏洞存在阈值 {_JEV_THR}，drop={len(dropped)}")
            write_funnel_stage(workspace_path, "04_after_jev", kept, extra={"dropped": len(dropped)})
            write_funnel_stage(workspace_path, "04_jev_dropped", dropped)
        elif not should_run_jev(analyzer_engine):
            print(
                f"[Info] CodeQL 查询类型已固定，跳过 Jev；资格层之后 {len(active_findings)} 条直接进入 DeepSeek"
            )
        print(f"[Info] 进入 DeepSeek 研判的结果数: {len(active_findings)}")
        write_funnel_stage(workspace_path, "04_ai_input", active_findings)
    except JevUnavailableError as e:
        print(f"[Error] Jev 不可用，停止本站点以免把 API 失败当成低风险丢弃: {e}")
        sys.exit(3)
    except Exception as e:
        print(f"[Error] 静态分析查询失败: {e}")
        sys.exit(1)

    ai_context: dict = {}
    try:
        api_inventory_for_ai = scan_api_inventory(effective_source_path)
        api_entries = api_inventory_for_ai.get("entries") or []
        ai_context["api_inventory"] = {
            "endpoint_count": api_inventory_for_ai.get("endpoint_count", 0),
            "base_url_hint_count": api_inventory_for_ai.get("base_url_hint_count", 0),
            "sample_endpoints": [
                {
                    "method": e.get("method"),
                    "url": e.get("url"),
                    "resolution": e.get("resolution"),
                    "auth_signals": e.get("auth_signals") or [],
                }
                for e in api_entries[:8]
            ],
        }
    except Exception:
        ai_context["api_inventory"] = {"endpoint_count": 0, "sample_endpoints": []}

    try:
        dep_inventory_for_ai = scan_dependency_inventory(effective_source_path)
        dep_entries = dep_inventory_for_ai.get("entries") or []
        advisory_for_ai = match_dependency_advisories(dep_inventory_for_ai)
        matches = advisory_for_ai.get("matches") or []
        ai_context["dependency_intel"] = {
            "dependency_count": dep_inventory_for_ai.get("dependency_count", 0),
            "sample_dependencies": [
                {
                    "package_name": d.get("package_name"),
                    "package_version": d.get("package_version"),
                    "version_confidence": d.get("version_confidence"),
                    "usage_count": d.get("usage_count"),
                }
                for d in dep_entries[:8]
            ],
            "advisory_match_count": advisory_for_ai.get("match_count", 0),
            "sample_advisory_matches": [
                {
                    "package_name": m.get("package_name"),
                    "package_version": m.get("package_version"),
                    "advisory_id": m.get("advisory_id"),
                    "severity": m.get("severity"),
                    "match_confidence": m.get("match_confidence"),
                }
                for m in matches[:8]
            ],
        }
    except Exception:
        ai_context["dependency_intel"] = {"dependency_count": 0, "sample_dependencies": [], "advisory_match_count": 0}

    if ai_context:
        for finding in active_findings:
            finding["ai_context"] = ai_context

    # 4. 初始化 SQLite
    db_file = workspace_path / "vuln_results.db"
    init_db(db_file)
    print(f"[Info] SQLite 数据库已初始化: {db_file}")

    def common_fields(finding: dict) -> dict:
        boundary = finding.get("_path_boundary") or classify_finding_path(
            str(finding.get("relative_file_path", finding.get("file_path", "")) or "")
        )
        return {
            "rule_id": finding.get("rule_id", ""),
            "rule_name": finding.get("rule_name"),
            "rule_level": finding.get("rule_level"),
            "rule_precision": finding.get("rule_precision"),
            "rule_security_severity": finding.get("rule_security_severity"),
            "issue_family": finding.get("issue_family") or infer_issue_family(finding),
            "input_kind": scan_profile.get("input_kind"),
            "input_tier": scan_profile.get("input_tier"),
            "recovery_status": scan_profile.get("recovery_status"),
            "recovery_score": scan_profile.get("recovery_score"),
            "recommended_scan_mode": scan_profile.get("recommended_scan_mode"),
            "query_profile_recommendation": scan_profile.get("query_profile_recommendation"),
            "path_category": boundary.get("path_category"),
            "boundary_decision": boundary.get("boundary_decision"),
            "boundary_reason": boundary.get("boundary_reason"),
            "is_minified": bool(boundary.get("is_minified")),
            "is_third_party": bool(boundary.get("is_third_party")),
            "is_generated": bool(boundary.get("is_generated")),
            "content_hash": finding.get("content_hash"),
            "sink_signature": finding.get("sink_signature"),
            "lib_fingerprint": finding.get("lib_fingerprint"),
            "artifact_kind": finding.get("artifact_kind"),
            "cluster_key": finding.get("cluster_key"),
            "cluster_count": finding.get("cluster_count"),
            "fact_pack": fact_pack_json(finding),
            "qualification": qualification_json(finding),
        }

    def default_verification_fields(finding: dict, summary: str) -> dict:
        if is_client_finding(finding):
            return skipped_client_verification(summary)
        return build_verification_fields(
            verification_status="not_applicable",
            verification_method="none",
            verification_confidence=0,
            verification_summary=summary,
            verification_evidence={"reason": summary},
            local_repro="",
            verified_at=None,
        )

    # 5. 并发运行 AI 研判
    # 使用滑动窗口控制在途任务数量，避免一次性提交全部 finding 导致内存峰值过高。
    agent = TriageAgent()
    findings_queue = deque(active_findings)
    total_findings = len(active_findings)
    completed_findings = 0
    refused_clusters: set[str] = set()

    def apply_scan_mode_guardrails(result: dict) -> dict:
        if not respect_scan_mode:
            return result
        if scan_profile.get("recovery_status") in {"partial", "fragmented"} and bool(result.get("exploitable", False)):
            result = {**result}
            result["exploitable"] = False
            result["reasoning_chain"] = (
                (result.get("reasoning_chain") or "").rstrip()
                + "\n\n[降级] 输入完整性不足（partial/fragmented），默认不直接确认为可利用，需进一步复核与真实验证。"
            )
        return result

    def submit_next(executor, pending_futures, future_info):
        if not findings_queue:
            return False
        finding = findings_queue.popleft()
        cluster_key = _llm_refusal_group_key(finding)
        if cluster_key and cluster_key in refused_clusters:
            future = executor.submit(close_finding_statically, finding)
        else:
            future = executor.submit(
                analyze_finding_with_timeout, finding, AGENT_ANALYZE_PROCESS_TIMEOUT_SECONDS
            )
        pending_futures.add(future)
        future_info[future] = {
            "finding": finding,
            "started_at": time.monotonic(),
        }
        return True

    with ThreadPoolExecutor(max_workers=AGENT_WORKER_COUNT) as executor:
        future_info = {}
        pending = set()

        for _ in range(min(AGENT_WORKER_COUNT, total_findings)):
            submit_next(executor, pending, future_info)

        while pending:
            progressed = False
            now = time.monotonic()
            done_futures, _ = wait(pending, timeout=1, return_when=FIRST_COMPLETED)

            for future in done_futures:
                finding = future_info[future]["finding"]
                try:
                    result = future.result()
                except Exception as e:
                    result = {
                        "vuln_type": issue_label(finding),
                        "severity": "Low",
                        "file_path": finding.get("relative_file_path", finding.get("file_path", "")),
                        "exploitable": False,
                        "confidence_score": 0,
                        "reasoning_chain": f"Agent 执行异常，已降级处理: {e}",
                        "poc": "",
                    }
                result = apply_scan_mode_guardrails(result)
                refused = bool(result.get("policy_refused")) or (
                    "模型未能完成研判" in str(result.get("reasoning_chain") or "")
                )
                cluster_key = _llm_refusal_group_key(finding)
                if refused and cluster_key and cluster_key not in refused_clusters:
                    refused_clusters.add(cluster_key)
                    print(
                        "[LLM] 同簇内容策略拒答，其余同簇走静态事实槽",
                        flush=True,
                    )
                completed_findings += 1
                if total_findings:
                    print(f"[Info] AI 研判进度: {completed_findings}/{total_findings}")
                analysis_status = derive_analysis_status(result)
                finding_common_fields = common_fields(finding)
                should_verify = is_client_finding(finding) and analysis_status == "ok"
                if should_verify:
                    verification_fields = verify_client_result(finding, result)
                else:
                    verification_fields = default_verification_fields(
                        finding,
                        "AI 研判未产出稳定可验证结论，已跳过客户端验证。"
                        if is_client_finding(finding)
                        else "仅对客户端问题执行验证，当前记录未进入客户端验证流程。",
                    )
                record = {
                    "project": project_name,
                    "analysis_status": analysis_status,
                    "vuln_type": issue_label(finding, result),
                    "severity": result.get("severity", "Low"),
                    "file_path": result.get("file_path", ""),
                    "exploitable": result.get("exploitable", False),
                    "confidence_score": result.get("confidence_score", 0),
                    "reasoning_chain": result.get("reasoning_chain", ""),
                    "poc": result.get("poc", ""),
                    **verification_fields,
                    **finding_common_fields,
                }
                for key in _CONCLUSION_LOG_KEYS:
                    value = str(result.get(key) or "").strip()
                    if value and not has_transport_noise(value):
                        record[key] = value
                if scan_profile.get("recovery_status") != "complete":
                    limitation = (
                        f"\n\n[输入限制] 当前扫描输入为 {scan_profile.get('input_kind')}，"
                        f"完整性状态 {scan_profile.get('recovery_status')}（score={scan_profile.get('recovery_score')}）。"
                    )
                    notes = scan_profile.get("notes") or []
                    if notes:
                        limitation += " 影响说明：" + "；".join(str(note) for note in notes[:3])
                    record["reasoning_chain"] = (record["reasoning_chain"] or "").strip() + limitation
                if not str(record.get("poc") or "").startswith("【入口】"):
                    record["poc"] = compose_reproduction_note(finding, record)
                keep_record, _keep_reason = decide_keep(record)
                repro = persist_ai_conclusion(
                    workspace_path,
                    finding,
                    record,
                    keep_record=keep_record,
                    keep_reason=_keep_reason,
                )
                append_funnel_ai_record(
                    workspace_path,
                    {
                        **_compact_funnel_finding(finding),
                        "analysis_status": record.get("analysis_status"),
                        "exploitable": record.get("exploitable"),
                        "verification_status": record.get("verification_status"),
                        "vuln_type": record.get("vuln_type"),
                        "severity": record.get("severity"),
                        "confidence_score": record.get("confidence_score"),
                        "keep": keep_record,
                        "keep_reason": _keep_reason,
                        "entry_url": record.get("entry_url"),
                        "input_source": record.get("input_source"),
                        "output_sink": record.get("output_sink"),
                        "root_cause": record.get("root_cause"),
                        "trigger_path": record.get("trigger_path"),
                    },
                )
                if keep_record:
                    insert_vulnerability(record)
                should_alert = (
                    keep_record
                    and record["severity"] in ("High", "Critical", "Medium")
                    and record.get("vuln_type") not in {"未闭合链路", "unknown", ""}
                    and (
                        (
                            is_client_finding(finding)
                            and is_alertable_verification_status(record.get("verification_status"))
                            and is_qualification_alertable(finding)
                        )
                        or (not is_client_finding(finding) and record["exploitable"])
                    )
                )
                if should_alert:
                    alert_payload = {
                        "project_name": project_name,
                        "vuln_type": record["vuln_type"],
                        "severity": record["severity"],
                        "file_path": record["file_path"],
                        "poc": record["poc"],
                        "confidence_score": record["confidence_score"],
                        "reasoning_chain": record["reasoning_chain"],
                        "verification_status": record.get("verification_status"),
                        "verification_method": record.get("verification_method"),
                        "finding_details": str(finding_common_fields),
                        "rule_id": finding.get("rule_id", ""),
                        "start_line": finding.get("start_line"),
                        "end_line": finding.get("end_line"),
                        "code_snippet": finding.get("code_snippet") or "",
                        "embed_urls": finding.get("embed_urls") or [],
                        "fact_pack": finding.get("fact_pack") or {},
                        "entry_url": repro.get("entry_url"),
                        "visit_url": repro.get("visit_url"),
                        "demo_url": repro.get("demo_url"),
                        "demo_input": repro.get("demo_input"),
                        "input_source": repro.get("input_source"),
                        "output_sink": repro.get("output_sink"),
                        "root_cause": repro.get("root_cause"),
                        "trigger_path": repro.get("trigger_path"),
                    }
                    send_feishu_alert(alert_payload)
                pending.remove(future)
                future_info.pop(future, None)
                submit_next(executor, pending, future_info)
                progressed = True

            timed_out = [
                future
                for future in list(pending)
                if now - float(future_info[future]["started_at"]) > AGENT_PER_FINDING_TIMEOUT_SECONDS
            ]
            for future in timed_out:
                finding = future_info[future]["finding"]
                future.cancel()
                completed_findings += 1
                if total_findings:
                    print(f"[Info] AI 研判进度: {completed_findings}/{total_findings}")
                record = {
                    "project": project_name,
                    "analysis_status": "timeout",
                    "vuln_type": issue_label(finding),
                    "severity": "Low",
                    "file_path": finding.get("relative_file_path", finding.get("file_path", "")),
                    "exploitable": False,
                    "confidence_score": 0,
                    "reasoning_chain": "Agent 执行超时，已降级处理",
                    "poc": "",
                    **default_verification_fields(finding, "AI 研判超时，已跳过客户端验证。"),
                    **common_fields(finding),
                }
                persist_ai_conclusion(
                    workspace_path,
                    finding,
                    record,
                    keep_record=False,
                    keep_reason="timeout",
                )
                pending.remove(future)
                future_info.pop(future, None)
                submit_next(executor, pending, future_info)
                progressed = True

            if not progressed and pending:
                time.sleep(1)

    # 6. 生成报告
    # 在回读 SQLite 前主动释放前序阶段的大对象，降低报告生成前的瞬时内存峰值。
    llm_unavailable = getattr(agent, "_fatal_ai_unavailable", None)
    del findings
    del active_findings
    del ignored_findings
    del dedup_summaries
    del findings_queue
    del agent
    if "future_info" in locals():
        del future_info
    if "pending" in locals():
        del pending
    findings_all = fetch_all()
    api_inventory_summary = None
    try:
        api_inventory = scan_api_inventory(effective_source_path)
        api_inventory_json = workspace_path / "api_inventory.json"
        api_inventory_md = workspace_path / "API_Inventory.md"
        write_api_inventory(
            api_inventory_json,
            api_inventory_md,
            api_inventory,
        )
        api_templates_json = workspace_path / "api_request_templates.json"
        api_templates_md = workspace_path / "API_Request_Templates.md"
        templates_payload = write_api_request_templates(api_templates_json, api_templates_md, api_inventory)
        api_test_input_json = workspace_path / "api_test_input.json"
        write_api_test_input(api_test_input_json, api_inventory, templates_payload)
        api_inventory_summary = {
            "endpoint_count": api_inventory.get("endpoint_count", 0),
            "scanned_files": api_inventory.get("scanned_files", 0),
            "json_path": str(api_inventory_json),
            "markdown_path": str(api_inventory_md),
            "templates_count": templates_payload.get("template_count", 0),
            "templates_json_path": str(api_templates_json),
            "templates_markdown_path": str(api_templates_md),
            "test_input_json_path": str(api_test_input_json),
        }
        print(
            "[Info] API 资产提取完成: "
            f"files={api_inventory.get('scanned_files', 0)}, "
            f"endpoints={api_inventory.get('endpoint_count', 0)}"
        )
        for entry in api_inventory.get("entries") or []:
            insert_api_endpoint(
                {
                    "project": project_name,
                    "method": entry.get("method"),
                    "url": entry.get("url"),
                    "base_url": entry.get("base_url"),
                    "path": entry.get("path"),
                    "resolution": entry.get("resolution"),
                    "auth_signals": json.dumps(entry.get("auth_signals") or [], ensure_ascii=False),
                    "query_params": json.dumps(entry.get("query_params") or [], ensure_ascii=False),
                    "body_fields": json.dumps(entry.get("body_fields") or [], ensure_ascii=False),
                    "param_sources": json.dumps(entry.get("param_sources") or {}, ensure_ascii=False),
                    "response_field_signals": json.dumps(entry.get("response_field_signals") or [], ensure_ascii=False),
                    "test_hints": json.dumps(entry.get("test_hints") or {}, ensure_ascii=False),
                    "source_kinds": json.dumps(entry.get("source_kinds") or [], ensure_ascii=False),
                    "sources": json.dumps(entry.get("source_files") or [], ensure_ascii=False),
                }
            )
    except Exception as e:
        print(f"[Warning] API 资产提取失败: {e}")
    dependency_inventory_summary = None
    try:
        dependency_inventory = scan_dependency_inventory(effective_source_path)
        dependency_inventory_json = workspace_path / "dependency_inventory.json"
        dependency_inventory_md = workspace_path / "Dependency_Inventory.md"
        write_dependency_inventory(
            dependency_inventory_json,
            dependency_inventory_md,
            dependency_inventory,
        )
        dependency_inventory_summary = {
            "dependency_count": dependency_inventory.get("dependency_count", 0),
            "package_json_files": dependency_inventory.get("package_json_files", 0),
            "lockfile_count": dependency_inventory.get("package_lock_files", 0)
            + dependency_inventory.get("yarn_lock_files", 0)
            + dependency_inventory.get("pnpm_lock_files", 0),
            "json_path": str(dependency_inventory_json),
            "markdown_path": str(dependency_inventory_md),
        }
        print(
            "[Info] 依赖识别完成: "
            f"dependencies={dependency_inventory.get('dependency_count', 0)}, "
            f"package_json={dependency_inventory.get('package_json_files', 0)}, "
            f"lockfiles={dependency_inventory.get('package_lock_files', 0) + dependency_inventory.get('yarn_lock_files', 0) + dependency_inventory.get('pnpm_lock_files', 0)}"
        )
        for entry in dependency_inventory.get("entries") or []:
            insert_dependency(
                {
                    "project": project_name,
                    "package_name": entry.get("package_name"),
                    "package_version": entry.get("package_version"),
                    "version_confidence": entry.get("version_confidence"),
                    "is_runtime_dependency": entry.get("is_runtime_dependency"),
                    "detection_sources": json.dumps(entry.get("detection_sources") or [], ensure_ascii=False),
                    "evidence": json.dumps(entry.get("evidence") or [], ensure_ascii=False),
                    "usage_count": entry.get("usage_count"),
                    "usage_evidence": json.dumps(entry.get("usage_evidence") or [], ensure_ascii=False),
                }
            )
        try:
            advisory_matches = match_dependency_advisories(dependency_inventory)
            advisory_json = workspace_path / "dependency_advisory_matches.json"
            advisory_md = workspace_path / "Dependency_Advisory_Matches.md"
            write_dependency_advisory_matches(advisory_json, advisory_md, advisory_matches)
            dependency_inventory_summary["advisory_match_count"] = advisory_matches.get("match_count", 0)
            dependency_inventory_summary["advisory_loaded"] = advisory_matches.get("advisory_source_loaded", False)
            dependency_inventory_summary["advisory_json_path"] = str(advisory_json)
            dependency_inventory_summary["advisory_markdown_path"] = str(advisory_md)
            dependency_inventory_summary["advisory_reason"] = advisory_matches.get("advisory_source_reason", "")
            print(
                "[Info] advisory 匹配完成: "
                f"loaded={advisory_matches.get('advisory_source_loaded', False)}, "
                f"matches={advisory_matches.get('match_count', 0)}"
            )
            for item in advisory_matches.get("matches") or []:
                insert_dependency_advisory(
                    {
                        "project": project_name,
                        "package_name": item.get("package_name"),
                        "package_version": item.get("package_version"),
                        "advisory_id": item.get("advisory_id"),
                        "advisory_source": item.get("advisory_source"),
                        "severity": item.get("severity"),
                        "summary": item.get("summary"),
                        "affected_versions": json.dumps(item.get("affected_versions") or [], ensure_ascii=False),
                        "match_confidence": item.get("match_confidence"),
                    }
                )
            if fetch_osv:
                osv_matches = match_osv_advisories(dependency_inventory)
                osv_json = workspace_path / "dependency_osv_matches.json"
                osv_md = workspace_path / "Dependency_OSV_Matches.md"
                write_osv_advisory_matches(osv_json, osv_md, osv_matches)
                dependency_inventory_summary["osv_query_count"] = osv_matches.get("query_count", 0)
                dependency_inventory_summary["osv_match_count"] = osv_matches.get("match_count", 0)
                dependency_inventory_summary["osv_reason"] = osv_matches.get("reason", "")
                dependency_inventory_summary["osv_json_path"] = str(osv_json)
                dependency_inventory_summary["osv_markdown_path"] = str(osv_md)
                print(
                    "[Info] OSV 匹配完成: "
                    f"queries={osv_matches.get('query_count', 0)}, "
                    f"matches={osv_matches.get('match_count', 0)}"
                )
                for item in osv_matches.get("matches") or []:
                    insert_dependency_advisory(
                        {
                            "project": project_name,
                            "package_name": item.get("package_name"),
                            "package_version": item.get("package_version"),
                            "advisory_id": item.get("advisory_id"),
                            "advisory_source": item.get("advisory_source"),
                            "severity": item.get("severity"),
                            "summary": item.get("summary"),
                            "affected_versions": json.dumps(item.get("affected_versions") or [], ensure_ascii=False),
                            "match_confidence": item.get("match_confidence"),
                        }
                    )
        except Exception as e:
            print(f"[Warning] advisory 匹配失败: {e}")
    except Exception as e:
        print(f"[Warning] 依赖识别失败: {e}")
    report_path = workspace_path / "Vulnerability_Report.md"
    generate_report(
        template_path=Path(__file__).parent / "templates" / "report_template.md",
        output_path=report_path,
        project_name=project_name,
        findings=findings_all,
        scan_profile=scan_profile,
        query_plan=query_plan,
        api_inventory_summary=api_inventory_summary,
        dependency_inventory_summary=dependency_inventory_summary,
        api_endpoints=fetch_all_api_endpoints(),
        dependencies=fetch_all_dependencies(),
        dependency_advisories=fetch_all_dependency_advisories(),
    )
    print(f"[Info] 报告已生成: {report_path}")
    generate_metrics(
        workspace_path / "metrics.json",
        project_name,
        findings_all,
        scan_profile=scan_profile,
        query_plan=query_plan,
    )
    wait_for_pending_feishu_alerts()
    reasoning_blob = " ".join(str(item.get("reasoning_chain") or "") for item in findings_all).lower()
    status_blob = " ".join(str(item.get("analysis_status") or "") for item in findings_all)
    if llm_unavailable or "unknown provider for model" in reasoning_blob or "model_not_found" in reasoning_blob or "ai_unavailable" in status_blob:
        print(
            "[Error] DeepSeek 不可用，停止本站点以免把模型失败当成已研判: "
            f"{llm_unavailable or 'model_not_found'}"
        )
        sys.exit(3)


if __name__ == "__main__":
    main()

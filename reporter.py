# reporter.py
"""报告生成模块（Reporter）
使用 Jinja2 渲染 Markdown 报告模板。
"""

from pathlib import Path
from typing import Any, Dict, List
import datetime
import json

from jinja2 import Environment, FileSystemLoader, select_autoescape
from verifier import is_confirmed_verification_status


def _is_hardcoded_secret_like(vuln_type: str) -> bool:
    vt = (vuln_type or "").lower()
    if not vt:
        return False
    if "suspicious-hardcoded-secret" in vt:
        return True
    if "hardcoded" in vt and any(keyword in vt for keyword in ("secret", "credential", "password", "token", "key")):
        return True
    if "secret" in vt and any(keyword in vt for keyword in ("hardcoded", "credential")):
        return True
    return False


def _status(value: str) -> str:
    status = (value or "").strip().lower()
    return status or "ok"


def _inc(counter: Dict[str, int], value: Any) -> None:
    key = str(value or "").strip() or "unknown"
    counter[key] = counter.get(key, 0) + 1


def _coerce_int(value: Any) -> int | None:
    if value is None or value == "":
        return None
    try:
        return int(value)
    except Exception:
        return None


def _confidence_bucket(value: Any) -> str:
    confidence = _coerce_int(value)
    if confidence is None:
        return "unknown"
    if confidence >= 80:
        return "high"
    if confidence >= 50:
        return "medium"
    return "low"


def _normalize_local_repro(value: Any) -> Dict[str, Any]:
    payload = _decode_jsonish(value)
    if isinstance(payload, dict):
        execution_state = str(payload.get("execution_state", "") or "").strip().lower() or "planned"
        steps = payload.get("steps") if isinstance(payload.get("steps"), list) else []
        success_criteria = (
            payload.get("success_criteria") if isinstance(payload.get("success_criteria"), list) else []
        )
        observed_signals = (
            payload.get("observed_signals") if isinstance(payload.get("observed_signals"), list) else []
        )
        state_display = {
            "validated": "validated",
            "planned": "planned",
            "manual_review_needed": "manual_review_needed",
            "not_recommended": "not_recommended",
            "skipped": "skipped",
        }.get(execution_state, execution_state)
        return {
            "payload": payload,
            "display": state_display or "unknown",
            "execution_state": execution_state,
            "execution_state_display": state_display or "unknown",
            "kind_display": str(payload.get("plan_id") or payload.get("family") or "structured").strip() or "structured",
            "steps": steps,
            "success_criteria": success_criteria,
            "observed_signals": observed_signals,
            "is_structured": True,
        }
    if isinstance(value, bool):
        display = "yes" if value else "no"
        return {
            "payload": value,
            "display": display,
            "execution_state": display,
            "execution_state_display": display,
            "kind_display": "legacy",
            "steps": [],
            "success_criteria": [],
            "observed_signals": [],
            "is_structured": False,
        }
    text = str(value or "").strip().lower()
    if not text:
        text = "unknown"
    mapping = {
        "true": "yes",
        "false": "no",
        "1": "yes",
        "0": "no",
        "y": "yes",
        "n": "no",
    }
    display = mapping.get(text, text)
    return {
        "payload": value,
        "display": display,
        "execution_state": display,
        "execution_state_display": display,
        "kind_display": "legacy",
        "steps": [],
        "success_criteria": [],
        "observed_signals": [],
        "is_structured": False,
    }


def _normalize_evidence(value: Any, fallback_summary: str = "", fallback_poc: str = "") -> List[str]:
    evidence_items: List[str] = []
    if isinstance(value, list):
        for item in value:
            if isinstance(item, (dict, list)):
                text = json.dumps(item, ensure_ascii=False)
            else:
                text = str(item or "").strip()
            if text:
                evidence_items.append(text)
    elif isinstance(value, dict):
        if value:
            evidence_items.append(json.dumps(value, ensure_ascii=False))
    else:
        text = str(value or "").strip()
        if text:
            evidence_items.append(text)

    if not evidence_items and fallback_summary:
        evidence_items.append(fallback_summary)
    if fallback_poc:
        evidence_items.append(f"PoC: {fallback_poc}")
    return evidence_items


def _first_present(*values: Any) -> Any:
    for value in values:
        if value is None:
            continue
        if isinstance(value, str) and not value.strip():
            continue
        return value
    return None


def _decode_jsonish(value: Any) -> Any:
    if not isinstance(value, str):
        return value
    text = value.strip()
    if not text or text[0] not in "[{":
        return value
    try:
        return json.loads(text)
    except Exception:
        return value


def _normalize_verification_status(value: Any) -> str:
    status = str(value or "").strip().lower()
    aliases = {
        "verified": "structurally_verified",
        "needs_review": "needs_manual_review",
    }
    return aliases.get(status, status or "unknown")


def _normalize_verification_fields(finding: Dict[str, Any]) -> Dict[str, Any]:
    confidence = _coerce_int(
        _first_present(
            finding.get("verification_confidence"),
            finding.get("confidence"),
            finding.get("confidence_score"),
        )
    )
    summary = str(
        _first_present(
            finding.get("verification_summary"),
            finding.get("summary"),
            finding.get("reasoning_chain"),
        )
        or ""
    ).strip()
    evidence_value = _decode_jsonish(
        _first_present(
            finding.get("verification_evidence"),
            finding.get("evidence"),
        )
    )
    evidence = _normalize_evidence(
        evidence_value,
        fallback_summary=summary,
        fallback_poc=str(finding.get("poc") or "").strip(),
    )
    verified_at = str(finding.get("verified_at") or "").strip()
    verification_status = _normalize_verification_status(finding.get("verification_status"))
    verification_method = str(
        _first_present(
            finding.get("verification_method"),
            finding.get("method"),
        )
        or ""
    ).strip()
    local_repro_info = _normalize_local_repro(finding.get("local_repro"))
    qual = _decode_jsonish(finding.get("qualification"))
    pack = _decode_jsonish(finding.get("fact_pack"))
    qual = qual if isinstance(qual, dict) else {}
    pack = pack if isinstance(pack, dict) else {}

    return {
        **finding,
        "report_class": qual.get("report_class") or finding.get("report_class") or "",
        "sink_arg_kind": pack.get("sink_arg_kind") or finding.get("sink_arg_kind") or "",
        "source_principal": pack.get("source_principal") or finding.get("source_principal") or "",
        "verification_status": verification_status,
        "verification_method": verification_method or "unknown",
        "verification_confidence": confidence,
        "verification_summary": summary,
        "verification_evidence": evidence_value,
        "verification_status_display": verification_status,
        "verification_method_display": verification_method or "unknown",
        "verification_confidence_display": confidence if confidence is not None else "-",
        "verification_confidence_bucket": _confidence_bucket(confidence),
        "verification_summary_display": summary or "-",
        "verification_evidence_list": evidence,
        "local_repro_payload": local_repro_info["payload"],
        "local_repro_display": local_repro_info["display"],
        "local_repro_execution_state_display": local_repro_info["execution_state_display"],
        "local_repro_kind_display": local_repro_info["kind_display"],
        "local_repro_steps": local_repro_info["steps"],
        "local_repro_success_criteria": local_repro_info["success_criteria"],
        "local_repro_observed_signals": local_repro_info["observed_signals"],
        "has_structured_local_repro": bool(local_repro_info["is_structured"]),
        "verified_at_display": verified_at or "-",
        "has_verified_at": bool(verified_at),
    }


def _is_confirmed_finding(finding: Dict[str, Any]) -> bool:
    verification_status = str(finding.get("verification_status", "") or "").strip().lower()
    if verification_status:
        return is_confirmed_verification_status(verification_status)
    return bool(finding.get("exploitable", False))


def generate_report(
    template_path: Path,
    output_path: Path,
    project_name: str,
    findings: List[Dict[str, Any]],
    scan_profile: Dict[str, Any] | None = None,
    query_plan: Dict[str, Any] | None = None,
    api_inventory_summary: Dict[str, Any] | None = None,
    dependency_inventory_summary: Dict[str, Any] | None = None,
    api_endpoints: List[Dict[str, Any]] | None = None,
    dependencies: List[Dict[str, Any]] | None = None,
    dependency_advisories: List[Dict[str, Any]] | None = None,
) -> None:
    """渲染报告模板并写入 output_path。
    参数:
        template_path: Jinja2 模板文件路径（.md）
        output_path: 生成的报告文件路径
        project_name: 项目名称字符串
        findings: 从数据库获取的漏洞记录列表，每条为字典
    """
    env = Environment(
        loader=FileSystemLoader(template_path.parent),
        autoescape=select_autoescape(default=False),  # Markdown 不需要自动转义
        trim_blocks=True,
        lstrip_blocks=True,
    )
    template = env.get_template(template_path.name)
    confirmed_primary_findings = []
    review_only_primary_findings = []
    confirmed_secret_findings = []
    review_only_secret_findings = []
    failed_findings = []
    pre_ignored_findings = []
    dedup_grouped_findings = []
    path_category_counts: Dict[str, int] = {}
    boundary_reason_counts: Dict[str, int] = {}
    verification_status_counts: Dict[str, int] = {}
    verification_method_counts: Dict[str, int] = {}
    verification_local_repro_counts: Dict[str, int] = {}
    verification_confidence_bucket_counts: Dict[str, int] = {}
    verification_with_summary_count = 0
    verification_with_evidence_count = 0
    verification_with_verified_at_count = 0
    verification_with_structured_local_repro_count = 0
    verification_total = 0

    for finding in findings:
        normalized_finding = _normalize_verification_fields(finding)
        status = _status(str(finding.get("analysis_status", "")))
        path_category = str(normalized_finding.get("path_category", "") or "unknown")
        path_category_counts[path_category] = path_category_counts.get(path_category, 0) + 1
        boundary_reason = str(normalized_finding.get("boundary_reason", "") or "")
        if boundary_reason:
            boundary_reason_counts[boundary_reason] = boundary_reason_counts.get(boundary_reason, 0) + 1

        if status == "ok":
            verification_total += 1
            _inc(verification_status_counts, normalized_finding.get("verification_status_display"))
            _inc(verification_method_counts, normalized_finding.get("verification_method_display"))
            _inc(verification_local_repro_counts, normalized_finding.get("local_repro_execution_state_display"))
            _inc(verification_confidence_bucket_counts, normalized_finding.get("verification_confidence_bucket"))
            if normalized_finding.get("verification_summary_display") not in {"", "-"}:
                verification_with_summary_count += 1
            if normalized_finding.get("verification_evidence_list"):
                verification_with_evidence_count += 1
            if normalized_finding.get("has_verified_at"):
                verification_with_verified_at_count += 1
            if normalized_finding.get("has_structured_local_repro"):
                verification_with_structured_local_repro_count += 1

        if status == "pre_ignored":
            pre_ignored_findings.append(normalized_finding)
            continue
        if status == "dedup_grouped":
            dedup_grouped_findings.append(normalized_finding)
            continue
        if status != "ok":
            failed_findings.append(normalized_finding)
            continue

        target_list = None
        is_confirmed = _is_confirmed_finding(normalized_finding)
        if _is_hardcoded_secret_like(str(normalized_finding.get("vuln_type", ""))):
            target_list = (
                confirmed_secret_findings
                if is_confirmed
                else review_only_secret_findings
            )
        else:
            target_list = (
                confirmed_primary_findings
                if is_confirmed
                else review_only_primary_findings
            )
        target_list.append(normalized_finding)

    def _try_json(value, default):
        if value is None:
            return default
        if isinstance(value, (list, dict)):
            return value
        try:
            return json.loads(value)
        except Exception:
            return default

    normalized_api_endpoints = []
    for item in api_endpoints or []:
        normalized_api_endpoints.append(
            {
                **item,
                "auth_signals": _try_json(item.get("auth_signals"), []),
                "query_params": _try_json(item.get("query_params"), []),
                "body_fields": _try_json(item.get("body_fields"), []),
                "param_sources": _try_json(item.get("param_sources"), {}),
                "response_field_signals": _try_json(item.get("response_field_signals"), []),
                "test_hints": _try_json(item.get("test_hints"), {}),
                "source_kinds": _try_json(item.get("source_kinds"), []),
                "sources": _try_json(item.get("sources"), []),
            }
        )
    normalized_dependencies = []
    for item in dependencies or []:
        normalized_dependencies.append(
            {
                **item,
                "detection_sources": _try_json(item.get("detection_sources"), []),
                "evidence": _try_json(item.get("evidence"), []),
                "usage_evidence": _try_json(item.get("usage_evidence"), []),
            }
        )
    normalized_dependency_advisories = []
    for item in dependency_advisories or []:
        normalized_dependency_advisories.append(
            {
                **item,
                "affected_versions": _try_json(item.get("affected_versions"), []),
            }
        )

    render_context = {
        "project_name": project_name,
        "date": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "scan_profile": scan_profile or {},
        "query_plan": query_plan or {},
        "api_inventory_summary": api_inventory_summary or {},
        "dependency_inventory_summary": dependency_inventory_summary or {},
        "api_endpoints": normalized_api_endpoints,
        "dependencies": normalized_dependencies,
        "dependency_advisories": normalized_dependency_advisories,
        "path_category_counts": dict(sorted(path_category_counts.items(), key=lambda kv: (-kv[1], kv[0]))),
        "boundary_reason_counts": dict(sorted(boundary_reason_counts.items(), key=lambda kv: (-kv[1], kv[0]))),
        "verification_overview": {
            "total": verification_total,
            "with_summary": verification_with_summary_count,
            "with_evidence": verification_with_evidence_count,
            "with_verified_at": verification_with_verified_at_count,
            "with_structured_local_repro": verification_with_structured_local_repro_count,
        },
        "verification_status_counts": dict(
            sorted(verification_status_counts.items(), key=lambda kv: (-kv[1], kv[0]))
        ),
        "verification_method_counts": dict(
            sorted(verification_method_counts.items(), key=lambda kv: (-kv[1], kv[0]))
        ),
        "verification_local_repro_counts": dict(
            sorted(verification_local_repro_counts.items(), key=lambda kv: (-kv[1], kv[0]))
        ),
        "verification_confidence_bucket_counts": dict(
            sorted(verification_confidence_bucket_counts.items(), key=lambda kv: (-kv[1], kv[0]))
        ),
        "confirmed_primary_findings": confirmed_primary_findings,
        "review_only_primary_findings": review_only_primary_findings,
        "confirmed_secret_findings": confirmed_secret_findings,
        "review_only_secret_findings": review_only_secret_findings,
        "failed_findings": failed_findings,
        "pre_ignored_findings": pre_ignored_findings,
        "dedup_grouped_findings": dedup_grouped_findings,
    }
    rendered = template.render(**render_context)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8") as f:
        f.write(rendered)
    print(f"[Reporter] 报告已写入 {output_path}")

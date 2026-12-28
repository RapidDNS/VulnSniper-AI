"""Normalize stored findings into list/repro fields."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict
from urllib.parse import urlparse

from repro_note import denormalize_dest_name, extract_repro_fields, strip_transport_noise

_POC_KEYS = (
    "入口",
    "访问",
    "无害示例",
    "输入",
    "输出",
    "根因",
    "触发",
    "脚本",
    "说明",
)
_POC_LINE_RE = re.compile(
    r"^【(" + "|".join(_POC_KEYS) + r")】\s*(.*)$",
    re.MULTILINE,
)
_SEV_RANK = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Info": 0}


def parse_poc_fields(poc: str) -> Dict[str, str]:
    fields: Dict[str, str] = {}
    for match in _POC_LINE_RE.finditer(str(poc or "")):
        fields[match.group(1)] = match.group(2).strip()
    return fields


def domain_from_project(project: str) -> str:
    url = denormalize_dest_name(project)
    if url.startswith(("http://", "https://")):
        return urlparse(url).netloc.lower()
    text = str(project or "").strip()
    if "__" in text:
        return text.split("__", 1)[-1].lower()
    return text.lower()


def site_url_from_project(project: str) -> str:
    url = denormalize_dest_name(project)
    if url.startswith(("http://", "https://")):
        return url
    domain = domain_from_project(project)
    return f"https://{domain}" if domain else ""


def load_json(value: Any) -> Any:
    if isinstance(value, (dict, list)):
        return value
    text = str(value or "").strip()
    if not text:
        return {}
    try:
        return json.loads(text)
    except Exception:
        return {}


def severity_rank(severity: str) -> int:
    return _SEV_RANK.get(str(severity or ""), 0)


def build_record(db_path: Path, row: Dict[str, Any]) -> Dict[str, Any]:
    project = str(row.get("project") or db_path.parent.parent.name)
    pack = load_json(row.get("fact_pack"))
    poc_fields = parse_poc_fields(str(row.get("poc") or ""))
    finding = {
        "project": project,
        "project_name": project,
        "file_path": row.get("file_path") or "",
        "relative_file_path": row.get("file_path") or "",
        "fact_pack": pack if isinstance(pack, dict) else {},
        "code_snippet": "",
        "embed_urls": [],
    }
    result = {
        "entry_url": poc_fields.get("入口", ""),
        "input_source": poc_fields.get("输入", ""),
        "output_sink": poc_fields.get("输出", ""),
        "root_cause": poc_fields.get("根因", ""),
        "trigger_path": poc_fields.get("触发", ""),
        "poc": row.get("poc") or "",
        "reasoning_chain": row.get("reasoning_chain") or "",
        "file_path": row.get("file_path") or "",
        "vuln_type": row.get("vuln_type") or "",
    }
    repro = extract_repro_fields(finding, result)
    if poc_fields.get("访问"):
        repro["demo_url"] = poc_fields["访问"]
        repro["visit_url"] = poc_fields["访问"]
    if poc_fields.get("无害示例"):
        repro["demo_input"] = poc_fields["无害示例"]
    if poc_fields.get("入口"):
        repro["entry_url"] = poc_fields["入口"]
    run_id = db_path.parent.name
    domain = domain_from_project(project)
    site_url = repro.get("site_url") or site_url_from_project(project)
    reasoning = strip_transport_noise(str(row.get("reasoning_chain") or ""))
    poc = strip_transport_noise(str(row.get("poc") or ""))
    search_parts = [
        domain,
        site_url,
        str(row.get("vuln_type") or ""),
        str(row.get("file_path") or ""),
        str(row.get("severity") or ""),
        repro.get("entry_url") or "",
        repro.get("demo_url") or "",
        repro.get("demo_input") or "",
        repro.get("input_source") or "",
        repro.get("output_sink") or "",
        repro.get("root_cause") or "",
        repro.get("trigger_path") or "",
        poc,
        reasoning,
        str(row.get("verification_status") or ""),
        str(row.get("analysis_status") or ""),
    ]
    return {
        "db_path": str(db_path),
        "row_id": int(row.get("id") or 0),
        "project": project,
        "domain": domain,
        "site_url": site_url,
        "run_id": run_id,
        "scanned_at": run_id,
        "vuln_type": str(row.get("vuln_type") or "未分类"),
        "severity": str(row.get("severity") or "Low"),
        "score": int(row.get("confidence_score") or 0),
        "file_path": str(row.get("file_path") or ""),
        "analysis_status": str(row.get("analysis_status") or ""),
        "verification_status": str(row.get("verification_status") or ""),
        "exploitable": 1 if row.get("exploitable") else 0,
        "entry_url": repro.get("entry_url") or site_url,
        "visit_url": repro.get("visit_url") or repro.get("entry_url") or site_url,
        "demo_url": repro.get("demo_url") or repro.get("visit_url") or site_url,
        "demo_input": repro.get("demo_input") or "",
        "input_source": repro.get("input_source") or "",
        "output_sink": repro.get("output_sink") or "",
        "root_cause": repro.get("root_cause") or "",
        "trigger_path": repro.get("trigger_path") or "",
        "poc": poc,
        "reasoning": reasoning,
        "verification_summary": str(row.get("verification_summary") or ""),
        "rule_id": str(row.get("rule_id") or ""),
        "sink": str(pack.get("sink") or "") if isinstance(pack, dict) else "",
        "sink_kind": str(pack.get("sink_arg_kind") or "") if isinstance(pack, dict) else "",
        "search_text": " ".join(part for part in search_parts if part),
        "workspace": str(db_path.parent),
        "local_repro": str(row.get("local_repro") or ""),
        "qualification": str(row.get("qualification") or ""),
        "fact_pack": json.dumps(pack, ensure_ascii=False) if pack else "",
    }

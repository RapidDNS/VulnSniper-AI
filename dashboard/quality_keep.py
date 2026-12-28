"""Keep only closed, verified, exploitable findings for the results console."""

from __future__ import annotations

import json
from typing import Any, Dict, Tuple

from dashboard.finding_md import restore_poc_text
from fact_pack import (
    DIRECT_SOURCE_KINDS,
    _OVERLAY_RULE_IDS,
    _canonicalize_issue,
    effective_filter_present,
    issue_label,
)

KEEP_VERIFICATION = {"structurally_verified", "locally_verified"}
WEAK_KINDS = {"dom_attr", "form_value", "ident", "unknown", "constant", "sink_only"}
CLOSED_FAMILIES = {
    "DOM HTML 写入",
    "开放跳转",
    "动态代码执行",
    "postMessage",
    "硬编码密钥",
    "JSBridge",
    "javascript: URI",
    "可控 URL 写入",
    "出站请求",
    "原型污染",
}


def _pack(row: Dict[str, Any]) -> Dict[str, Any]:
    raw = row.get("fact_pack")
    if isinstance(raw, dict):
        return raw
    try:
        data = json.loads(raw or "{}")
    except json.JSONDecodeError:
        return {}
    return data if isinstance(data, dict) else {}


def family_of(row: Dict[str, Any], pack: Dict[str, Any] | None = None) -> str:
    pack = pack if pack is not None else _pack(row)
    family = _canonicalize_issue(str(row.get("vuln_type") or "")) or _canonicalize_issue(str(row.get("rule_id") or ""))
    if family:
        return family
    return issue_label({"rule_id": row.get("rule_id"), "vuln_type": row.get("vuln_type"), "fact_pack": pack})


def decide_keep(row: Dict[str, Any]) -> Tuple[bool, str]:
    if str(row.get("analysis_status") or "") != "ok":
        return False, "analysis_not_ok"
    if str(row.get("verification_status") or "") not in KEEP_VERIFICATION:
        return False, str(row.get("verification_status") or "unverified")
    if not row.get("exploitable"):
        return False, "not_exploitable"
    pack = _pack(row)
    family = family_of(row, pack)
    vtype = str(row.get("vuln_type") or "")
    rule = str(row.get("rule_id") or "")
    kind = str(pack.get("sink_arg_kind") or row.get("sink_kind") or "")
    poc = restore_poc_text(row.get("poc") or "")
    severity = str(row.get("severity") or "Low")
    if not family or family == "未闭合链路":
        return False, "no_family"
    if vtype in {"js/html-parse-sink", "js/nearby-source-sink", "js/source-to-sink-same-function"}:
        return False, "overlay_as_type"
    if effective_filter_present(pack):
        return False, "filtered"
    template = poc.startswith("【入口】") and "【无害示例】" in poc
    if family == "DOM HTML 写入" and kind in WEAK_KINDS and (template or len(poc) < 280):
        return False, f"weak_html:{kind or 'empty'}"
    if rule in _OVERLAY_RULE_IDS and family == "DOM HTML 写入" and kind not in DIRECT_SOURCE_KINDS:
        return False, "overlay_html"
    if family == "DOM HTML 写入" and vtype == "js/xss-through-dom" and kind in WEAK_KINDS:
        return False, "detector_html_weak"
    blob = (poc + " " + vtype).lower()
    if family == "开放跳转":
        if "evil" in blob or "return_url" in blob or "@" in poc or "redirect" in blob:
            return True, "开放跳转"
        if template:
            return False, "redirect_template"
    if family in {"动态代码执行", "postMessage"}:
        if "postmessage" in blob or "eval" in blob or "targetorigin" in blob:
            return True, family
    if family == "硬编码密钥" and len(poc) >= 180:
        return True, "硬编码密钥"
    if severity in {"Low", "Info"} and family not in {"硬编码密钥", "动态代码执行"}:
        if "oauth" in vtype.lower():
            return True, "postMessage"
        return False, "low"
    if severity in {"Critical", "High", "Medium"}:
        if len(poc) < 80:
            return False, "thin_poc"
        if family == "DOM HTML 写入" and (not template) and len(poc) >= 200:
            return True, "DOM HTML 写入"
        if family not in CLOSED_FAMILIES:
            return False, "odd_family"
        if family == "DOM HTML 写入":
            return True, "DOM HTML 写入"
        return True, family
    return False, "drop"

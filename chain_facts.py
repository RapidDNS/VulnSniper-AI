# chain_facts.py
"""从命中片段抽出 source / sink / 过滤 事实，供 Jev 按漏洞链路原理判断。"""

from __future__ import annotations

import re
from typing import Any, Dict, List

SOURCE_PATTERNS: List[tuple[str, str]] = [
    (r"location\.(hash|search|href)", "url"),
    (r"document\.(URL|documentURI|referrer|cookie)", "document"),
    (r"window\.name", "window.name"),
    (r"(?:event|e|msg|message)\.data", "postMessage.data"),
    (r"URLSearchParams|searchParams", "query"),
    (r"localStorage|sessionStorage", "storage"),
    (r"\.value\b", "form.value"),
    (r"getAttribute\s*\(|dataset\.", "dom-attr"),
    (r"innerText|textContent", "dom-text"),
]

SINK_PATTERNS: List[tuple[str, str]] = [
    (r"\beval\s*\(|new\s+Function\s*\(", "code-exec"),
    (r"innerHTML|outerHTML|insertAdjacentHTML|srcdoc|dangerouslySetInnerHTML|v-html|parseFromString|createContextualFragment", "html-sink"),
    (r"document\.write", "document.write"),
    (r"postMessage\s*\(", "postMessage"),
    (r"location(?:\.href)?\s*=|location\.(assign|replace)|window\.open|\.(?:href|src|action)\s*=", "navigation"),
    (r"setAttribute\s*\(\s*['\"](?:href|src|srcdoc|action|on\w+)", "navigation"),
    (
        r"(?:WeixinJSBridge|JSBridge)\.\w+\s*\("
        r"|webkit\.messageHandlers\.\w+\.postMessage\s*\("
        r"|\bmqq\.\w+(?:\.\w+)?\s*\("
        r"|milo\.(?:loader|loginStatus)\.\w+\s*\(",
        "jsbridge",
    ),
    (r"import\s*\(|new\s+Worker|serviceWorker\.register", "loader"),
    (r"defaultsDeep|lodash\.merge|jQuery\.extend\s*\(\s*true|Object\.setPrototypeOf", "proto-gadget"),
    (r"\[(?:['\"]__proto__['\"]|key|k|prop|name)\]\s*=", "proto-assign"),
]

FILTER_PATTERNS: List[tuple[str, str]] = [
    (r"DOMPurify\.sanitize|sanitize(?:Html)?\s*\(|escapeHtml|encodeForHtml", "html-sanitize"),
    (r"encodeURIComponent|encodeURI\s*\(", "url-encode"),
    (r"(?:event|e|msg|message)\.origin\s*(?:===|==|!==|!=)", "origin-equals"),
    (r"textContent\s*=|innerText\s*=", "text-sink-not-html"),
    (r"TrustedTypes|setHTML\s*\(", "trusted-types"),
]

ORIGIN_HELPER_RE = re.compile(
    r"is(?:Legal|Safe|Valid|Trusted)\w*\s*\("
    r"|check(?:Origin|Source|Url|Host)\s*\("
    r"|is\w{0,24}(?:Origin|Domain|Host)\s*\(",
    re.I,
)
ORIGIN_PARENT_ALLOWLIST_RE = re.compile(
    r"(?:whiteDomain|trustedDomains|allowedOrigins|allowlist|whitelist)"
    r"|endsWith\s*\(\s*['\"][^'\"]*\."
    r"|indexOf\s*\(\s*['\"][^'\"]*\.",
    re.I,
)
ORIGIN_EQUALS_RE = re.compile(r"(?:event|e|msg|message)\.origin\s*(?:===|==|!==|!=)")
JSBRIDGE_ATTACKER_ARG_RE = re.compile(
    r"(?:WeixinJSBridge|JSBridge|\bmqq\.|webkit\.messageHandlers)[^\n]{0,200}"
    r"(?:location\.(?:hash|search|href)|(?:event|e|msg|message)\.data|URLSearchParams)",
    re.I,
)
LITERAL_MERGE_RE = re.compile(r"(?:merge|extend|defaultsDeep)\s*\(\s*\{", re.I)
PROTO_HASOWN_RE = re.compile(r"Object\.prototype\.hasOwnProperty|__esModule")

WILDCARD_POSTMESSAGE = re.compile(r"postMessage\s*\([^)]*,\s*['\"]\*['\"]")
CONSTANT_HTML_ASSIGN = re.compile(
    r"""(?:innerHTML|outerHTML|srcdoc)\s*=\s*(['"`])(?:(?!\1|\$\{).)*\1""",
    re.IGNORECASE | re.DOTALL,
)
WEBPACK_NOISE = re.compile(r"__webpack_require__|webpackJsonp|webpackChunk|installedModules")


def _hits(text: str, patterns: List[tuple[str, str]]) -> List[str]:
    found: List[str] = []
    for regex, label in patterns:
        if re.search(regex, text, re.IGNORECASE):
            found.append(label)
    return found


def _origin_kind(blob: str) -> str:
    if ORIGIN_EQUALS_RE.search(blob):
        return "origin-equals"
    if ORIGIN_PARENT_ALLOWLIST_RE.search(blob):
        return "parent-domain-allowlist"
    if ORIGIN_HELPER_RE.search(blob):
        return "origin-helper-call-body-not-shown"
    return "none"


def extract_chain_facts(
    finding: Dict[str, Any],
    *,
    evidence: str | None = None,
) -> Dict[str, Any]:
    """对 Jev 证据包做标记。evidence 应是完整函数/helper，不要截断后再提取。"""
    snippet = evidence if evidence is not None else str(finding.get("code_snippet") or "")
    message = str(finding.get("message") or "")
    blob = snippet + "\n" + message
    sources = _hits(blob, SOURCE_PATTERNS)
    sinks = _hits(blob, SINK_PATTERNS)
    filters = _hits(blob, FILTER_PATTERNS)
    origin_kind = _origin_kind(blob)
    callers = finding.get("callers") or []
    if isinstance(callers, str):
        callers = [callers]
    from fact_pack import ATTACKER_SINK_ARG_KINDS, extract_sink_argument

    sink_arg = extract_sink_argument(snippet, str(finding.get("rule_id") or ""))
    has_attacker_source = sink_arg.get("kind") in ATTACKER_SINK_ARG_KINDS
    return {
        "sources_in_window": sources,
        "sinks_in_window": sinks,
        "filters_in_window": filters,
        "sources": sources,
        "sinks": sinks,
        "filters": filters,
        "sink_arg_kind": sink_arg.get("kind") or "unknown",
        "sink_arg": (sink_arg.get("arg") or "")[:400],
        "has_attacker_source": has_attacker_source,
        "has_dangerous_sink": bool(sinks),
        "has_filter": bool(filters),
        "origin_check_kind": origin_kind,
        "origin_helper_is_not_a_tight_check": origin_kind
        in {"origin-helper-call-body-not-shown", "parent-domain-allowlist"},
        "jsbridge_args_look_attacker": bool(JSBRIDGE_ATTACKER_ARG_RE.search(blob)),
        "merge_looks_literal": bool(LITERAL_MERGE_RE.search(blob)),
        "prototype_hasown_noise": bool(PROTO_HASOWN_RE.search(blob)),
        "wildcard_postmessage": bool(WILDCARD_POSTMESSAGE.search(blob)),
        "constant_html_assign": bool(CONSTANT_HTML_ASSIGN.search(snippet)),
        "webpack_or_bundler": bool(WEBPACK_NOISE.search(blob)),
        "snippet_truncated": False,
        "callers": [str(c) for c in callers],
        "file": finding.get("relative_file_path") or finding.get("file_path") or "",
        "path_category": finding.get("path_category") or "",
        "rule_id": finding.get("rule_id") or "",
        "static_message": message,
        "code": snippet or "[no snippet]",
        "evidence_note": (
            "code is the local function/statement around the hit plus helper bodies. "
            "Packed one-liners send that local unit, not the outer IIFE. "
            "A parent-domain/suffix allowlist is sibling-origin trust and bypassable. "
            "A native/JS bridge is a vuln only if attacker data is an argument. "
            "Object.prototype.hasOwnProperty / Babel setPrototypeOf(class) is not prototype pollution."
        ),
        "principle": (
            "A vulnerability exists if attacker-controlled data is the sink argument "
            "and checks are missing or bypassable. "
            "Source and sink co-occurring in a window is not a vulnerability. "
            "Sink presence alone is not a vulnerability. "
            "Judge using the full containing function and helper implementations provided."
        ),
    }

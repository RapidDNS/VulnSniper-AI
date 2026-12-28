"""客户端漏洞最小验证闭环。

基于 CodeQL finding 与 AI 研判结果，生成统一的本地验证字段。
当前仅覆盖客户端问题，不做服务端验证或外部在线验证。
"""

import base64
import datetime
import json
import re
from typing import Any, Dict


DOM_SINK_KEYWORDS = (
    "innerhtml",
    "outerhtml",
    "insertadjacenthtml",
    "dangerouslysetinnerhtml",
    "v-html",
    "srcdoc",
    "createcontextualfragment",
    "parsefromstring",
)

DOM_SOURCE_KEYWORDS = (
    "location.search",
    "location.hash",
    "location.href",
    "document.url",
    "document.documenturi",
    "event.data",
    "window.name",
    "localstorage",
    "sessionstorage",
)

DOM_TEXT_SOURCE_KEYWORDS = (
    ".value",
    "textcontent",
    "innertext",
    "innerhtml",
    "getattribute(",
    "dataset.",
)

MESSAGE_CHANNEL_KEYWORDS = (
    "postmessage",
    "addEventListener('message')",
    'addEventListener("message")',
    ".onmessage",
    "event.origin",
    "event.source",
    "messageport",
)

MESSAGE_SENSITIVE_KEYWORDS = (
    "gettoken",
    "accesstoken",
    "oauth",
    "cookie",
    "setcookie",
    "deletecookie",
    "signmessage",
    "signedmessage",
    "signature",
    "personal_sign",
    "eth_sign",
    "signtypeddata",
    "publickey",
    "wallet",
    "transfer",
    "offramp",
)

SIGNATURE_BRIDGE_KEYWORDS = (
    "signmessage",
    "signedmessage",
    "signature",
    "personal_sign",
    "eth_sign",
    "signtypeddata",
    "requestsignature",
)

HEADER_NAME_KEYWORDS = (
    "authorization",
    "bearer",
    "x-mts-ssid",
    "x-auth-token",
    "x-access-token",
    "x-api-key",
    "cookie",
)

HEADER_ASSIGNMENT_KEYWORDS = (
    "headers",
    "setrequestheader",
    "axios.create",
    "interceptors.request",
    "config.headers",
    "request.headers",
)

HEADER_TRANSPORT_KEYWORDS = (
    "fetch(",
    "axios(",
    "axios.",
    "xmlhttprequest",
    "superagent",
    "$http",
)

SANITIZER_KEYWORDS = (
    "dompurify",
    "sanitize(",
    "sanitizehtml",
    "escapehtml",
    "encodeforhtml",
    "trustedtypes",
)
SANITIZER_CALL_RE = re.compile(
    r"DOMPurify\.sanitize\s*\(|\bsanitize(?:Html|HTML)?\s*\(|\bescapeHtml\s*\(|"
    r"\bencodeForHtml\s*\(|trustedtypes|\.sanitize\s*\(",
    re.IGNORECASE,
)
SINK_LINE_RE = re.compile(
    r"innerHTML|outerHTML|insertAdjacentHTML|document\.write|srcdoc|dangerouslySetInnerHTML|v-html|parseFromString|createContextualFragment",
    re.IGNORECASE,
)
ORIGIN_CHECK_RE = re.compile(
    r"(?:event|e|msg|message)\.(?:origin|source)\b",
    re.IGNORECASE,
)
MESSAGE_LISTEN_RE = re.compile(
    r"addEventListener\s*\(\s*['\"]message['\"]|\.onmessage\s*=",
    re.IGNORECASE,
)
SANITIZER_NEAR_SINK_WINDOW = 8

SECRET_LITERAL_RE = re.compile(r"""['"`]([^'"`\n]{8,})['"`]""")
JWT_RE = re.compile(r"\beyJ[a-zA-Z0-9_-]*\.[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+\b")
BROAD_TARGET_ORIGIN_RE = re.compile(r"""postMessage\s*\([\s\S]{0,300}?,\s*['"]\*['"]""", re.IGNORECASE)
CLIENT_RULE_PREFIXES = ("js/", "javascript/")
CONFIRMED_VERIFICATION_STATUSES = {"locally_verified", "structurally_verified"}
ALERTABLE_VERIFICATION_STATUSES = CONFIRMED_VERIFICATION_STATUSES
_CHAIN_FAMILIES = {
    "dom_xss",
    "open_redirect",
    "code_exec",
    "jsbridge",
    "javascript_uri",
    "url_write",
    "exfil",
}
# Verifier families only. finding["issue_family"] is a dedup token
# (js_open_redirect, js_nearby_source) and must not short-circuit this map.
_VERIFIER_FAMILIES = _CHAIN_FAMILIES | {
    "postmessage",
    "token_exposure",
    "hardcoded_secret",
    "hardcoded_credential",
    "prototype_pollution",
    "css_injection",
}
_FAMILY_BY_ISSUE = {
    "DOM HTML 写入": "dom_xss",
    "开放跳转": "open_redirect",
    "动态代码执行": "code_exec",
    "JSBridge": "jsbridge",
    "javascript: URI": "javascript_uri",
    "postMessage": "postmessage",
    "可控 URL 写入": "url_write",
    "出站请求": "exfil",
    "原型污染": "prototype_pollution",
    "硬编码密钥": "hardcoded_secret",
    "CSS 注入": "css_injection",
}


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _jsonify_if_needed(value: Any) -> str:
    if isinstance(value, (dict, list)):
        return json.dumps(value, ensure_ascii=False)
    if value is None:
        return ""
    return str(value)


def build_verification_fields(
    *,
    verification_status: str = "not_applicable",
    verification_method: str = "none",
    verification_confidence: int = 0,
    verification_summary: str = "",
    verification_evidence: Any = "",
    local_repro: Any = "",
    verified_at: str | None = None,
) -> Dict[str, Any]:
    return {
        "verification_status": verification_status,
        "verification_method": verification_method,
        "verification_confidence": int(verification_confidence or 0),
        "verification_summary": verification_summary,
        "verification_evidence": _jsonify_if_needed(verification_evidence),
        "local_repro": _jsonify_if_needed(local_repro),
        "verified_at": verified_at,
    }


def is_client_finding(finding: Dict[str, Any]) -> bool:
    query_mode = str(finding.get("query_mode", "") or "").lower()
    if query_mode == "client":
        return True
    rule_id = str(finding.get("rule_id", "") or "").lower()
    return rule_id.startswith(CLIENT_RULE_PREFIXES)


def skipped_client_verification(summary: str) -> Dict[str, Any]:
    return build_verification_fields(
        verification_status="skipped",
        verification_method="client_static_verifier",
        verification_confidence=0,
        verification_summary=summary,
        verification_evidence={"reason": summary},
        local_repro={
            "plan_id": "client_verification_skipped",
            "family": "client_generic",
            "entry_file": "",
            "execution_state": "skipped",
            "steps": [],
            "success_criteria": [],
            "observed_signals": [summary],
            "failure_criteria": ["当前记录未进入稳定客户端验证流程。"],
        },
        verified_at=_utc_now(),
    )


def _collect_keyword_hits(text: str, keywords: tuple[str, ...]) -> list[str]:
    lowered = text.lower()
    return [keyword for keyword in keywords if keyword in lowered]


def _strip_js_comments(text: str) -> str:
    without_block = re.sub(r"/\*[\s\S]*?\*/", "", text or "")
    lines = []
    for line in without_block.splitlines():
        stripped = re.sub(r"//.*?$", "", line)
        lines.append(stripped)
    return "\n".join(lines)


def _sanitizer_hits_near_sink(snippet: str) -> list[str]:
    """只认 sink 附近的净化调用，忽略注释或文件其它位置的 sanitize 字样。"""
    code = _strip_js_comments(snippet)
    lines = code.splitlines()
    sink_lines = [idx for idx, line in enumerate(lines) if SINK_LINE_RE.search(line)]
    if not sink_lines:
        return []
    hits: list[str] = []
    for idx, line in enumerate(lines):
        match = SANITIZER_CALL_RE.search(line)
        if not match:
            continue
        if any(abs(idx - sink_idx) <= SANITIZER_NEAR_SINK_WINDOW for sink_idx in sink_lines):
            hits.append(match.group(0).strip())
    return _unique(hits)


def _origin_check_in_code(snippet: str) -> bool:
    return bool(ORIGIN_CHECK_RE.search(_strip_js_comments(snippet)))


def _message_listener_in_code(snippet: str) -> bool:
    return bool(MESSAGE_LISTEN_RE.search(_strip_js_comments(snippet)))


def _truncate_snippet(snippet: str, limit: int = 1200) -> str:
    cleaned = (snippet or "").strip()
    if len(cleaned) <= limit:
        return cleaned
    return cleaned[:limit] + "...[truncated]"


def _guess_client_family(finding: Dict[str, Any]) -> str:
    issue_family = str(finding.get("issue_family", "") or "").lower()
    if issue_family in _VERIFIER_FAMILIES:
        return issue_family

    rule_id = str(finding.get("rule_id", "") or "").lower()
    if "prototype" in rule_id and "pollution" in rule_id:
        return "prototype_pollution"
    try:
        from fact_pack import issue_label

        mapped = _FAMILY_BY_ISSUE.get(issue_label(finding) or "")
        if mapped:
            return mapped
    except Exception:
        pass

    if "redirect" in rule_id or "navigation" in rule_id or "url-redirection" in rule_id:
        return "open_redirect"
    if "jsbridge" in rule_id or "javascript-uri" in rule_id:
        return "jsbridge" if "jsbridge" in rule_id else "javascript_uri"
    if "postmessage" in rule_id or "origin" in rule_id or "hostname-regexp" in rule_id or "url-substring" in rule_id or "suffix-check" in rule_id:
        return "postmessage"
    if "request-forgery" in rule_id or "request_forgery" in rule_id:
        return "exfil"
    if "jwt" in rule_id or "token" in rule_id or "header" in rule_id:
        return "token_exposure"
    if "xss" in rule_id or "html" in rule_id or "dom" in rule_id or "jquery" in rule_id:
        return "dom_xss"
    if "hardcoded" in rule_id or "secret" in rule_id or "credential" in rule_id:
        return "hardcoded_secret"
    return "client_generic"


def _closed_unfiltered_chain(finding: Dict[str, Any], result: Dict[str, Any]) -> bool:
    if not bool(result.get("exploitable", False)):
        return False
    from fact_pack import attach_fact_pack, chain_source_reaches_sink, effective_filter_present

    if not isinstance(finding.get("fact_pack"), dict):
        attach_fact_pack(finding)
    facts = finding.get("fact_pack") if isinstance(finding.get("fact_pack"), dict) else {}
    facts = facts or {}
    if effective_filter_present(facts):
        return False
    if chain_source_reaches_sink(facts, finding):
        return True
    rule = str(finding.get("rule_id") or "")
    kind = str(facts.get("sink_arg_kind") or "")
    if "xss-through-dom" in rule and kind in {"form_value", "dom_attr"} and not facts.get("co_occurrence_only"):
        return True
    return False


def is_confirmed_verification_status(value: Any) -> bool:
    return str(value or "").strip().lower() in CONFIRMED_VERIFICATION_STATUSES


def is_alertable_verification_status(value: Any) -> bool:
    """飞书推送：仅推模型已完成且静态复核确认的结论。未验证/误报不推。"""
    return str(value or "").strip().lower() in ALERTABLE_VERIFICATION_STATUSES


def _unique(items: list[Any]) -> list[Any]:
    ordered: list[Any] = []
    for item in items:
        if item in ordered:
            continue
        ordered.append(item)
    return ordered


def _base64url_decode(value: str) -> bytes:
    padding = "=" * ((4 - len(value) % 4) % 4)
    return base64.urlsafe_b64decode(value + padding)


def _offline_decode_jwt(token: str) -> Dict[str, Any] | None:
    parts = token.split(".")
    if len(parts) != 3:
        return None
    try:
        header = json.loads(_base64url_decode(parts[0]).decode("utf-8"))
        payload = json.loads(_base64url_decode(parts[1]).decode("utf-8"))
    except Exception:
        return None

    interesting_claims = {
        key: payload.get(key)
        for key in ("aud", "sub", "iss", "jti", "exp", "iat", "nbf", "scope", "client_id", "typ")
        if key in payload
    }
    return {
        "token_preview": token[:18] + "...",
        "header": header,
        "payload": interesting_claims or payload,
    }


def _contains_any(text: str, keywords: tuple[str, ...]) -> bool:
    lowered = text.lower()
    return any(keyword in lowered for keyword in keywords)


def _signal_flags(finding: Dict[str, Any], result: Dict[str, Any], snippet: str) -> Dict[str, Any]:
    combined_text = " ".join(
        [
            str(finding.get("rule_id", "") or ""),
            str(finding.get("message", "") or ""),
            str(result.get("reasoning_chain", "") or ""),
            snippet,
        ]
    )
    combined_lower = combined_text.lower()

    jwt_candidates = _unique([match.group(0) for match in JWT_RE.finditer(combined_text)])[:5]
    decoded_jwts = [decoded for decoded in (_offline_decode_jwt(token) for token in jwt_candidates) if decoded]

    origin_in_code = _origin_check_in_code(snippet)
    listener_in_code = _message_listener_in_code(snippet)
    has_missing_origin_check = listener_in_code and not origin_in_code
    has_missing_source_check = listener_in_code and not origin_in_code
    has_broad_target_origin = bool(BROAD_TARGET_ORIGIN_RE.search(snippet)) or any(
        marker in combined_lower
        for marker in (
            "broad-target-origin",
            "broad target origin",
            "targetorigin '*'",
            "target origin '*'",
        )
    )

    header_names = _collect_keyword_hits(combined_text, HEADER_NAME_KEYWORDS)
    header_assignments = _collect_keyword_hits(combined_text, HEADER_ASSIGNMENT_KEYWORDS)
    header_transports = _collect_keyword_hits(combined_text, HEADER_TRANSPORT_KEYWORDS)
    token_keywords = _collect_keyword_hits(
        combined_text,
        ("jwt", "token", "bearer", "authorization", "x-mts-ssid", "access token", "refresh token"),
    )
    dom_text_sources = _collect_keyword_hits(combined_text, DOM_TEXT_SOURCE_KEYWORDS)
    sanitizer_hits = _sanitizer_hits_near_sink(snippet)
    rule_id = str(finding.get("rule_id", "") or "").lower()

    return {
        "dom_sinks": _collect_keyword_hits(combined_text, DOM_SINK_KEYWORDS),
        "dom_sources": _collect_keyword_hits(combined_text, DOM_SOURCE_KEYWORDS),
        "dom_text_sources": dom_text_sources,
        "has_dom_text_reinterpretation": bool(dom_text_sources and _collect_keyword_hits(combined_text, DOM_SINK_KEYWORDS)),
        "sanitizer_hits": sanitizer_hits,
        "has_sanitizer": bool(sanitizer_hits),
        "message_channels": _collect_keyword_hits(combined_text, MESSAGE_CHANNEL_KEYWORDS),
        "message_sensitive_ops": _collect_keyword_hits(combined_text, MESSAGE_SENSITIVE_KEYWORDS),
        "signature_bridge_signals": _collect_keyword_hits(combined_text, SIGNATURE_BRIDGE_KEYWORDS),
        "secret_literals": [match.group(1) for match in SECRET_LITERAL_RE.finditer(snippet)][:5],
        "jwt_candidates": jwt_candidates,
        "decoded_jwts": decoded_jwts,
        "header_names": header_names,
        "header_assignments": header_assignments,
        "header_transports": header_transports,
        "token_keywords": token_keywords,
        "has_header_injection_chain": bool(header_names and (header_assignments or header_transports)),
        "has_header_logger_plan": bool(header_names or header_assignments or header_transports),
        "has_missing_origin_check": has_missing_origin_check,
        "has_missing_source_check": has_missing_source_check,
        "has_broad_target_origin": has_broad_target_origin,
        "has_signature_bridge": bool(_contains_any(combined_text, SIGNATURE_BRIDGE_KEYWORDS)),
        "is_xss_through_dom_rule": "xss-through-dom" in rule_id,
        "is_broad_target_origin_rule": "broad-target-origin" in rule_id,
        "is_missing_origin_check_rule": "missing-origin-check" in rule_id,
    }


def _normalize_family_with_signals(family: str, signals: Dict[str, Any]) -> str:
    """Promote generic slices from window signals.

    Do not steal a closed navigation/HTML/code-exec family just because the
    same window also has a message listener or the word token. JWT-in-header
    slices often canonicalize to exfil via fetch(); those may still promote.
    """
    if family == "prototype_pollution" or family in {
        "open_redirect",
        "code_exec",
        "jsbridge",
        "javascript_uri",
        "url_write",
        "dom_xss",
    }:
        return family
    if signals["message_channels"] or signals["has_missing_origin_check"] or signals["has_broad_target_origin"]:
        return "postmessage"
    if signals["decoded_jwts"] or signals["jwt_candidates"] or signals["token_keywords"]:
        return "token_exposure"
    return family


def _is_token_or_secret_candidate(finding: Dict[str, Any], family: str) -> bool:
    if family in {"token_exposure", "hardcoded_secret", "hardcoded_credential"}:
        return True

    rule_text = " ".join(
        [
            str(finding.get("rule_id", "") or ""),
            str(finding.get("message", "") or ""),
        ]
    ).lower()
    if "prototype" in rule_text and "pollution" in rule_text:
        return False
    return any(
        marker in rule_text
        for marker in (
            "jwt",
            "token",
            "authorization",
            "auth",
            "secret",
            "credential",
            "header",
            "cookie",
        )
    )


def _build_local_repro_plan(
    *,
    family: str,
    finding: Dict[str, Any],
    signals: Dict[str, Any],
    verification_status: str,
) -> Dict[str, Any]:
    file_path = str(finding.get("relative_file_path", finding.get("file_path", "")) or "")
    execution_state = {
        "locally_verified": "validated",
        "structurally_verified": "planned",
        "needs_manual_review": "manual_review_needed",
        "false_positive": "not_recommended",
    }.get(verification_status, "planned")

    observed_signals: list[str] = []
    if signals["dom_sinks"]:
        observed_signals.append("DOM sink: " + ", ".join(signals["dom_sinks"]))
    if signals["dom_sources"]:
        observed_signals.append("DOM source: " + ", ".join(signals["dom_sources"]))
    if signals["dom_text_sources"]:
        observed_signals.append("DOM 文本来源: " + ", ".join(signals["dom_text_sources"]))
    if signals["message_channels"]:
        observed_signals.append("消息通道: " + ", ".join(signals["message_channels"]))
    if signals["message_sensitive_ops"]:
        observed_signals.append("敏感消息能力: " + ", ".join(signals["message_sensitive_ops"]))
    if signals["has_missing_origin_check"]:
        observed_signals.append("命中缺少 origin 校验信号")
    if signals["has_missing_source_check"]:
        observed_signals.append("命中缺少 source 校验信号")
    if signals["has_broad_target_origin"]:
        observed_signals.append("命中 broad targetOrigin('*') 信号")
    if signals["signature_bridge_signals"]:
        observed_signals.append("签名桥信号: " + ", ".join(signals["signature_bridge_signals"]))
    if signals["header_names"]:
        observed_signals.append("请求头名称: " + ", ".join(signals["header_names"]))
    if signals["decoded_jwts"]:
        jwt_summaries = []
        for item in signals["decoded_jwts"]:
            payload = item.get("payload") or {}
            jwt_summaries.append(
                "JWT 离线解码成功: "
                + ", ".join(f"{key}={value}" for key, value in payload.items())
            )
        observed_signals.extend(jwt_summaries)
    if signals["sanitizer_hits"]:
        observed_signals.append("净化信号: " + ", ".join(signals["sanitizer_hits"]))

    if family == "dom_xss":
        steps = [
            {"step": 1, "action": "打开触发该前端逻辑的页面，并准备 query/hash/postMessage 等可控输入。"},
            {"step": 2, "action": "将可控输入替换为最小 HTML/脚本片段，观察是否进入 innerHTML 或同类 DOM sink。"},
            {"step": 3, "action": f"优先在 `{file_path}` 附近确认 source 到 sink 的传播是否存在过滤或编码。"},
        ]
        success_criteria = [
            "浏览器中可观察到可控内容进入 DOM sink。",
            "sink 前没有足以阻断执行的编码/白名单逻辑。",
        ]
    elif family == "postmessage":
        steps = [
            {"step": 1, "action": "搭建本地父/子窗口 HTML，使用不同 origin 模拟攻击窗口与目标窗口。"},
            {"step": 2, "action": "向目标窗口发送最小化 postMessage 载荷，并记录 event.origin、event.source、data.method。"},
            {"step": 3, "action": "若存在请求头/签名/Token 相关分支，给处理函数加 console logger 观察消息是否落到敏感路径。"},
            {"step": 4, "action": f"重点复核 `{file_path}` 内的消息监听、来源校验和消息返回逻辑。"},
        ]
        success_criteria = [
            "跨源窗口消息可在无 origin/source 校验前提下进入处理分支。",
            "消息可进一步触发敏感方法、签名返回或任意 targetOrigin 回传。",
        ]
    elif family in {"token_exposure", "hardcoded_secret", "hardcoded_credential"}:
        steps = [
            {"step": 1, "action": "在本地源码或 sourcemap 中提取命中的 JWT/token 字面量，先做离线解码，不连接真实服务。"},
            {"step": 2, "action": "在浏览器 DevTools 或本地最小 harness 中包装 fetch/axios/XMLHttpRequest，打印 Authorization 等请求头。"},
            {"step": 3, "action": "触发最小业务调用，确认前端是否把暴露 token 注入请求头。"},
            {"step": 4, "action": f"重点复核 `{file_path}` 的 token 来源、header 装配和请求发送位置。"},
        ]
        success_criteria = [
            "JWT 可完成离线解码并出现合理 header/payload 字段。",
            "header logger 能观察到 Authorization/X-* 头被静态暴露值或可控值注入请求。 ",
        ]
    elif family == "prototype_pollution":
        steps = [
            {"step": 1, "action": "确认可控属性名或路径是否真的能写入目标对象，而不是只停留在解析层。"},
            {"step": 2, "action": "在本地最小 harness 中补一个真实 gadget，验证污染后是否能影响业务逻辑、DOM、请求配置或安全边界。"},
            {"step": 3, "action": f"重点复核 `{file_path}` 中污染源、合并逻辑和潜在 gadget 是否在同一条可达链路上。"},
        ]
        success_criteria = [
            "污染原语可稳定写入目标对象或原型链。",
            "存在可观察的 gadget，能证明对业务逻辑或安全边界产生实际影响。",
        ]
    else:
        steps = [
            {"step": 1, "action": "打开对应前端页面并触发命中逻辑。"},
            {"step": 2, "action": "根据 AI 分析链补充输入、调用链和约束条件。"},
            {"step": 3, "action": "确认问题是否可在本地浏览器环境稳定复现。"},
        ]
        success_criteria = [
            "命中的危险路径可在本地稳定重放。",
            "风险结论不依赖额外未观测上下文。",
        ]

    return {
        "plan_id": f"{family}_minimal_local_validation",
        "family": family,
        "entry_file": file_path,
        "execution_state": execution_state,
        "recommended_tooling": ["browser-devtools", "local-html-harness"],
        "steps": steps,
        "success_criteria": success_criteria,
        "failure_criteria": ["若依赖额外线上上下文、账号权限或移动端容器能力，则回落为 needs_manual_review。"],
        "observed_signals": _unique(observed_signals),
    }


def _qualification_signals(finding: Dict[str, Any], snippet: str) -> tuple[bool, bool, str, str]:
    """Sink-argument facts from the snippet. AI prose must not count as a source."""
    pack = finding.get("fact_pack") if isinstance(finding.get("fact_pack"), dict) else None
    if pack:
        from fact_pack import chain_source_reaches_sink

        return (
            chain_source_reaches_sink(pack, finding),
            bool(pack.get("co_occurrence_only")),
            str(pack.get("secret_class") or ""),
            str(pack.get("postmessage_class") or ""),
        )
    from fact_pack import ATTACKER_SINK_ARG_KINDS, classify_postmessage, classify_secret, extract_sink_argument
    from chain_facts import SOURCE_PATTERNS, SINK_PATTERNS, _hits, _origin_kind

    sink = extract_sink_argument(snippet, str(finding.get("rule_id") or ""))
    kind = str(sink.get("kind") or "")
    attacker = kind in ATTACKER_SINK_ARG_KINDS
    origin_kind = _origin_kind(snippet)
    rule_id = str(finding.get("rule_id") or "")
    file_path = str(finding.get("relative_file_path") or finding.get("file_path") or "")
    secret_class = classify_secret(snippet, rule_id, file_path) if any(
        marker in rule_id for marker in ("secret", "token", "credential")
    ) else ""
    pm_class = classify_postmessage(snippet, origin_kind, kind)
    co_occurrence = bool(
        _hits(snippet, SOURCE_PATTERNS)
        and _hits(snippet, SINK_PATTERNS)
        and not attacker
        and kind in {"constant", "unknown"}
    )
    return attacker, co_occurrence, secret_class, pm_class


def verify_client_result(finding: Dict[str, Any], result: Dict[str, Any]) -> Dict[str, Any]:
    """对客户端问题做本地静态复核，输出统一验证字段。"""
    if not is_client_finding(finding):
        return build_verification_fields(
            verification_summary="仅对客户端问题执行验证，当前记录未进入客户端验证流程。"
        )

    snippet = str(finding.get("code_snippet", "") or "")
    family = _guess_client_family(finding)
    ai_confidence = int(result.get("confidence_score", 0) or 0)
    exploitable = bool(result.get("exploitable", False))
    signals = _signal_flags(finding, result, snippet)
    family = _normalize_family_with_signals(family, signals)
    token_candidate = _is_token_or_secret_candidate(finding, family)

    matched_signals = {
        "family": family,
        **signals,
        "token_candidate": token_candidate,
        "ai_exploitable": exploitable,
        "ai_confidence_score": ai_confidence,
    }

    locally_verified = False
    structurally_verified = False
    method = "client_static_verifier"
    verification_confidence = min(max(ai_confidence, 0), 100)
    attacker_in_sink, co_occurrence_only, secret_class, pm_class = _qualification_signals(finding, snippet)

    if co_occurrence_only:
        summary = "窗口内 source 与 sink 共现，但 sink 参数不是攻击者数据；共现不能作为结构性成立。"
        verification_confidence = min(max(ai_confidence, 0), 50)
    elif (
        family == "dom_xss"
        and exploitable
        and signals["is_xss_through_dom_rule"]
        and not signals["has_sanitizer"]
        and signals["dom_sinks"]
        and attacker_in_sink
        and signals["has_dom_text_reinterpretation"]
    ):
        structurally_verified = True
        method = "client_static_dom_reinterpretation"
        verification_confidence = max(min(ai_confidence, 95), 72)
        summary = "命中了 DOM 文本/属性重解释为 HTML 的短链，且未见有效净化，符合 xss-through-dom 的高价值结构性证据。"
    elif (
        family == "dom_xss"
        and exploitable
        and not signals["has_sanitizer"]
        and signals["dom_sinks"]
        and attacker_in_sink
        and _closed_unfiltered_chain(finding, result)
    ):
        structurally_verified = True
        method = "client_static_dom_flow"
        verification_confidence = max(min(ai_confidence, 95), 70)
        summary = "本地静态复核确认攻击者数据出现在 DOM sink 参数中，且 AI 已判定具备利用条件。"
    elif (
        family in _CHAIN_FAMILIES
        and family != "dom_xss"
        and _closed_unfiltered_chain(finding, result)
        and not signals["has_sanitizer"]
    ):
        structurally_verified = True
        method = "client_model_confirmed_chain"
        verification_confidence = max(min(ai_confidence, 95), 70)
        summary = "模型确认可利用，且事实槽为外部源到达危险 sink、未见有效过滤。"
    elif (
        family == "dom_xss"
        and exploitable
        and not signals["has_sanitizer"]
        and signals["dom_sinks"]
    ):
        summary = "命中了危险 DOM sink，但外部可控 source 仍不够清晰，建议继续人工复核。"
        verification_confidence = min(max(ai_confidence, 0), 68)
    elif (
        family == "postmessage"
        and exploitable
        and signals["has_signature_bridge"]
        and (signals["has_missing_origin_check"] or signals["has_missing_source_check"] or signals["has_broad_target_origin"])
    ):
        locally_verified = True
        method = "client_local_signature_bridge"
        verification_confidence = max(min(ai_confidence, 98), 85)
        summary = "命中了签名桥/返回桥专项信号，且接收或返回边界缺少来源约束，本地最小化消息桥验证已具备完成条件。"
    elif pm_class in {"constant_player", "json_parse_close_resize"}:
        summary = f"postMessage 类别为 {pm_class}，不具备敏感后果链，不能作为结构性成立。"
        verification_confidence = min(max(ai_confidence, 0), 45)
    elif (
        family == "postmessage"
        and exploitable
        and (signals["has_missing_origin_check"] or signals["has_missing_source_check"])
        and signals["message_sensitive_ops"]
    ):
        structurally_verified = True
        method = "client_static_message_flow"
        verification_confidence = max(min(ai_confidence, 95), 70)
        summary = "命中了消息桥/来源校验缺失与敏感能力信号，客户端消息链问题具备结构性证据，但仍建议补运行态观察。"
    elif (
        family == "postmessage"
        and exploitable
        and signals["is_broad_target_origin_rule"]
        and signals["has_broad_target_origin"]
        and (signals["message_sensitive_ops"] or signals["has_signature_bridge"] or signals["dom_sinks"])
    ):
        structurally_verified = True
        method = "client_static_broad_origin_sensitive_payload"
        verification_confidence = max(min(ai_confidence, 95), 70)
        summary = "命中了 broad targetOrigin('*')，且消息内容带有敏感动作、签名桥或 HTML sink 信号，可确认高风险跨窗口通信面。"
    elif (
        family == "postmessage"
        and exploitable
        and signals["is_missing_origin_check_rule"]
        and (signals["has_missing_origin_check"] or signals["has_missing_source_check"])
        and (signals["message_sensitive_ops"] or signals["dom_sinks"])
    ):
        structurally_verified = True
        method = "client_static_missing_origin_sensitive_flow"
        verification_confidence = max(min(ai_confidence, 95), 72)
        summary = "命中了缺少来源校验与敏感后果链，客户端 postMessage 问题具备结构性验证证据。"
    elif family == "postmessage" and exploitable and signals["message_channels"]:
        summary = "已识别消息通道，但来源约束或敏感能力链路仍不完整，建议继续人工复核。"
        verification_confidence = min(ai_confidence, 65)
    elif (
        family == "token_exposure"
        and token_candidate
        and exploitable
        and signals["decoded_jwts"]
        and signals["has_header_injection_chain"]
    ):
        locally_verified = True
        method = "client_local_jwt_header_chain"
        verification_confidence = max(min(ai_confidence, 98), 88)
        summary = "JWT 已完成离线解码，且代码中存在明确的请求头注入链路；结合 header logger 方案，已具备本地最小化验证闭环。"
    elif family == "token_exposure" and token_candidate and exploitable and signals["decoded_jwts"]:
        locally_verified = True
        method = "client_local_jwt_decode"
        verification_confidence = max(min(ai_confidence, 95), 82)
        summary = "命中的 JWT/token 可在离线环境完成解码，已确认其并非纯占位值，本地验证结论可直接落地。"
    elif (
        family in {"token_exposure", "hardcoded_secret", "hardcoded_credential"}
        and token_candidate
        and exploitable
        and (signals["secret_literals"] or signals["token_keywords"])
        and signals["has_header_injection_chain"]
    ):
        structurally_verified = True
        method = "client_static_header_chain"
        verification_confidence = max(min(ai_confidence, 95), 75)
        summary = "本地静态复核确认了 token/敏感字面量到请求头的装配链路，具备结构性验证证据。"
    elif family in {"hardcoded_secret", "hardcoded_credential"} and exploitable and signals["secret_literals"]:
        if secret_class in {"placeholder", "public_client_id", "short_pepper", "client_hmac"}:
            summary = f"字面量类别为 {secret_class}，不能作为结构性密钥泄露。"
            verification_confidence = min(max(ai_confidence, 0), 40)
        else:
            structurally_verified = True
            method = "client_static_secret_exposure"
            verification_confidence = max(min(ai_confidence, 95), 75)
            summary = "本地静态复核确认了前端代码中的敏感字面量暴露，且 AI 已给出可利用结论。"
    elif family == "prototype_pollution" and exploitable:
        method = "client_static_verifier"
        verification_confidence = min(max(ai_confidence, 0), 70)
        summary = "识别到原型污染原语，但当前验证器未发现稳定 gadget 或实际危害链路；默认回到人工复核，不自动提级为结构性成立。"
    else:
        if exploitable:
            summary = "AI 给出了客户端可利用判断，但本地静态验证尚未补齐足够的专项特征，建议继续人工复核。"
        else:
            summary = "当前仅保留客户端风险线索；AI 未确认可利用，验证器不提升结论。"
        verification_confidence = min(ai_confidence, 60)

    if locally_verified:
        verification_status = "locally_verified"
    elif structurally_verified:
        verification_status = "structurally_verified"
    elif exploitable:
        verification_status = "needs_manual_review"
    else:
        verification_status = "false_positive"

    local_repro = _build_local_repro_plan(
        family=family,
        finding=finding,
        signals=matched_signals,
        verification_status=verification_status,
    )

    return build_verification_fields(
        verification_status=verification_status,
        verification_method=method,
        verification_confidence=verification_confidence,
        verification_summary=summary,
        verification_evidence={
            "file_path": finding.get("relative_file_path", finding.get("file_path", "")),
            "rule_id": finding.get("rule_id", ""),
            "matched_signals": matched_signals,
            "snippet_excerpt": _truncate_snippet(snippet),
            "local_repro_plan": local_repro,
        },
        local_repro=local_repro,
        verified_at=_utc_now(),
    )

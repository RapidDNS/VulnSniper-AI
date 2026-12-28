"""Deterministic fact slots and family/program qualification.

Detection stays wide. These facts decide whether a slice is a reportable
vulnerability, a clustered library gadget, or co-occurrence noise.
Sink-argument kind is computed from the snippet, never from AI prose.
"""

from __future__ import annotations

import json
import os
import re
from typing import Any, Dict, List, Optional

from chain_facts import (
    FILTER_PATTERNS,
    LITERAL_MERGE_RE,
    PROTO_HASOWN_RE,
    SINK_PATTERNS,
    SOURCE_PATTERNS,
    WEBPACK_NOISE,
    WILDCARD_POSTMESSAGE,
    _hits,
    _origin_kind,
)

ATTACKER_SINK_ARG_KINDS = {
    "hash",
    "query",
    "url",
    "postmessage",
    "storage",
    "dom_attr",
    "form_value",
    "document",
    "window_name",
    "mixed_attacker",
}
# Sink-arg kinds that are themselves an external source. DOM 属性/表单值不够，不能单独当成已闭合链路。
DIRECT_SOURCE_KINDS = {
    "hash",
    "query",
    "url",
    "postmessage",
    "window_name",
    "document",
    "mixed_attacker",
}
_EFFECTIVE_FILTER_LABELS = {
    "html-sanitize",
    "trusted-types",
}
_ISSUE_BY_SINK = {
    "html-sink": "DOM HTML 写入",
    "document.write": "DOM HTML 写入",
    "navigation": "开放跳转",
    "code-exec": "动态代码执行",
    "jsbridge": "JSBridge",
    "javascript-uri": "javascript: URI",
    "postMessage": "postMessage",
    "url-write": "可控 URL 写入",
    "loader": "可控 URL 写入",
    "exfil": "出站请求",
    "proto-gadget": "原型污染",
    "css-sink": "CSS 注入",
}
_CANONICAL_ISSUES = set(_ISSUE_BY_SINK.values()) | {
    "硬编码密钥",
    "未闭合链路",
}
# Trailmark rule_id is a detector tag. Only map tags that already name a family.
# Overlay/API-presence tags (nearby, message-listener, weak-random, …) stay out.
_ISSUE_BY_RULE = {
    "js/html-parse-sink": "DOM HTML 写入",
    "js/xss-through-dom": "DOM HTML 写入",
    "js/jquery-dom-xss": "DOM HTML 写入",
    "js/react-dangerous-html": "DOM HTML 写入",
    "js/vue-template-injection": "DOM HTML 写入",
    "js/angular-template-injection": "DOM HTML 写入",
    "js/iframe-srcdoc": "DOM HTML 写入",
    "js/inline-handler": "DOM HTML 写入",
    "js/setattribute-handler": "DOM HTML 写入",
    "js/open-redirect": "开放跳转",
    "js/open-redirect-or-domxss": "开放跳转",
    "js/url-property-assignment": "开放跳转",
    "js/setattribute-url": "开放跳转",
    "js/code-injection": "动态代码执行",
    "js/jsbridge": "JSBridge",
    "js/miniprogram-bridge": "JSBridge",
    "js/javascript-uri": "javascript: URI",
    "js/postmessage": "postMessage",
    "js/postmessage-wildcard": "postMessage",
    "js/script-src-injection": "可控 URL 写入",
    "js/dynamic-import": "可控 URL 写入",
    "js/worker-url-injection": "可控 URL 写入",
    "js/service-worker": "可控 URL 写入",
    "js/blob-url": "可控 URL 写入",
    "js/client-ssrf-or-exfil": "出站请求",
    "js/websocket-injection": "出站请求",
    "js/prototype-pollution": "原型污染",
    "js/prototype-pollution-gadget": "原型污染",
    "js/hardcoded-secret": "硬编码密钥",
    "js/hardcoded-token": "硬编码密钥",
    "js/css-injection": "CSS 注入",
}
_DETECTOR_RULE_IDS = {
    "js/nearby-source-sink",
    "js/source-to-sink-same-function",
    "js/source-to-sink-one-hop",
    "js/message-listener",
    "js/window-name-source",
    "js/client-storage",
    "js/client-exposed-cookie",
    "js/weak-random",
    "js/redos",
    "js/history-xss",
    "js/beacon-exfil",
    "js/message-channel",
    "js/webrtc-leak",
    "js/clipboard",
    "js/file-system-access",
    "js/payment-request",
    "js/document-domain",
    "js/dom-clobbering",
    "js/base-tag-injection",
    "js/electron-rce",
}
_OVERLAY_RULE_IDS = {
    "js/nearby-source-sink",
    "js/source-to-sink-same-function",
    "js/source-to-sink-one-hop",
}
_FAMILY_RULE_TITLES = {
    "js/xss-through-dom": "DOM HTML 写入",
    "js/open-redirect": "开放跳转",
    "js/code-injection": "动态代码执行",
    "js/jsbridge": "JSBridge",
    "js/javascript-uri": "javascript: URI",
    "js/postmessage": "postMessage",
    "js/script-src-injection": "可控 URL 写入",
    "js/client-ssrf-or-exfil": "出站请求",
    "js/prototype-pollution": "原型污染",
    "js/hardcoded-secret": "硬编码密钥",
    "js/css-injection": "CSS 注入",
}
_SINK_TO_FAMILY_RULE = {
    "html-sink": "js/xss-through-dom",
    "document.write": "js/xss-through-dom",
    "navigation": "js/open-redirect",
    "code-exec": "js/code-injection",
    "jsbridge": "js/jsbridge",
    "javascript-uri": "js/javascript-uri",
    "postMessage": "js/postmessage",
    "url-write": "js/script-src-injection",
    "loader": "js/script-src-injection",
    "exfil": "js/client-ssrf-or-exfil",
    "proto-gadget": "js/prototype-pollution",
    "css-sink": "js/css-injection",
}
_RULE_TO_FAMILY_RULE = {
    "js/html-parse-sink": "js/xss-through-dom",
    "js/xss-through-dom": "js/xss-through-dom",
    "js/jquery-dom-xss": "js/xss-through-dom",
    "js/unsafe-jquery-plugin": "js/xss-through-dom",
    "js/react-dangerous-html": "js/xss-through-dom",
    "js/vue-template-injection": "js/xss-through-dom",
    "js/angular-template-injection": "js/xss-through-dom",
    "js/iframe-srcdoc": "js/xss-through-dom",
    "js/inline-handler": "js/xss-through-dom",
    "js/setattribute-handler": "js/xss-through-dom",
    "js/open-redirect": "js/open-redirect",
    "js/open-redirect-or-domxss": "js/open-redirect",
    "js/client-side-unvalidated-url-redirection": "js/open-redirect",
    "js/url-property-assignment": "js/open-redirect",
    "js/setattribute-url": "js/open-redirect",
    "js/code-injection": "js/code-injection",
    "js/jsbridge": "js/jsbridge",
    "js/miniprogram-bridge": "js/jsbridge",
    "js/javascript-uri": "js/javascript-uri",
    "js/postmessage": "js/postmessage",
    "js/postmessage-wildcard": "js/postmessage",
    "js/script-src-injection": "js/script-src-injection",
    "js/dynamic-import": "js/script-src-injection",
    "js/worker-url-injection": "js/script-src-injection",
    "js/service-worker": "js/script-src-injection",
    "js/blob-url": "js/script-src-injection",
    "js/client-ssrf-or-exfil": "js/client-ssrf-or-exfil",
    "js/client-side-request-forgery": "js/client-ssrf-or-exfil",
    "js/websocket-injection": "js/client-ssrf-or-exfil",
    "js/beacon-exfil": "js/client-ssrf-or-exfil",
    "js/prototype-pollution": "js/prototype-pollution",
    "js/prototype-pollution-gadget": "js/prototype-pollution",
    "js/hardcoded-secret": "js/hardcoded-secret",
    "js/hardcoded-token": "js/hardcoded-secret",
    "js/css-injection": "js/css-injection",
}
_ISSUE_ALIASES: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"html-dom-write|html-parse|innerhtml|dom.?xss|\bxss\b|v-html|dangerously|parsefromstring|contextualfragment|html.?写入", re.I), "DOM HTML 写入"),
    (re.compile(r"open[_\s-]?redirect|开放跳转|开放重定向", re.I), "开放跳转"),
    (re.compile(r"code.?inject|code.?exec|动态代码|\beval\b", re.I), "动态代码执行"),
    (re.compile(r"jsbridge|miniprogram", re.I), "JSBridge"),
    (re.compile(r"javascript\s*:|javascript-uri", re.I), "javascript: URI"),
    (re.compile(r"postmessage|message.?listener|wildcard", re.I), "postMessage"),
    (re.compile(r"worker|dynamic.?import|script.?src|blob.?url|service.?worker", re.I), "可控 URL 写入"),
    (re.compile(r"ssrf|exfil|websocket|beacon|出站", re.I), "出站请求"),
    (re.compile(r"prototype|原型", re.I), "原型污染"),
    (re.compile(r"secret|token|密钥", re.I), "硬编码密钥"),
    (re.compile(r"css.?inject", re.I), "CSS 注入"),
)

# (pattern, sink, arg_index) — arg_index 0=first, 1=second, -1=last.
_SINK_CALL_RES: tuple[tuple[re.Pattern[str], str, int], ...] = (
    (re.compile(r"\beval\s*\(", re.I), "code-exec", 0),
    (re.compile(r"new\s+Function\s*\(", re.I), "code-exec", -1),
    (re.compile(r"insertAdjacentHTML\s*\(", re.I), "html-sink", 1),
    (re.compile(r"createContextualFragment\s*\(", re.I), "html-sink", 0),
    (re.compile(r"parseFromString\s*\(", re.I), "html-sink", 0),
    (re.compile(r"setHTMLUnsafe\s*\(", re.I), "html-sink", 0),
    (re.compile(r"document\.write(?:ln)?\s*\(", re.I), "document.write", 0),
    (re.compile(r"postMessage\s*\(", re.I), "postMessage", 0),
    (re.compile(r"location\.(?:assign|replace)\s*\(", re.I), "navigation", 0),
    (re.compile(r"window\.open\s*\(", re.I), "navigation", 0),
    (re.compile(r"navigation\.navigate\s*\(", re.I), "navigation", 0),
    (re.compile(r"setAttribute\s*\(\s*['\"](?:href|src|srcdoc|action|xlink:href)['\"]", re.I), "navigation", 1),
    (re.compile(r"setAttribute\s*\(\s*['\"]on\w+['\"]", re.I), "html-sink", 1),
    (re.compile(r"\.html\s*\(", re.I), "html-sink", 0),
    (re.compile(r"(?:^|[^\w.$])import\s*\(", re.I), "loader", 0),
    (re.compile(r"new\s+(?:Worker|SharedWorker)\s*\(", re.I), "loader", 0),
    (re.compile(r"importScripts\s*\(", re.I), "loader", 0),
    (re.compile(r"serviceWorker\.register\s*\(", re.I), "loader", 0),
    (re.compile(r"createObjectURL\s*\(", re.I), "loader", 0),
    (re.compile(r"\bfetch\s*\(", re.I), "exfil", 0),
    (re.compile(r"new\s+WebSocket\s*\(", re.I), "exfil", 0),
    (re.compile(r"sendBeacon\s*\(", re.I), "exfil", 0),
    (re.compile(r"history\.(?:pushState|replaceState)\s*\(", re.I), "navigation", 2),
)
_SINK_ASSIGN_RES: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?:innerHTML|outerHTML|srcdoc)\s*=", re.I), "html-sink"),
    (re.compile(r"location(?:\.href)?\s*=", re.I), "navigation"),
    (re.compile(r"\.(?:href|action)\s*=", re.I), "navigation"),
    (re.compile(r"\.(?:src)\s*=", re.I), "url-write"),
    (re.compile(r"dangerouslySetInnerHTML\s*=", re.I), "html-sink"),
    (re.compile(r"__html\s*:", re.I), "html-sink"),
    (re.compile(r"\.cssText\s*=", re.I), "css-sink"),
    (re.compile(r"document\.domain\s*=", re.I), "navigation"),
)
# Bridge calls: classify every argument and keep the most attacker-like.
_BRIDGE_CALL_RES: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?:WeixinJSBridge|JSBridge)\.\w+\s*\(", re.I), "jsbridge"),
    (re.compile(r"webkit\.messageHandlers\.\w+\.postMessage\s*\(", re.I), "jsbridge"),
    (re.compile(r"\bmqq\.\w+(?:\.\w+)?\s*\(", re.I), "jsbridge"),
    (re.compile(r"milo\.(?:loader|loginStatus)\.\w+\s*\(", re.I), "jsbridge"),
)
_SINK_FAMILY_MARKERS: tuple[tuple[str, str], ...] = (
    ("jsbridge", "jsbridge"),
    ("miniprogram", "jsbridge"),
    ("xss", "html-sink"),
    ("innerhtml", "html-sink"),
    ("html-parse", "html-sink"),
    ("jquery-dom", "html-sink"),
    ("react-dangerous", "html-sink"),
    ("vue-template", "html-sink"),
    ("code-injection", "code-exec"),
    ("redirect", "navigation"),
    ("url-property", "navigation"),
    ("setattribute-url", "navigation"),
    ("script-src", "url-write"),
    ("dynamic-import", "loader"),
    ("worker-url", "loader"),
    ("blob-url", "loader"),
    ("service-worker", "loader"),
    ("ssrf", "exfil"),
    ("websocket", "exfil"),
    ("beacon", "exfil"),
    ("css-injection", "css-sink"),
    ("postmessage", "postMessage"),
    ("javascript-uri", "javascript-uri"),
)
_JS_URI_RE = re.compile(r"javascript\s*:\s*(?P<arg>[^'\"\n]{0,400})", re.I)
_VHTML_RE = re.compile(r"v-html\s*=\s*(?P<arg>['\"][^'\"]+['\"]|[A-Za-z_$][\w.$]*)", re.I)
_IDENT_RE = re.compile(r"^[A-Za-z_$][\w$]*$")
_MEMBER_RE = re.compile(r"^[A-Za-z_$][\w.$]*$")
_LITERAL_RE = re.compile(
    r"""^(?:(['"`])(?:(?!\1|\$\{).)*\1|\d+(?:\.\d+)?|true|false|null)$""",
    re.I | re.DOTALL,
)
_CLOSE_RESIZE_RE = re.compile(r"\b(?:close|resizeTo|resizeBy|moveTo|focus|blur)\s*\(", re.I)
_JSON_PARSE_RE = re.compile(r"JSON\.parse\s*\(", re.I)
_SENSITIVE_PM_RE = re.compile(
    r"accessToken|getToken|cookie|localStorage|sessionStorage|Authorization|personal_sign|eth_sign",
    re.I,
)
_PLAYVIDEO_RE = re.compile(r"playVideo|pauseVideo|seekTo", re.I)
_RETURN_URL_RE = re.compile(r"return[_-]?url|redirect[_-]?uri|feReturn|destination|nextUrl|goto", re.I)
_SAME_HOST_GUARD_RE = re.compile(
    r"(?:startsWith\s*\(\s*['\"]/|indexOf\s*\(\s*['\"]https?://[^'\"]+|endsWith\s*\(\s*['\"]\.[^'\"]+['\"]|"
    r"hostname\s*(?:===|==)|origin\s*(?:===|==))",
    re.I,
)
_PLACEHOLDER_SECRET_RE = re.compile(
    r"not-defined|your[_-]?key|placeholder|changeme|example[_-]?secret|dummy|test[_-]?token|"
    r"TOKEN_TYPE|DYNAMIC_TOKEN|CLIENT_ID|clientId|appid|APPID",
    re.I,
)
_SHORT_PEPPER_RE = re.compile(r"""['"][A-Za-z0-9]{6,18}['"]""")
_REAL_SECRET_RE = re.compile(
    r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----|"
    r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9._-]{10,}\.[A-Za-z0-9._-]{10,}\b|"
    r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b|"
    r"\b(?:ghp|gho|sk_live|sk_test)_[A-Za-z0-9]{16,}\b"
)
_HMAC_HINT_RE = re.compile(r"\bhmac\b|createHmac|CryptoJS\.Hmac|signature\.ts", re.I)
_IMPLICIT_ENTRY_RE = re.compile(
    r"addEventListener\s*\(\s*['\"]message['\"]|\.onmessage\s*=",
    re.I,
)
_HTML_KEY_RE = re.compile(r"__html\s*:", re.I)
_WRAPPER_CALLEES = {
    "unescape",
    "escape",
    "decodeuricomponent",
    "decodeuri",
    "encodeuricomponent",
    "encodeuri",
    "atob",
    "btoa",
    "string",
    "number",
    "boolean",
    "json.parse",
    "json.stringify",
    "string.raw",
    "parseint",
    "parsefloat",
}
_TAINT_METHODS = {
    "slice",
    "substring",
    "substr",
    "replace",
    "replaceall",
    "trim",
    "trimstart",
    "trimend",
    "tostring",
    "tolowercase",
    "touppercase",
    "concat",
    "split",
    "charat",
    "normalize",
    "padstart",
    "padend",
    "repeat",
    "match",
    "valueof",
}
_IDENT_STOP = {
    "true",
    "false",
    "null",
    "undefined",
    "this",
    "new",
    "return",
    "typeof",
    "void",
    "function",
    "const",
    "let",
    "var",
    "if",
    "else",
    "window",
    "document",
    "location",
    "console",
    "math",
    "json",
    "object",
    "array",
    "string",
    "number",
    "boolean",
    "unescape",
    "escape",
    "atob",
    "btoa",
    "eval",
    "innerhtml",
    "outerhtml",
}
_DROP_REPORT_CLASSES = {"false_structure", "co_occurrence", "low_value", "self_xss"}
_REMOTE_POC_RE = re.compile(r"https?://[^\s)\]'\"]+", re.I)
_SEVERITY_RANK = {"Low": 0, "Info": 0, "Medium": 1, "High": 2, "Critical": 3}

TSRC_MARKERS = (
    "qq.com",
    "tencent",
    "wechat",
    "weixin",
    "tenpay",
    "gtimg",
    "wetv",
    "tencentcs",
)
TESLA_MARKERS = ("tesla", "teslamotors", "solarcity", "teslainsuranceservices")


def _extract_balanced(text: str, open_idx: int, limit: int = 480) -> str:
    if open_idx < 0 or open_idx >= len(text) or text[open_idx] != "(":
        return ""
    in_str: Optional[str] = None
    escape = False
    depth = 0
    i = open_idx
    end = min(len(text), open_idx + limit)
    while i < end:
        c = text[i]
        if in_str:
            if escape:
                escape = False
            elif c == "\\":
                escape = True
            elif c == in_str:
                in_str = None
            i += 1
            continue
        if c in "\"'`":
            in_str = c
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return text[open_idx + 1 : i]
        i += 1
    return text[open_idx + 1 : end]


def _extract_assign_rhs(text: str, eq_idx: int, limit: int = 480) -> str:
    if eq_idx < 0 or eq_idx >= len(text) or text[eq_idx] != "=":
        return ""
    if eq_idx > 0 and text[eq_idx - 1] in "=!<>":
        return ""
    if eq_idx + 1 < len(text) and text[eq_idx + 1] == "=":
        return ""
    i = eq_idx + 1
    while i < len(text) and text[i] in " \t":
        i += 1
    start = i
    in_str: Optional[str] = None
    escape = False
    depth = 0
    end = min(len(text), start + limit)
    while i < end:
        c = text[i]
        if in_str:
            if escape:
                escape = False
            elif c == "\\":
                escape = True
            elif c == in_str:
                in_str = None
            i += 1
            continue
        if c in "\"'`":
            in_str = c
        elif c in "({[":
            depth += 1
        elif c in ")}]":
            if depth == 0:
                break
            depth -= 1
        elif c in ";,\n" and depth == 0:
            break
        i += 1
    return text[start:i].strip()


def _split_concat_parts(expr: str) -> List[str]:
    parts: List[str] = []
    buf: List[str] = []
    in_str: Optional[str] = None
    escape = False
    depth = 0
    i = 0
    while i < len(expr):
        c = expr[i]
        if in_str:
            buf.append(c)
            if escape:
                escape = False
            elif c == "\\":
                escape = True
            elif c == in_str:
                in_str = None
            i += 1
            continue
        if c in "\"'`":
            in_str = c
            buf.append(c)
        elif c in "({[":
            depth += 1
            buf.append(c)
        elif c in ")}]":
            depth = max(0, depth - 1)
            buf.append(c)
        elif c == "+" and depth == 0:
            part = "".join(buf).strip()
            if part:
                parts.append(part)
            buf = []
        else:
            buf.append(c)
        i += 1
    part = "".join(buf).strip()
    if part:
        parts.append(part)
    return parts or [expr.strip()]


def _top_level_args(text: str) -> List[str]:
    parts: List[str] = []
    buf: List[str] = []
    in_str: Optional[str] = None
    escape = False
    depth = 0
    for c in text:
        if in_str:
            buf.append(c)
            if escape:
                escape = False
            elif c == "\\":
                escape = True
            elif c == in_str:
                in_str = None
            continue
        if c in "\"'`":
            in_str = c
            buf.append(c)
        elif c in "({[":
            depth += 1
            buf.append(c)
        elif c in ")}]":
            depth = max(0, depth - 1)
            buf.append(c)
        elif c == "," and depth == 0:
            part = "".join(buf).strip()
            if part:
                parts.append(part)
            buf = []
        else:
            buf.append(c)
    part = "".join(buf).strip()
    if part:
        parts.append(part)
    return parts


def _nth_arg(args_text: str, index: int) -> str:
    parts = _top_level_args(args_text)
    if not parts:
        return (args_text or "").strip()
    if index < 0:
        return parts[-1]
    if index < len(parts):
        return parts[index]
    return parts[-1]


def _matching_open_paren(text: str) -> int:
    if not text.endswith(")"):
        return -1
    in_str: Optional[str] = None
    escape = False
    depth = 0
    open_idx = -1
    for i, c in enumerate(text):
        if in_str:
            if escape:
                escape = False
            elif c == "\\":
                escape = True
            elif c == in_str:
                in_str = None
            continue
        if c in "\"'`":
            in_str = c
        elif c == "(":
            if depth == 0:
                open_idx = i
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0 and i == len(text) - 1:
                return open_idx
            if depth < 0:
                return -1
    return -1


def _peel_once(expr: str) -> str:
    s = (expr or "").strip()
    if len(s) < 3:
        return ""
    open_idx = _matching_open_paren(s)
    if open_idx < 0:
        return ""
    callee = s[:open_idx].strip()
    args = s[open_idx + 1 : -1]
    if not callee:
        return args.strip()
    key = callee.replace("window.", "").replace(" ", "").lower()
    if key in _WRAPPER_CALLEES:
        return _nth_arg(args, 0)
    if "." in callee:
        recv, meth = callee.rsplit(".", 1)
        if meth.lower() in _TAINT_METHODS and recv.strip():
            return recv.strip()
    return ""


def _peel_expr(expr: str) -> str:
    s = (expr or "").strip()
    for _ in range(8):
        peeled = _peel_once(s)
        if not peeled or peeled == s:
            break
        s = peeled.strip()
    return s


def _html_object_value(arg: str) -> str:
    match = _HTML_KEY_RE.search(arg or "")
    if not match:
        return arg
    rest = (arg or "")[match.end() :]
    fake = "=" + rest
    value = _extract_assign_rhs(fake, 0)
    return value or arg


def sink_arg_ident(arg: str, snippet: str) -> str:
    s = _peel_expr(arg or "")
    if not s:
        return ""
    tmpl = re.findall(r"\$\{([^}]+)\}", s)
    if tmpl:
        for part in tmpl:
            ident = sink_arg_ident(part, snippet)
            if ident:
                return ident
        return ""
    parts = [part for part in _split_concat_parts(s) if part and part != s]
    if len(parts) > 1:
        found: List[str] = []
        for part in parts:
            stripped = part.strip().rstrip(";").strip()
            if _LITERAL_RE.match(stripped) and "${" not in stripped:
                continue
            ident = sink_arg_ident(part, snippet)
            if ident:
                found.append(ident)
        uniq = list(dict.fromkeys(found))
        return uniq[0] if uniq else ""
    root = s.split(".", 1)[0].strip()
    if _IDENT_RE.match(root) and root.lower() not in _IDENT_STOP:
        return root
    return ""


def _find_assignment(snippet: str, name: str) -> str:
    if not name or not _IDENT_RE.match(name):
        return ""
    pattern = re.compile(
        rf"(?:const|let|var)?\s*\b{re.escape(name)}\s*=(?!=)",
        re.I,
    )
    match = pattern.search(snippet)
    if not match:
        return ""
    eq = snippet.find("=", match.start())
    if eq < 0:
        return ""
    return _extract_assign_rhs(snippet, eq)


def _reduce_kinds(kinds: List[str]) -> str:
    attacker = [kind for kind in kinds if kind in ATTACKER_SINK_ARG_KINDS]
    if attacker:
        return attacker[0] if len(set(attacker)) == 1 else "mixed_attacker"
    if all(kind == "constant" for kind in kinds):
        return "constant"
    rest = [kind for kind in kinds if kind != "constant"]
    if rest:
        return rest[0] if len(set(rest)) == 1 else "ident"
    return "unknown"


def classify_expr(expr: str, snippet: str, hops: int = 2) -> str:
    s = (expr or "").strip()
    if not s or hops < 0:
        return "unknown"
    s = _peel_expr(s.strip().rstrip(";").strip())
    if not s:
        return "unknown"
    if _LITERAL_RE.match(s) and "${" not in s:
        return "constant"
    blob = s
    if re.search(r"location\.hash", blob):
        return "hash"
    if re.search(r"location\.search|URLSearchParams|searchParams", blob):
        return "query"
    if re.search(r"location\.href|document\.(?:URL|documentURI)", blob):
        return "url"
    if re.search(r"(?:event|e|msg|message)\.data\b", blob):
        return "postmessage"
    if re.search(r"localStorage|sessionStorage|document\.cookie", blob):
        return "storage"
    if re.search(r"getAttribute\s*\(|dataset\.", blob):
        return "dom_attr"
    if re.search(r"\.value\b", blob):
        return "form_value"
    if re.search(r"document\.referrer", blob):
        return "document"
    if re.search(r"window\.name", blob):
        return "window_name"
    tmpl_parts = re.findall(r"\$\{([^}]+)\}", s)
    if tmpl_parts:
        return _reduce_kinds([classify_expr(part, snippet, hops - 1) for part in tmpl_parts])
    parts = [part for part in _split_concat_parts(s) if part and part != s]
    if len(parts) > 1 or (len(parts) == 1 and "+" in s):
        return _reduce_kinds([classify_expr(part, snippet, hops - 1) for part in parts])
    root = s.split(".", 1)[0].strip()
    if hops > 0 and _IDENT_RE.match(root):
        rhs = _find_assignment(snippet, root)
        if rhs and rhs != s:
            return classify_expr(rhs, snippet, hops - 1)
        if _MEMBER_RE.match(s.replace("?.", ".")):
            return "ident"
    if _MEMBER_RE.match(s.replace("?.", ".")):
        return "ident"
    return "unknown"


def ident_rhs_has_source(ident: str, blob: str) -> bool:
    """True when `ident = <rhs>` and the RHS (including 2 continuation lines) has a source.

    Search hits are often split across lines (`const html =\\n  location.hash`). Co-occurrence
    of ident and a source on neighboring lines is not a bind.
    """
    if not ident or not _IDENT_RE.match(ident) or not blob:
        return False
    assign_re = re.compile(rf"\b{re.escape(ident)}\s*=(?!=)")
    lines = blob.splitlines()
    for i, line in enumerate(lines):
        for match in assign_re.finditer(line):
            rhs_parts = [line[match.end() :]]
            rhs_parts.extend(lines[i + 1 : i + 3])
            rhs = "\n".join(rhs_parts)
            cut = rhs.find(";")
            if cut >= 0:
                rhs = rhs[:cut]
            if _hits(rhs, SOURCE_PATTERNS):
                return True
    return False


def _preferred_sink_name(rule_id: str) -> str:
    rid = (rule_id or "").lower()
    for marker, sink in _SINK_FAMILY_MARKERS:
        if marker in rid:
            return sink
    return ""


def _candidate_from_call(text: str, pattern: re.Pattern[str], sink: str, arg_index: int) -> Optional[Dict[str, str]]:
    match = pattern.search(text)
    if not match:
        return None
    open_idx = text.find("(", match.start())
    raw_args = _extract_balanced(text, open_idx)
    arg = _nth_arg(raw_args, arg_index)
    if not arg:
        return None
    return {"sink": sink, "arg": arg, "kind": classify_expr(arg, text)}


def _candidate_from_bridge(text: str, pattern: re.Pattern[str], sink: str) -> Optional[Dict[str, str]]:
    match = pattern.search(text)
    if not match:
        return None
    open_idx = text.find("(", match.start())
    raw_args = _extract_balanced(text, open_idx)
    parts = _top_level_args(raw_args) or ([raw_args.strip()] if raw_args.strip() else [])
    if not parts:
        return None
    kinds = [classify_expr(part, text) for part in parts]
    kind = _reduce_kinds(kinds)
    attacker_args = [part for part, item_kind in zip(parts, kinds) if item_kind in ATTACKER_SINK_ARG_KINDS]
    arg = attacker_args[0] if attacker_args else parts[-1]
    return {"sink": sink, "arg": arg, "kind": kind}


def _pick_sink_candidate(candidates: List[Dict[str, str]], rule_id: str) -> Dict[str, str]:
    if not candidates:
        return {"sink": "", "arg": "", "kind": "unknown"}
    preferred = _preferred_sink_name(rule_id)
    pool = [item for item in candidates if item.get("sink") == preferred] if preferred else candidates
    if not pool:
        pool = candidates
    attacker = [item for item in pool if item.get("kind") in ATTACKER_SINK_ARG_KINDS]
    return attacker[0] if attacker else pool[0]


def extract_sink_argument(snippet: str, rule_id: str = "") -> Dict[str, str]:
    """Pick the sink argument for this finding.

    A window can contain several sinks. Prefer the family named by rule_id, then
    an attacker-typed argument, so a constant bridge call does not hide hash→innerHTML
    on an XSS slice (and the reverse).
    """
    text = snippet or ""
    candidates: List[Dict[str, str]] = []
    for pattern, sink, arg_index in _SINK_CALL_RES:
        item = _candidate_from_call(text, pattern, sink, arg_index)
        if item:
            candidates.append(item)
    for pattern, sink in _BRIDGE_CALL_RES:
        item = _candidate_from_bridge(text, pattern, sink)
        if item:
            candidates.append(item)
    for pattern, sink in _SINK_ASSIGN_RES:
        match = pattern.search(text)
        if not match:
            continue
        if "__html" in pattern.pattern:
            arg = _html_object_value(text[match.start() :])
        else:
            eq = text.find("=", match.start())
            arg = _extract_assign_rhs(text, eq)
        if not arg:
            continue
        if sink == "html-sink":
            arg = _html_object_value(arg)
        candidates.append({"sink": sink, "arg": arg, "kind": classify_expr(arg, text)})
    match = _JS_URI_RE.search(text)
    if match:
        arg = match.group("arg") or ""
        eq = text.rfind("=", 0, match.start())
        if eq >= 0 and match.start() - eq < 120:
            rhs = _extract_assign_rhs(text, eq)
            if rhs and re.search(r"javascript\s*:", rhs, re.I):
                arg = rhs
        candidates.append({"sink": "javascript-uri", "arg": arg, "kind": classify_expr(arg, text)})
    match = _VHTML_RE.search(text)
    if match:
        arg = match.group("arg") or ""
        candidates.append({"sink": "html-sink", "arg": arg, "kind": classify_expr(arg, text)})
    best = _pick_sink_candidate(candidates, rule_id)
    if best.get("sink"):
        best["ident"] = sink_arg_ident(best.get("arg") or "", text)
    else:
        best["ident"] = ""
        best["kind"] = best.get("kind") or "unknown"
    return best


def infer_source_principal(sink_arg_kind: str, origin_kind: str) -> str:
    if sink_arg_kind == "constant":
        return "none"
    if sink_arg_kind in {"hash", "query", "url"}:
        return "attacker"
    if sink_arg_kind == "postmessage":
        if origin_kind == "origin-equals":
            return "trusted_origin"
        if origin_kind == "parent-domain-allowlist":
            return "sibling_origin"
        return "attacker"
    if sink_arg_kind == "form_value":
        return "same_origin_user"
    if sink_arg_kind == "dom_attr":
        return "attacker"
    if sink_arg_kind == "storage":
        return "same_origin_or_stored"
    if sink_arg_kind in {"document", "window_name", "mixed_attacker"}:
        return "attacker"
    return "unknown"


def classify_secret(snippet: str, rule_id: str = "", file_path: str = "") -> str:
    blob = f"{rule_id}\n{file_path}\n{snippet}"
    if _REAL_SECRET_RE.search(snippet or ""):
        return "real_secret"
    if _PLACEHOLDER_SECRET_RE.search(blob):
        return "placeholder"
    if re.search(r"client[_-]?id|appid|APPID", blob, re.I) and not _REAL_SECRET_RE.search(snippet or ""):
        return "public_client_id"
    if _HMAC_HINT_RE.search(blob) and _SHORT_PEPPER_RE.search(snippet or ""):
        return "client_hmac"
    literals = re.findall(r"""['"]([A-Za-z0-9+/=_\-]{6,})['"]""", snippet or "")
    if literals and all(len(item) <= 18 for item in literals) and "hardcoded" in (rule_id or ""):
        return "short_pepper"
    if "hardcoded" in (rule_id or "") or "secret" in (rule_id or ""):
        if _SHORT_PEPPER_RE.search(snippet or "") and not _REAL_SECRET_RE.search(snippet or ""):
            return "short_pepper"
    return "unknown"


def classify_postmessage(snippet: str, origin_kind: str, sink_arg_kind: str, sink: str = "") -> str:
    text = snippet or ""
    if sink and sink != "postMessage":
        pass
    elif WILDCARD_POSTMESSAGE.search(text) and _PLAYVIDEO_RE.search(text) and sink_arg_kind == "constant":
        return "constant_player"
    if _JSON_PARSE_RE.search(text) and _CLOSE_RESIZE_RE.search(text) and sink_arg_kind not in ATTACKER_SINK_ARG_KINDS:
        return "json_parse_close_resize"
    if WILDCARD_POSTMESSAGE.search(text) and _SENSITIVE_PM_RE.search(text):
        return "wildcard_sensitive"
    if sink_arg_kind == "postmessage" and origin_kind in {"none", "origin-helper-call-body-not-shown"}:
        return "missing_origin_eval"
    if sink_arg_kind == "postmessage" and origin_kind == "parent-domain-allowlist":
        return "parent_allowlist_eval"
    if origin_kind == "origin-equals":
        return "origin_equals"
    return "other"


def classify_navigation(snippet: str, sink_arg_kind: str) -> str:
    text = snippet or ""
    if sink_arg_kind == "constant":
        return "constant"
    if sink_arg_kind in {"hash", "query", "url"}:
        return "attacker_nav"
    if sink_arg_kind == "ident" and _RETURN_URL_RE.search(text):
        return "server_or_param_ident"
    if sink_arg_kind == "ident" and _SAME_HOST_GUARD_RE.search(text):
        return "prefix_or_host_guard"
    return sink_arg_kind or "unknown"


def program_for_project(project_name: str) -> str:
    name = (project_name or "").lower()
    if any(marker in name for marker in TESLA_MARKERS):
        return "tesla"
    if any(marker in name for marker in TSRC_MARKERS):
        return "tsrc"
    return "generic"


def _live_bind_enabled() -> bool:
    raw = str(os.getenv("VULNSNIPER_LIVE_BIND") or "").strip().lower()
    return raw in {"1", "true", "yes", "on"}


def live_bind_script(
    page_url: str,
    *,
    hash16: str = "",
    lib_fingerprint: str = "",
    timeout: float = 8.0,
) -> Dict[str, Any]:
    """Read-only GET of the embedding page. No payloads."""
    result: Dict[str, Any] = {
        "checked": True,
        "matched": False,
        "page_url": page_url,
        "live_script_srcs": [],
        "error": "",
    }
    if not page_url or not page_url.startswith(("http://", "https://")):
        result["error"] = "no_http_url"
        return result
    try:
        import urllib.request

        req = urllib.request.Request(
            page_url,
            method="GET",
            headers={"User-Agent": "Mozilla/5.0 (compatible; VulnSniper-livebind/1.0)"},
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read(2_000_000)
        text = body.decode("utf-8", errors="replace")
    except Exception as exc:
        result["error"] = str(exc)[:300]
        return result
    srcs = _script_refs_from_html_local(text)
    result["live_script_srcs"] = srcs[:40]
    needle_hash = (hash16 or "").lower()
    needle_lib = f"{lib_fingerprint}.js" if lib_fingerprint else ""
    for src in srcs:
        low = src.lower()
        if needle_hash and needle_hash in low:
            result["matched"] = True
            result["matched_src"] = src
            return result
        if needle_lib and needle_lib in low:
            result["matched"] = True
            result["matched_src"] = src
            return result
    return result


def _script_refs_from_html_local(text: str) -> List[str]:
    from artifact import _script_refs_from_html

    return _script_refs_from_html(text)


def attach_fact_pack(finding: Dict[str, Any]) -> Dict[str, Any]:
    snippet = str(finding.get("code_snippet") or "")
    message = str(finding.get("message") or "")
    blob = snippet + "\n" + message
    rule_id = str(finding.get("rule_id") or "")
    sink = extract_sink_argument(snippet, rule_id)
    sources = _hits(snippet, SOURCE_PATTERNS) or _hits(blob, SOURCE_PATTERNS)
    sinks = _hits(snippet, SINK_PATTERNS) or _hits(blob, SINK_PATTERNS)
    filters = _hits(blob, FILTER_PATTERNS)
    origin_kind = _origin_kind(blob)
    sink_arg_kind = sink.get("kind") or "unknown"
    has_attacker_source = sink_arg_kind in ATTACKER_SINK_ARG_KINDS
    callers = finding.get("callers") or []
    if isinstance(callers, str):
        callers = [callers]
    callers = [str(c) for c in callers if str(c).strip()]
    has_implicit_entry = bool(_IMPLICIT_ENTRY_RE.search(snippet))
    file_path = str(finding.get("relative_file_path") or finding.get("file_path") or "")
    secret_class = (
        classify_secret(snippet, rule_id, file_path)
        if "secret" in rule_id or "token" in rule_id or "credential" in rule_id
        else ""
    )
    pm_class = classify_postmessage(
        snippet, origin_kind, sink_arg_kind, sink=str(sink.get("sink") or "")
    ) if (
        "postmessage" in rule_id or "message-listener" in rule_id or "origin" in rule_id or sink.get("sink") == "postMessage"
    ) else ""
    nav_class = classify_navigation(snippet, sink_arg_kind) if (
        "redirect" in rule_id or sink.get("sink") == "navigation"
    ) else ""
    co_occurrence_only = bool(
        sources
        and sinks
        and not has_attacker_source
        and sink_arg_kind in {"constant", "unknown"}
    )
    live = {"checked": False, "matched": False, "error": "not_attempted"}
    embed_urls = [url for url in (finding.get("embed_urls") or []) if url]
    if _live_bind_enabled() and embed_urls:
        live = live_bind_script(
            embed_urls[0],
            hash16=str(finding.get("file_hash16") or ""),
            lib_fingerprint=str(finding.get("lib_fingerprint") or ""),
        )
    entry = {
        "public_url": embed_urls[0] if embed_urls else "",
        "embed_urls": embed_urls,
        "served_urls": list(finding.get("served_urls") or []),
        "auth_required": "unknown",
        "implicit_listener": has_implicit_entry,
    }
    pack = {
        "content_hash": finding.get("content_hash") or "",
        "sink_signature": finding.get("sink_signature") or "",
        "lib_fingerprint": finding.get("lib_fingerprint") or "",
        "artifact_kind": finding.get("artifact_kind") or "first_party",
        "callers": callers,
        "caller_count": len(callers),
        "has_implicit_entry": has_implicit_entry,
        "sink": sink.get("sink") or "",
        "sink_arg": (sink.get("arg") or "")[:400],
        "sink_arg_kind": sink_arg_kind,
        "sink_arg_ident": sink.get("ident") or sink_arg_ident(sink.get("arg") or "", snippet),
        "has_attacker_source": has_attacker_source,
        "has_dangerous_sink": bool(sinks or sink.get("sink")),
        "sources_in_window": sources,
        "sinks_in_window": sinks,
        "filters_in_window": filters,
        "origin_check_kind": origin_kind,
        "source_principal": infer_source_principal(sink_arg_kind, origin_kind),
        "co_occurrence_only": co_occurrence_only,
        "merge_looks_literal": bool(LITERAL_MERGE_RE.search(snippet)),
        "prototype_hasown_noise": bool(PROTO_HASOWN_RE.search(snippet)),
        "secret_class": secret_class,
        "postmessage_class": pm_class,
        "navigation_class": nav_class,
        "entry": entry,
        "live_bind": live,
        "cluster_count": int(finding.get("cluster_count") or 1),
    }
    pack["chain_source_reaches"] = chain_source_reaches_sink(pack, finding)
    pack["effective_filter"] = effective_filter_present(pack)
    finding["fact_pack"] = pack
    finding["qualification"] = qualify_finding(finding, pack)
    return finding


def chain_source_reaches_sink(facts: Dict[str, Any] | None, finding: Dict[str, Any] | None = None) -> bool:
    """True when the sink argument is (or is bound to) an external source."""
    facts = facts or {}
    kind = str(facts.get("sink_arg_kind") or "")
    if kind in DIRECT_SOURCE_KINDS:
        return True
    if finding and finding.get("_ident_bound_to_attacker"):
        return True
    return False


def effective_filter_present(facts: Dict[str, Any] | None) -> bool:
    """Sanitizer / Trusted Types / origin=== 才算挡住链路。encodeURI、textContent 不算。"""
    facts = facts or {}
    labels = {str(x) for x in (facts.get("filters_in_window") or [])}
    if labels & _EFFECTIVE_FILTER_LABELS:
        return True
    origin = str(facts.get("origin_check_kind") or "")
    sink = str(facts.get("sink") or "")
    if origin == "origin-equals" and sink in {"postMessage", "html-sink", "code-exec", "jsbridge"}:
        return True
    return False


def _canonicalize_issue(text: str) -> str:
    raw = (text or "").strip()
    if not raw:
        return ""
    if raw in _CANONICAL_ISSUES:
        return raw
    if raw in _ISSUE_BY_RULE:
        return _ISSUE_BY_RULE[raw]
    if raw in _ISSUE_BY_SINK:
        return _ISSUE_BY_SINK[raw]
    for pattern, label in _ISSUE_ALIASES:
        if pattern.search(raw):
            return label
    return ""


def canonical_family_rule(finding: Dict[str, Any] | None) -> str:
    """Map a detector hit onto one vulnerability family rule. Empty means not a family."""
    finding = finding or {}
    rule = str(finding.get("rule_id") or "")
    facts = finding.get("fact_pack") if isinstance(finding.get("fact_pack"), dict) else {}
    sink = str((facts or {}).get("sink") or "")
    if not sink:
        snippet = str(finding.get("code_snippet") or "")
        sink = str(extract_sink_argument(snippet, rule).get("sink") or "")
    if sink in _SINK_TO_FAMILY_RULE:
        return _SINK_TO_FAMILY_RULE[sink]
    if rule in _RULE_TO_FAMILY_RULE:
        return _RULE_TO_FAMILY_RULE[rule]
    if rule in _FAMILY_RULE_TITLES:
        return rule
    return ""


def apply_canonical_family(finding: Dict[str, Any]) -> bool:
    """Rewrite rule_id to the family. False = overlay/presence with no sink, drop it."""
    original = str(finding.get("rule_id") or "")
    family = canonical_family_rule(finding)
    if not family:
        return False
    if original != family:
        finding["detection_tag"] = original
        tags = list(finding.get("detection_tags") or [])
        if original not in tags:
            tags.append(original)
        finding["detection_tags"] = tags
        finding["rule_id"] = family
        finding["rule_name"] = _FAMILY_RULE_TITLES.get(family, finding.get("rule_name") or family)
    return True


def issue_label(finding: Dict[str, Any] | None, result: Dict[str, Any] | None = None) -> str:
    """Report a closed family name. Detector tags and free-form model strings do not pass through."""
    finding = finding or {}
    result = result or {}
    family = canonical_family_rule(finding)
    if family in _FAMILY_RULE_TITLES:
        return _FAMILY_RULE_TITLES[family]
    facts = finding.get("fact_pack") if isinstance(finding.get("fact_pack"), dict) else {}
    sink = str((facts or {}).get("sink") or "")
    if sink in _ISSUE_BY_SINK:
        return _ISSUE_BY_SINK[sink]
    rule = str(finding.get("rule_id") or "")
    if rule in _ISSUE_BY_RULE:
        return _ISSUE_BY_RULE[rule]
    if rule in _DETECTOR_RULE_IDS or rule in _OVERLAY_RULE_IDS:
        return "未闭合链路"
    for blob in (
        str(result.get("issue_type") or ""),
        str(result.get("vuln_type") or ""),
        rule,
    ):
        mapped = _canonicalize_issue(blob)
        if mapped:
            return mapped
    return "未闭合链路"


def qualify_finding(finding: Dict[str, Any], pack: Dict[str, Any] | None = None) -> Dict[str, Any]:
    facts = pack or finding.get("fact_pack") or {}
    project = str(finding.get("project") or finding.get("project_name") or "")
    program = program_for_project(project)
    rule_id = str(finding.get("rule_id") or "")
    kind = str(facts.get("sink_arg_kind") or "")
    artifact_kind = str(facts.get("artifact_kind") or finding.get("artifact_kind") or "first_party")
    reasons: List[str] = []
    report_class = "candidate"
    alertable = True
    max_severity = ""
    exploitable_allowed = True

    sink_name = str(facts.get("sink") or "")
    secretish = any(token in rule_id for token in ("secret", "token", "credential"))
    protoish = "prototype" in rule_id

    if kind == "constant":
        report_class = "false_structure"
        alertable = False
        max_severity = "Low"
        exploitable_allowed = False
        reasons.append("sink argument is a developer constant")
    elif (
        not sink_name
        and kind in {"ident", "unknown", ""}
        and not secretish
        and not protoish
    ):
        report_class = "sink_only"
        alertable = False
        max_severity = "Low"
        exploitable_allowed = False
        reasons.append("detector hit has no extracted dangerous sink argument")
    elif not chain_source_reaches_sink(facts, finding) and kind not in {"ident", "unknown"}:
        report_class = "sink_only"
        alertable = False
        max_severity = "Low"
        exploitable_allowed = False
        reasons.append("sink argument is not an external source; no source→sink chain")
    elif (
        "prototype" in rule_id
        and not facts.get("has_attacker_source")
        and (facts.get("prototype_hasown_noise") or facts.get("merge_looks_literal"))
    ):
        report_class = "false_structure"
        alertable = False
        max_severity = "Low"
        exploitable_allowed = False
        reasons.append("prototype noise: hasOwnProperty / Babel setPrototypeOf / literal merge")
    elif facts.get("co_occurrence_only") or (
        "nearby-source-sink" in rule_id and not facts.get("has_attacker_source") and kind == "constant"
    ):
        report_class = "co_occurrence"
        alertable = False
        max_severity = "Low"
        exploitable_allowed = False
        reasons.append("source and sink co-occur in the window; sink argument is not attacker data")

    secret_class = str(facts.get("secret_class") or "")
    if secret_class in {"placeholder", "public_client_id", "short_pepper", "client_hmac"}:
        report_class = "low_value"
        alertable = False
        max_severity = "Low"
        exploitable_allowed = False
        reasons.append(f"secret class is {secret_class}")

    pm_class = str(facts.get("postmessage_class") or "")
    if pm_class in {"constant_player", "json_parse_close_resize"}:
        report_class = "low_value"
        alertable = False
        max_severity = "Low"
        exploitable_allowed = False
        reasons.append(f"postMessage class is {pm_class}")

    nav_class = str(facts.get("navigation_class") or "")
    if nav_class == "constant":
        report_class = "low_value"
        alertable = False
        max_severity = "Low"
        exploitable_allowed = False
        reasons.append("navigation class is constant")

    if (
        facts.get("source_principal") == "same_origin_user"
        and kind == "form_value"
        and "xss-through-dom" not in rule_id
        and "xss" in rule_id
    ):
        report_class = "self_xss"
        alertable = False
        max_severity = "Low"
        exploitable_allowed = False
        reasons.append("same-origin user input only (self-XSS)")

    embed_urls = (facts.get("entry") or {}).get("embed_urls") or finding.get("embed_urls") or []
    if artifact_kind == "library_gadget" and not embed_urls:
        if report_class not in _DROP_REPORT_CLASSES:
            report_class = "library_gadget"
        alertable = False
        max_severity = max_severity or "Low"
        exploitable_allowed = False
        if facts.get("has_attacker_source"):
            reasons.append("library gadget observed in crawl dest without a proven embedding page")
        else:
            reasons.append("library gadget with no embed and no attacker sink argument")
    elif artifact_kind == "library_gadget" and facts.get("has_attacker_source"):
        if report_class not in _DROP_REPORT_CLASSES:
            report_class = "library_gadget"
        reasons.append("library gadget with embedding page; report as one gadget not per-host first-party XSS")
        if not max_severity:
            max_severity = "Medium"

    # Constant '/path' is not an open redirect anywhere. Attacker URL/hash/query
    # navigation stays a candidate on TSRC. Tesla not paying open-redirect must
    # not drop the family for other programs.
    if report_class == "candidate" and "redirect" in rule_id and nav_class == "constant":
        alertable = False
        max_severity = "Low"
        exploitable_allowed = False
        reasons.append(f"{program or 'generic'} policy: constant navigation is not an open redirect")
    if program == "tesla" and report_class == "candidate" and "redirect" in rule_id and nav_class != "constant":
        reasons.append("tesla program may not pay open-redirect; finding is still analyzed")

    if rule_id in _DETECTOR_RULE_IDS and not chain_source_reaches_sink(facts, finding):
        alertable = False
        reasons.append("overlay detector; alert only after a bound source→sink family")

    if not reasons:
        reasons.append("passes structural qualification")

    return {
        "program": program,
        "report_class": report_class,
        "alertable": alertable,
        "max_severity": max_severity,
        "exploitable_allowed": exploitable_allowed,
        "reasons": reasons,
        "analysis_priority": finding.get("analysis_priority") or "",
    }


def looks_like_bundler_runtime(snippet: str, sink_arg_kind: str) -> bool:
    """True when the unit is bundler plumbing, not app code that happens to be packed."""
    if sink_arg_kind in ATTACKER_SINK_ARG_KINDS:
        return False
    text = snippet or ""
    if not WEBPACK_NOISE.search(text):
        return False
    if _hits(text, SOURCE_PATTERNS):
        return False
    return bool(
        re.search(r"function\s+__webpack_require__|installedModules\s*\[", text)
    )


def qualification_pre_ai_reason(finding: Dict[str, Any]) -> Optional[str]:
    """只丢掉 sink 参数本身已经能定死不是漏洞的切片。

    ident/unknown、共现、startsWith('/') 这类要交给 Jev（它能看到调用方）。
    常量、占位 secret、播放器 postMessage、self-XSS 仍预过滤。
    Jev 阈值不变。
    """
    if not finding.get("fact_pack"):
        attach_fact_pack(finding)
    facts = finding.get("fact_pack") or {}
    qual = finding.get("qualification") or qualify_finding(finding)
    report_class = str(qual.get("report_class") or "")
    if report_class == "false_structure":
        if facts.get("prototype_hasown_noise") or facts.get("merge_looks_literal"):
            return "qualification:prototype_noise"
        return "qualification:constant_sink_arg"
    if report_class == "low_value" and facts.get("secret_class"):
        return f"qualification:secret_{facts.get('secret_class')}"
    if report_class == "low_value" and facts.get("postmessage_class") in {
        "constant_player",
        "json_parse_close_resize",
    }:
        return f"qualification:postmessage_{facts.get('postmessage_class')}"
    if report_class == "self_xss":
        return "qualification:self_xss"
    if report_class == "low_value" and facts.get("navigation_class") == "constant":
        return "qualification:navigation_constant"
    snippet = str(finding.get("code_snippet") or "")
    kind = str(facts.get("sink_arg_kind") or "")
    if looks_like_bundler_runtime(snippet, kind):
        return "qualification:bundler_runtime"
    return None


def _cap_severity(current: str, max_severity: str) -> str:
    if not max_severity:
        return current or "Low"
    cur = current or "Low"
    if _SEVERITY_RANK.get(cur, 0) > _SEVERITY_RANK.get(max_severity, 0):
        return max_severity
    return cur


def apply_qualification_to_result(finding: Dict[str, Any], result: Dict[str, Any]) -> Dict[str, Any]:
    """Cap AI output using deterministic facts. Does not invent a live chain."""
    if not finding.get("fact_pack"):
        attach_fact_pack(finding)
    facts = finding.get("fact_pack") or {}
    qual = finding.get("qualification") or qualify_finding(finding, facts)
    finding["qualification"] = qual
    out = dict(result)
    reasons = list(qual.get("reasons") or [])
    bound = bool(finding.get("_ident_bound_to_attacker"))
    if bound:
        facts = dict(facts)
        facts["chain_source_reaches"] = True
        finding["fact_pack"] = facts
        qual = qualify_finding(finding, facts)
        finding["qualification"] = qual
        reasons = list(qual.get("reasons") or [])
        if str(qual.get("report_class") or "") in {"co_occurrence", "sink_only"}:
            reasons.append("ident bound to attacker data; reporting cap lifted")
            qual["alertable"] = True
            qual["exploitable_allowed"] = True
            finding["qualification"] = qual
    if not qual.get("exploitable_allowed"):
        out["exploitable"] = False
        out["severity"] = _cap_severity(str(out.get("severity") or "Low"), str(qual.get("max_severity") or "Low"))
        note = "Qualification: " + "; ".join(reasons)
        out["reasoning_chain"] = (str(out.get("reasoning_chain") or "").rstrip() + "\n\n" + note).strip()
    elif qual.get("max_severity"):
        out["severity"] = _cap_severity(str(out.get("severity") or "Low"), str(qual["max_severity"]))
    live = facts.get("live_bind") or {}
    poc = str(out.get("poc") or "")
    if _REMOTE_POC_RE.search(poc) and not live.get("matched"):
        out["poc"] = "[snapshot only; live script bind not confirmed] " + poc
        out["reasoning_chain"] = (
            str(out.get("reasoning_chain") or "").rstrip()
            + "\nPoC is from the crawl snapshot; live HTML/script was not bound."
        )
    kind = str(facts.get("sink_arg_kind") or "")
    if (
        out.get("exploitable")
        and kind in {"ident", "unknown"}
        and not facts.get("has_attacker_source")
        and not finding.get("_ident_bound_to_attacker")
    ):
        out["exploitable"] = False
        out["severity"] = "Low"
        out["reasoning_chain"] = (
            str(out.get("reasoning_chain") or "").rstrip()
            + "\nQualification: ident/unknown sink argument was not bound to attacker data."
        )
    return out


def is_qualification_alertable(finding: Dict[str, Any], verification_status: str = "") -> bool:
    qual = finding.get("qualification") or {}
    if qual and not qual.get("alertable", True):
        return False
    facts = finding.get("fact_pack") if isinstance(finding.get("fact_pack"), dict) else {}
    rule = str(finding.get("rule_id") or "")
    if rule in _DETECTOR_RULE_IDS and not chain_source_reaches_sink(facts, finding):
        return False
    return True


def fact_pack_json(finding: Dict[str, Any]) -> str:
    pack = finding.get("fact_pack") or {}
    try:
        return json.dumps(pack, ensure_ascii=False)
    except TypeError:
        return "{}"


def qualification_json(finding: Dict[str, Any]) -> str:
    qual = finding.get("qualification") or {}
    try:
        return json.dumps(qual, ensure_ascii=False)
    except TypeError:
        return "{}"

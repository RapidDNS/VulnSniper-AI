# trailmark_analyzer.py
"""Trailmark 图分析替代 CodeQL 的静态提流模块。

分工：
- 本模块只负责把「有风险」的点尽量筛全（高召回），不在这里为了降误报而丢候选。
- 误报由后续 AI 研判、验证器、飞书门槛排除。

覆盖常规 sink 与非常规前端问题（JSBridge、动态 import、Worker、框架 HTML 等）。
"""

from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path
from typing import Any, Dict, Iterable, List, Sequence, Tuple

from analyzer import _read_code_snippet
from config import TRAILMARK_CMD
from library_js import is_junk_js_body, library_js_reason, library_js_reason_from_name


class TrailmarkUnavailableError(RuntimeError):
    """Trailmark CLI cannot run (uvx/pypi/network). Do not mark the site done."""


_TRAILMARK_CLI_UNAVAILABLE = (
    "failed to fetch",
    "pypi.org",
    "tls handshake",
    "error sending request",
    "connection refused",
    "temporary failure in name resolution",
    "network is unreachable",
    "no such file or directory",
    "command not found",
    "could not find a version of",
)

JS_SUFFIXES = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue"}
HTML_SUFFIXES = {".html", ".htm", ".xhtml", ".vue"}
SKIP_PATH_PARTS = {"node_modules", "bower_components"}

# (regex, rule_id, title, family)  family: conventional | unconventional
GraphRule = Tuple[re.Pattern[str], str, str, str]

GRAPH_RULES: Tuple[GraphRule, ...] = (
    (re.compile(r"(^|[:.])eval$", re.I), "js/code-injection", "eval() 动态代码执行", "conventional"),
    (re.compile(r"(^|[:.])Function$", re.I), "js/code-injection", "Function() 构造器动态代码执行", "conventional"),
    (re.compile(r"execScript$|setImmediate$", re.I), "js/code-injection", "execScript/setImmediate 动态执行", "conventional"),
    (re.compile(r"setTimeout$|setInterval$", re.I), "js/code-injection", "setTimeout/setInterval 可能的字符串执行", "conventional"),
    (re.compile(r"innerHTML|outerHTML|insertAdjacentHTML|setHTMLUnsafe|^setHTML$", re.I), "js/xss-through-dom", "DOM XSS（HTML 重解释）", "conventional"),
    (re.compile(r"document\.write", re.I), "js/xss-through-dom", "document.write DOM XSS", "conventional"),
    (re.compile(r"postMessage$", re.I), "js/postmessage", "postMessage 跨窗口消息", "conventional"),
    (re.compile(r"location\.(assign|replace)", re.I), "js/open-redirect-or-domxss", "location 导航", "conventional"),
    (re.compile(r"document\.cookie$", re.I), "js/client-exposed-cookie", "document.cookie 读写", "conventional"),
    (re.compile(r"localStorage|sessionStorage|indexedDB", re.I), "js/client-storage", "Web Storage / IndexedDB", "conventional"),
    (re.compile(r"__proto__|constructor\.prototype|(?<!_)setPrototypeOf", re.I), "js/prototype-pollution", "原型链污染相关符号", "conventional"),
    (re.compile(r"\bfetch$", re.I), "js/client-ssrf-or-exfil", "fetch() 可能把敏感数据打到不可信 URL", "unconventional"),
    (re.compile(r"XMLHttpRequest|axios$|sendBeacon$", re.I), "js/client-ssrf-or-exfil", "XHR/axios/beacon 出站请求", "unconventional"),
    (re.compile(r"WebSocket$", re.I), "js/websocket-injection", "WebSocket 连接到可控端点", "unconventional"),
    (re.compile(r"importScripts$|\bWorker$|SharedWorker$", re.I), "js/worker-url-injection", "Worker / importScripts 可控脚本 URL", "unconventional"),
    (re.compile(r"createObjectURL$|msSaveOrOpenBlob$", re.I), "js/blob-url", "Blob/Object URL（可加载可执行内容）", "unconventional"),
    (re.compile(r"serviceWorker\.register|navigator\.serviceWorker", re.I), "js/service-worker", "Service Worker 注册", "unconventional"),
    (re.compile(r"\bimport$", re.I), "js/dynamic-import", "动态 import() 可控模块 URL", "unconventional"),
    (re.compile(r"createContextualFragment|parseFromString$|DOMParser", re.I), "js/html-parse-sink", "HTML 解析器类 sink", "unconventional"),
    (re.compile(r"WeixinJSBridge\.\w+|webkit\.messageHandlers\.\w+|\bmqq\.\w+|JSBridge\.\w+|qq\.invoke|QZFL\.\w+|milo\.(loader|loginStatus)\.\w+", re.I), "js/jsbridge", "客户端 JSBridge / 容器桥", "unconventional"),
    (re.compile(r"^wx\.|miniProgram|jWeixin", re.I), "js/miniprogram-bridge", "小程序/微信 JSSDK 桥", "unconventional"),
    (re.compile(r"\$\.html$|\.append$|\.prepend$|\.replaceWith$", re.I), "js/jquery-dom-xss", "jQuery DOM 改写", "unconventional"),
    (re.compile(r"defaultsDeep$|\.merge$|\.extend$", re.I), "js/prototype-pollution-gadget", "merge/extend 类原型污染 gadget", "unconventional"),
    (re.compile(r"BroadcastChannel$|MessageChannel$", re.I), "js/message-channel", "BroadcastChannel/MessageChannel", "unconventional"),
    (re.compile(r"window\.open$|navigation\.navigate$", re.I), "js/open-redirect", "window.open / navigation 导航", "unconventional"),
    (re.compile(r"executeJavaScript$|openExternal$", re.I), "js/electron-rce", "Electron executeJavaScript/openExternal", "unconventional"),
    (re.compile(r"RTCPeerConnection$", re.I), "js/webrtc-leak", "WebRTC 可能泄漏内网地址", "unconventional"),
    (re.compile(r"clipboard\.write|ClipboardItem$", re.I), "js/clipboard", "剪贴板写入", "unconventional"),
    (re.compile(r"showDirectoryPicker$|showOpenFilePicker$", re.I), "js/file-system-access", "File System Access API", "unconventional"),
    (re.compile(r"PaymentRequest$", re.I), "js/payment-request", "PaymentRequest", "unconventional"),
)

SOURCE_RULES: Tuple[GraphRule, ...] = (
    (re.compile(r"location\.(hash|search|href)", re.I), "source", "URL 输入", "conventional"),
    (re.compile(r"document\.referrer|window\.name", re.I), "source", "referrer / window.name 输入", "unconventional"),
    (re.compile(r"postMessage$|MessageEvent", re.I), "source", "跨窗口消息输入", "conventional"),
    (re.compile(r"URLSearchParams|document\.cookie", re.I), "source", "查询串 / cookie 输入", "conventional"),
    (re.compile(r"localStorage|sessionStorage|indexedDB", re.I), "source", "本地存储读出", "unconventional"),
    (re.compile(r"document\.URL|location\.toString", re.I), "source", "完整 URL 输入", "conventional"),
)

TEXT_RULES: Tuple[Tuple[re.Pattern[str], str, str, str], ...] = (
    (re.compile(r"\beval\s*\("), "js/code-injection", "eval() 调用", "conventional"),
    (re.compile(r"new\s+Function\s*\("), "js/code-injection", "new Function()", "conventional"),
    (re.compile(r"execScript\s*\("), "js/code-injection", "execScript()", "conventional"),
    (re.compile(r"set(?:Timeout|Interval)\s*\(\s*['\"]"), "js/code-injection", "定时器字符串执行", "conventional"),
    (re.compile(r"\.(innerHTML|outerHTML|srcdoc)\s*="), "js/xss-through-dom", "innerHTML/outerHTML/srcdoc 赋值", "conventional"),
    (re.compile(r"insertAdjacentHTML\s*\("), "js/xss-through-dom", "insertAdjacentHTML", "conventional"),
    (re.compile(r"document\.write(ln)?\s*\("), "js/xss-through-dom", "document.write", "conventional"),
    (re.compile(r"setHTMLUnsafe\s*\(|TrustedHTML"), "js/xss-through-dom", "setHTMLUnsafe / TrustedHTML 绕过点", "unconventional"),
    (re.compile(r"postMessage\s*\([^)]*,\s*['\"]\*['\"]"), "js/postmessage-wildcard", "postMessage targetOrigin='*'", "conventional"),
    (re.compile(r"addEventListener\s*\(\s*['\"]message['\"]"), "js/message-listener", "message 监听器", "conventional"),
    (re.compile(r"on(?:message)\s*="), "js/message-listener", "onmessage 处理器", "conventional"),
    (re.compile(r"dangerouslySetInnerHTML"), "js/react-dangerous-html", "React dangerouslySetInnerHTML", "unconventional"),
    (re.compile(r"\bv-html\b|v-html\s*="), "js/vue-template-injection", "Vue v-html", "unconventional"),
    (re.compile(r"ng-bind-html|\[innerHTML\]|bypassSecurityTrustHtml"), "js/angular-template-injection", "Angular HTML 绑定/消毒绕过", "unconventional"),
    (re.compile(r"\$\([^)]*\)\.(html|append|prepend|after|before|replaceWith|wrap)\s*\("), "js/jquery-dom-xss", "jQuery html/append 族", "unconventional"),
    (re.compile(r"\bimport\s*\(\s*[^'\"`\s]"), "js/dynamic-import", "动态 import(可变 URL)", "unconventional"),
    (re.compile(r"new\s+(Worker|SharedWorker)\s*\("), "js/worker-url-injection", "new Worker(URL)", "unconventional"),
    (re.compile(r"importScripts\s*\("), "js/worker-url-injection", "importScripts", "unconventional"),
    (re.compile(r"serviceWorker\.register\s*\("), "js/service-worker", "serviceWorker.register", "unconventional"),
    (re.compile(r"createObjectURL\s*\("), "js/blob-url", "URL.createObjectURL", "unconventional"),
    (re.compile(r"javascript\s*:"), "js/javascript-uri", "javascript: URI", "unconventional"),
    (re.compile(r"(?:window\.)?location(?:\.href)?\s*="), "js/open-redirect", "location 赋值导航", "unconventional"),
    (re.compile(r"location\.(assign|replace)\s*\("), "js/open-redirect", "location.assign/replace", "unconventional"),
    (re.compile(r"window\.open\s*\("), "js/open-redirect", "window.open", "unconventional"),
    (re.compile(r"navigation\.navigate\s*\("), "js/open-redirect", "navigation.navigate", "unconventional"),
    (re.compile(r"document\.domain\s*="), "js/document-domain", "document.domain 放宽同源", "unconventional"),
    (re.compile(r"createContextualFragment\s*\(|parseFromString\s*\("), "js/html-parse-sink", "HTML 解析 sink", "unconventional"),
    (re.compile(r"setAttribute\s*\(\s*['\"]on\w+['\"]"), "js/setattribute-handler", "setAttribute 事件处理器", "unconventional"),
    (re.compile(r"setAttribute\s*\(\s*['\"](href|src|srcdoc|action|xlink:href)['\"]"), "js/setattribute-url", "setAttribute URL 属性", "unconventional"),
    (re.compile(r"(?:script|iframe|embed|object|frame|base|link)\.src\s*="), "js/script-src-injection", "脚本/框架 src 赋值", "unconventional"),
    (re.compile(r"\.(href|src|action)\s*=\s*(?!['\"]https?:)"), "js/url-property-assignment", "href/src/action 非常量赋值", "unconventional"),
    (re.compile(
        r"(?:WeixinJSBridge|JSBridge)\.\w+\s*\("
        r"|webkit\.messageHandlers\.\w+\.postMessage\s*\("
        r"|\bmqq\.\w+(?:\.\w+)?\s*\("
        r"|qq\.invoke\s*\("
        r"|QZFL\.\w+\s*\("
        r"|milo\.(?:loader|loginStatus)\.\w+\s*\("
    ), "js/jsbridge", "JSBridge / 容器桥调用", "unconventional"),
    (re.compile(r"\bwx\.(miniProgram|navigateTo|navigateBack|redirectTo|reLaunch|evalFile|invoke)"), "js/miniprogram-bridge", "小程序导航/桥", "unconventional"),
    (re.compile(r"defaultsDeep\s*\(|lodash\.merge\s*\(|jQuery\.extend\s*\(\s*true|Object\.setPrototypeOf\s*\("), "js/prototype-pollution-gadget", "深合并/setPrototypeOf gadget", "unconventional"),
    (re.compile(r"new\s+RegExp\s*\("), "js/redos", "用户输入可能进入 RegExp（ReDoS）", "unconventional"),
    (re.compile(r"window\.name"), "js/window-name-source", "window.name 作为跨域输入", "unconventional"),
    (re.compile(r"BroadcastChannel\s*\(|MessageChannel\s*\("), "js/message-channel", "Broadcast/MessageChannel", "unconventional"),
    (re.compile(r"history\.(pushState|replaceState)\s*\("), "js/history-xss", "history API 可能的 DOM 同步", "unconventional"),
    (re.compile(r"navigator\.sendBeacon\s*\("), "js/beacon-exfil", "sendBeacon 可能外带数据", "unconventional"),
    (re.compile(r"atob\s*\(\s*['\"][A-Za-z0-9+/=]{40,}"), "js/hardcoded-token", "硬编码 base64/token", "unconventional"),
    (re.compile(r"(api[_-]?key|secret|access[_-]?token|private[_-]?key)\s*[:=]\s*['\"][^'\"]{8,}", re.I), "js/hardcoded-secret", "硬编码密钥/token", "unconventional"),
    (re.compile(r"Math\.random\s*\("), "js/weak-random", "Math.random 用于安全场景时偏弱", "unconventional"),
    (re.compile(r"executeJavaScript\s*\(|openExternal\s*\("), "js/electron-rce", "Electron RCE/外部打开", "unconventional"),
    (re.compile(r"new\s+RTCPeerConnection\s*\("), "js/webrtc-leak", "WebRTC 内网地址泄漏点", "unconventional"),
    (re.compile(r"navigator\.clipboard\.write"), "js/clipboard", "剪贴板写入", "unconventional"),
    (re.compile(r"\.cssText\s*=|\.style\.innerHTML\s*="), "js/css-injection", "CSS 注入", "unconventional"),
    (re.compile(r"<base\s+href=|document\.write\s*\(\s*['\"][^'\"]*<base", re.I), "js/base-tag-injection", "base href 注入", "unconventional"),
    (re.compile(r"on(?:error|load|click|focus)\s*=\s*['\"][^'\"]*\{"), "js/inline-handler", "内联事件处理器拼接", "unconventional"),
)

NEARBY_WINDOW = 40
SOURCE_LINE_RE = re.compile(
    r"location\.(hash|search|href)|document\.(referrer|cookie|URL)|window\.name|"
    r"URLSearchParams|(?:e|event|msg|message)\.data",
    re.I,
)
SINK_LINE_RE = re.compile(
    r"\beval\s*\(|new\s+Function\s*\(|innerHTML|outerHTML|srcdoc|insertAdjacentHTML|"
    r"document\.write|postMessage\s*\(|import\s*\(|new\s+Worker|createObjectURL|"
    r"location(?:\.href)?\s*=|WeixinJSBridge\.\w+\s*\(|mqq\.\w+|JSBridge\.\w+\s*\(",
    re.I,
)

HIGH_VALUE_RULE_IDS = {
    "js/code-injection",
    "js/xss-through-dom",
    "js/postmessage",
    "js/postmessage-wildcard",
    "js/jsbridge",
    "js/javascript-uri",
    "js/open-redirect",
    "js/script-src-injection",
    "js/client-ssrf-or-exfil",
    "js/prototype-pollution",
    "js/hardcoded-secret",
}

HTML_RULES: Tuple[Tuple[re.Pattern[str], str, str, str], ...] = (
    (re.compile(r"javascript\s*:"), "js/javascript-uri", "HTML 中的 javascript: URI", "unconventional"),
    (re.compile(r"\bon\w+\s*=\s*['\"][^'\"]*(?:eval\(|innerHTML|javascript:)", re.I), "js/inline-handler", "HTML 内联事件拼接危险 sink", "unconventional"),
    (re.compile(r"\bsrcdoc\s*="), "js/iframe-srcdoc", "HTML srcdoc", "unconventional"),
    (re.compile(r"<base\s+[^>]*href\s*=", re.I), "js/base-tag-injection", "HTML base href", "unconventional"),
    (re.compile(r"<(?:iframe|form|img|object)\s+[^>]*(?:id|name)\s*=\s*['\"](?:location|window|document|cookie)['\"]", re.I), "js/dom-clobbering", "可能的 DOM clobbering 命名", "unconventional"),
)


def _is_uvx_cmd(cmd: Sequence[str]) -> bool:
    return bool(cmd) and Path(str(cmd[0])).name in {"uvx", "uv"}


def _with_uvx_offline(cmd: list[str]) -> list[str]:
    if not cmd or "--offline" in cmd:
        return list(cmd)
    return [cmd[0], "--offline", *cmd[1:]]


def _without_uvx_offline(cmd: list[str]) -> list[str]:
    return [part for part in cmd if part != "--offline"]


def trailmark_cmd_candidates(cmd: list[str] | None = None) -> list[list[str]]:
    """Prefer a cached uvx install; fall back to PyPI only on cache miss."""
    base = list(cmd or TRAILMARK_CMD)
    if not _is_uvx_cmd(base):
        return [base]
    ordered: list[list[str]] = []
    for candidate in (_with_uvx_offline(base), _without_uvx_offline(base)):
        if candidate not in ordered:
            ordered.append(candidate)
    return ordered


def trailmark_cli_unavailable(detail: str) -> bool:
    low = (detail or "").lower()
    if "json" in low and "parse" in low:
        return False
    return any(marker in low for marker in _TRAILMARK_CLI_UNAVAILABLE)


def _uvx_should_try_next(detail: str) -> bool:
    low = (detail or "").lower()
    if trailmark_cli_unavailable(detail):
        return True
    return "offline" in low and ("cache" in low or "not available" in low or "not found" in low)


def _run_trailmark(cmd: list[str], error_prefix: str) -> subprocess.CompletedProcess[str]:
    if not cmd and not TRAILMARK_CMD:
        raise TrailmarkUnavailableError(
            "未配置 TRAILMARK_CMD。默认扫描走 CodeQL；要启用 Trailmark 时再把命令写进 .env。"
        )
    last_detail = "unknown error"
    candidates = trailmark_cmd_candidates(cmd)
    for idx, attempt in enumerate(candidates):
        result = subprocess.run(attempt, capture_output=True, text=True)
        if result.returncode == 0:
            return result
        last_detail = (result.stderr or result.stdout or "unknown error").strip()
        if idx < len(candidates) - 1 and _uvx_should_try_next(last_detail):
            continue
        break
    err = f"{error_prefix}: {last_detail[:4000]}"
    if trailmark_cli_unavailable(last_detail):
        raise TrailmarkUnavailableError(err)
    raise RuntimeError(err)


def build_trailmark_graph(source_dir: Path, graph_path: Path) -> Dict[str, Any]:
    """对源码目录跑 Trailmark，把 JSON 图写到 graph_path 并返回。"""
    if not TRAILMARK_CMD:
        raise TrailmarkUnavailableError(
            "未配置 TRAILMARK_CMD。默认扫描走 CodeQL；要启用 Trailmark 时再把命令写进 .env。"
        )
    graph_path.parent.mkdir(parents=True, exist_ok=True)
    cmd = [
        *TRAILMARK_CMD,
        "analyze",
        "--language",
        "javascript,typescript",
        "--allow-empty",
        str(source_dir),
    ]
    print(f"[Info] Trailmark 构建调用图: {' '.join(cmd)}")
    result = _run_trailmark(cmd, "Trailmark analyze failed")
    try:
        graph = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"Trailmark JSON 解析失败: {exc}") from exc
    graph_path.write_text(json.dumps(graph, ensure_ascii=False, indent=2), encoding="utf-8")
    summary = graph.get("summary") or {}
    print(
        "[Info] Trailmark 图构建完成: "
        f"files={summary.get('source_files')}, "
        f"functions={summary.get('functions')}, "
        f"call_edges={summary.get('call_edges')}, "
        f"entrypoints={summary.get('entrypoints')}"
    )
    return graph


def _match_rules(name: str, rules: Sequence[GraphRule]) -> Tuple[str, str, str] | None:
    text = (name or "").strip()
    if not text:
        return None
    for pattern, rule_id, title, family in rules:
        if pattern.search(text):
            return rule_id, title, family
    return None


def _node_symbol(node: Dict[str, Any]) -> str:
    attrs = node.get("attributes") or {}
    return str(attrs.get("raw_symbol") or node.get("name") or node.get("id") or "")


def _build_call_indexes(
    graph: Dict[str, Any],
) -> Tuple[Dict[Any, List[str]], Dict[Any, List[str]], Dict[str, List[str]]]:
    """Index call edges once.

    `_callers_of` / `_calls_from` scan every edge per node (O(|nodes|·|edges|)).
    On graphs like beta.sngapm.qq.com (73k functions, 277k edges) that burns hours
    of CPU with a quiet log. One pass here keeps query results equivalent.
    """
    nodes = graph.get("nodes") or {}
    calls_from: Dict[Any, List[str]] = {}
    callers_of: Dict[Any, List[str]] = {}
    callees_map: Dict[str, List[str]] = {}
    callees_present: Dict[str, set] = {}
    for edge in graph.get("edges") or []:
        if edge.get("kind") != "calls":
            continue
        src = edge.get("source")
        tgt = edge.get("target")
        src_node = nodes.get(src) or {}
        tgt_node = nodes.get(tgt) or {}
        raw = str((edge.get("attributes") or {}).get("raw_target") or "")
        callee_name = raw or _node_symbol(tgt_node)
        calls_from.setdefault(src, []).append(callee_name)
        caller_names = callers_of.setdefault(tgt, [])
        if len(caller_names) < 8:
            caller_names.append(str(src_node.get("name") or src))
        src_id = str(src or "")
        tgt_id = str(tgt or "")
        cmap_name = callee_name or tgt_id
        bucket = callees_map.setdefault(src_id, [])
        present = callees_present.setdefault(src_id, set())
        bucket.append(cmap_name)
        present.add(cmap_name)
        if tgt_id and tgt_id not in present:
            bucket.append(tgt_id)
            present.add(tgt_id)
    return calls_from, callers_of, callees_map


def _callers_of(graph: Dict[str, Any], node_id: str, limit: int = 8) -> List[str]:
    names = []
    nodes = graph.get("nodes") or {}
    for edge in graph.get("edges") or []:
        if edge.get("kind") != "calls" or edge.get("target") != node_id:
            continue
        src = nodes.get(edge.get("source")) or {}
        names.append(str(src.get("name") or edge.get("source")))
        if len(names) >= limit:
            break
    return names


def _calls_from(graph: Dict[str, Any], node_id: str) -> List[str]:
    names = []
    nodes = graph.get("nodes") or {}
    for edge in graph.get("edges") or []:
        if edge.get("kind") != "calls" or edge.get("source") != node_id:
            continue
        raw = str((edge.get("attributes") or {}).get("raw_target") or "")
        tgt = nodes.get(edge.get("target")) or {}
        names.append(raw or _node_symbol(tgt))
    return names


def _rel_path(abs_path: Path, source_dir: Path) -> str:
    try:
        return str(abs_path.resolve().relative_to(source_dir.resolve()))
    except Exception:
        return str(abs_path)


def _finding(
    *,
    source_dir: Path,
    query_mode: str,
    abs_path: Path,
    start_line: int,
    end_line: int,
    rule_id: str,
    title: str,
    message: str,
    family: str,
    start_col: int | None = None,
    callers: list[str] | None = None,
) -> Dict[str, Any]:
    rel = _rel_path(abs_path, source_dir) if abs_path else ""
    high_value = rule_id in HIGH_VALUE_RULE_IDS or "source-to-sink" in rule_id
    # HIGH_VALUE means worth looking, not CVSS High. Nearby co-occurrence is 6.0.
    if family == "unconventional":
        severity = 7.5
    else:
        severity = 6.0
    return {
        "file_path": rel,
        "relative_file_path": rel,
        "absolute_file_path": str(abs_path),
        "source_root": str(source_dir),
        "query_mode": query_mode,
        "start_line": start_line,
        "end_line": end_line,
        "start_col": start_col,
        "callers": list(callers or []),
        "rule_id": rule_id,
        "message": message,
        "code_snippet": (
            _read_code_snippet(abs_path, start_line, end_line, context=16, column=start_col)
            if abs_path.is_file()
            else ""
        ),
        "rule_name": title,
        "rule_description": (
            f"Trailmark/{family} 命中。图分析加源码模式，不做 CodeQL 级数据流证明，"
            "由后续 AI 研判确认是否可利用。"
        ),
        "rule_level": "warning",
        "rule_security_severity": severity,
        "rule_precision": "medium" if family == "conventional" else "low",
        "detection_family": family,
        "detection_engine": "trailmark",
        "analysis_priority": "high" if high_value else "normal",
    }


def _skip_source_file(path: Path, suffixes: set[str]) -> bool:
    text = str(path).replace("\\", "/").lower()
    if path.suffix.lower() not in suffixes:
        return True
    if any(part in text for part in SKIP_PATH_PARTS):
        return True
    if path.suffix.lower() in {".js", ".mjs", ".cjs", ".jsx"}:
        try:
            head = path.read_bytes()[:1024]
        except OSError:
            return True
        if is_junk_js_body(head):
            return True
        if library_js_reason(path, head):
            return True
        return False
    if library_js_reason(path):
        return True
    return False


def _iter_source_files(source_dir: Path, suffixes: set[str]) -> Iterable[Path]:
    for path in source_dir.rglob("*"):
        if path.is_file() and not _skip_source_file(path, suffixes):
            yield path


def _scan_lines(
    source_dir: Path,
    query_mode: str,
    path: Path,
    rules: Sequence[Tuple[re.Pattern[str], str, str, str]],
) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    try:
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return findings
    if not lines:
        return findings
    for idx, line in enumerate(lines, start=1):
        for pattern, rule_id, title, family in rules:
            match = pattern.search(line)
            if not match:
                continue
            findings.append(
                _finding(
                    source_dir=source_dir,
                    query_mode=query_mode,
                    abs_path=path,
                    start_line=idx,
                    end_line=idx,
                    start_col=match.start(),
                    rule_id=rule_id,
                    title=title,
                    message=f"源码模式命中 {title}: {line[max(0, match.start()-40):match.end()+80].strip()[:180]}",
                    family=family,
                )
            )
    return findings


def _scan_nearby_source_sink(
    source_dir: Path,
    query_mode: str,
    path: Path,
) -> List[Dict[str, Any]]:
    """同一文件邻近行同时出现输入与 sink，作为高召回风险切片交给 AI。"""
    findings: List[Dict[str, Any]] = []
    try:
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return findings
    sources = [idx for idx, line in enumerate(lines, start=1) if SOURCE_LINE_RE.search(line)]
    sinks = [idx for idx, line in enumerate(lines, start=1) if SINK_LINE_RE.search(line)]
    if not sources or not sinks:
        return findings
    used_sinks: set[int] = set()
    for src_line in sources:
        for sink_line in sinks:
            if sink_line in used_sinks:
                continue
            if abs(sink_line - src_line) > NEARBY_WINDOW:
                continue
            used_sinks.add(sink_line)
            findings.append(
                _finding(
                    source_dir=source_dir,
                    query_mode=query_mode,
                    abs_path=path,
                    start_line=min(src_line, sink_line),
                    end_line=max(src_line, sink_line),
                    rule_id="js/nearby-source-sink",
                    title="邻近行 source 与 sink 共现",
                    message=(
                        f"{path.name}:{src_line} 出现不可信输入特征，"
                        f"{sink_line} 出现危险 sink，窗口={NEARBY_WINDOW} 行"
                    ),
                    family="unconventional",
                )
            )
            break
    return findings


def _scan_source_text(source_dir: Path, query_mode: str) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    for path in _iter_source_files(source_dir, JS_SUFFIXES):
        findings.extend(_scan_lines(source_dir, query_mode, path, TEXT_RULES))
        findings.extend(_scan_nearby_source_sink(source_dir, query_mode, path))
    for path in _iter_source_files(source_dir, HTML_SUFFIXES):
        findings.extend(_scan_lines(source_dir, query_mode, path, HTML_RULES))
    return findings


def run_trailmark_queries(
    graph: Dict[str, Any],
    source_dir: Path,
    query_mode: str,
) -> List[Dict[str, Any]]:
    """从图 + 源码模式提取客户端/非常规问题，映射为 CodeQL 兼容 finding 列表。"""
    nodes: Dict[str, Dict[str, Any]] = graph.get("nodes") or {}
    findings: List[Dict[str, Any]] = []
    seen: set[tuple[str, int, str]] = set()
    calls_from, callers_of, callees_map = _build_call_indexes(graph)

    def add(item: Dict[str, Any]) -> None:
        key = (item.get("absolute_file_path") or "", int(item.get("start_line") or 0), item.get("rule_id") or "")
        if key in seen:
            return
        seen.add(key)
        findings.append(item)

    def add_from_node(node: Dict[str, Any], rule_id: str, title: str, message: str, family: str) -> None:
        loc = node.get("location") or {}
        abs_path = Path(str(loc.get("file_path") or ""))
        if library_js_reason_from_name(abs_path.name) or (abs_path.is_file() and library_js_reason(abs_path)):
            return
        col = loc.get("start_col")
        try:
            start_col = int(col) if col is not None else None
        except (TypeError, ValueError):
            start_col = None
        add(
            _finding(
                source_dir=source_dir,
                query_mode=query_mode,
                abs_path=abs_path,
                start_line=int(loc.get("start_line") or 0),
                end_line=int(loc.get("end_line") or 0),
                start_col=start_col,
                callers=list(node.get("_jev_callers") or []),
                rule_id=rule_id,
                title=title,
                message=message,
                family=family,
            )
        )

    for node_id, node in nodes.items():
        symbol = _node_symbol(node)
        matched = _match_rules(symbol, GRAPH_RULES) or _match_rules(str(node.get("name") or ""), GRAPH_RULES)
        if not matched:
            continue
        rule_id, title, family = matched
        callers = callers_of.get(node_id) or []
        node["_jev_callers"] = callers
        caller_txt = ", ".join(callers) if callers else "unknown"
        add_from_node(
            node,
            rule_id,
            title,
            f"Trailmark 图节点 `{symbol}` 匹配 {title}；调用方: {caller_txt}",
            family,
        )

    for edge in graph.get("edges") or []:
        if edge.get("kind") != "calls":
            continue
        raw_target = str((edge.get("attributes") or {}).get("raw_target") or "")
        matched = _match_rules(raw_target, GRAPH_RULES)
        if not matched:
            continue
        rule_id, title, family = matched
        target = nodes.get(edge.get("target")) or {}
        source = nodes.get(edge.get("source")) or {}
        node = target or source
        if not node:
            continue
        add_from_node(
            node,
            rule_id,
            title,
            f"Trailmark 调用边 `{source.get('name')}` -> `{raw_target}` 匹配 {title}",
            family,
        )

    # 同一函数里既碰到 source 又碰到 sink：非常规组合，优先给 AI
    for node_id, node in nodes.items():
        if node.get("kind") not in {"function", "method"}:
            continue
        callees = calls_from.get(node_id) or []
        sources = [name for name in callees if _match_rules(name, SOURCE_RULES)]
        sinks = [name for name in callees if _match_rules(name, GRAPH_RULES)]
        if not sources or not sinks:
            continue
        add_from_node(
            node,
            "js/source-to-sink-same-function",
            "同函数 source→sink 共现",
            f"函数 `{node.get('name')}` 同时调用输入 {sources[:4]} 与 sink {sinks[:4]}，需核对手动数据流",
            "unconventional",
        )

    # 一跳：A 读 source 并调用 B，B 打到 sink
    for node_id, node in nodes.items():
        if node.get("kind") not in {"function", "method"}:
            continue
        direct = callees_map.get(node_id) or []
        hop_names: List[str] = []
        for callee in direct:
            hop_names.extend(callees_map.get(callee) or [])
            nested = nodes.get(callee) or {}
            nested_id = str(nested.get("id") or callee)
            hop_names.extend(calls_from.get(nested_id) or [])
        sources = [name for name in direct if _match_rules(name, SOURCE_RULES)]
        sinks = [name for name in hop_names if _match_rules(name, GRAPH_RULES)]
        if not sources or not sinks:
            continue
        add_from_node(
            node,
            "js/source-to-sink-one-hop",
            "一跳 source→callee→sink",
            f"函数 `{node.get('name')}` 读取 {sources[:4]} 并调用后续 sink {sinks[:4]}",
            "unconventional",
        )

    print(f"[Info] Trailmark 图规则命中: graph_findings={len(findings)}，开始源码模式扫描")
    text_findings = _scan_source_text(source_dir, query_mode)
    for item in text_findings:
        add(item)

    findings = _finalize_family_findings(findings)
    conventional = sum(1 for item in findings if item.get("detection_family") == "conventional")
    unconventional = sum(1 for item in findings if item.get("detection_family") == "unconventional")
    print(
        f"[Info] Trailmark 切片: total={len(findings)} "
        f"conventional={conventional} unconventional={unconventional}"
    )
    return findings


def _findings_overlap(left: Dict[str, Any], right: Dict[str, Any], window: int = NEARBY_WINDOW) -> bool:
    if (left.get("absolute_file_path") or "") != (right.get("absolute_file_path") or ""):
        return False
    a0 = int(left.get("start_line") or 0)
    a1 = int(left.get("end_line") or 0) or a0
    b0 = int(right.get("start_line") or 0)
    b1 = int(right.get("end_line") or 0) or b0
    return not (a1 + window < b0 or b1 + window < a0)


def _merge_finding(dst: Dict[str, Any], src: Dict[str, Any]) -> None:
    dst["start_line"] = min(int(dst.get("start_line") or 0) or 10**9, int(src.get("start_line") or 0) or 10**9)
    dst["end_line"] = max(int(dst.get("end_line") or 0), int(src.get("end_line") or 0))
    tags = list(dst.get("detection_tags") or [])
    for tag in (src.get("detection_tag"), src.get("rule_id"), *(src.get("detection_tags") or [])):
        if tag and tag not in tags:
            tags.append(str(tag))
    dst["detection_tags"] = tags
    callers = list(dst.get("callers") or [])
    for caller in src.get("callers") or []:
        if caller not in callers:
            callers.append(caller)
    dst["callers"] = callers
    path = Path(str(dst.get("absolute_file_path") or ""))
    if path.is_file():
        dst["code_snippet"] = _read_code_snippet(
            path,
            int(dst.get("start_line") or 1),
            int(dst.get("end_line") or dst.get("start_line") or 1),
            context=8,
            column=dst.get("start_col"),
        )


def _finalize_family_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Keep one finding per sink family. Overlay/presence tags are not identities."""
    from fact_pack import (
        _FAMILY_RULE_TITLES,
        _OVERLAY_RULE_IDS,
        apply_canonical_family,
        canonical_family_rule,
    )

    overlays: List[Dict[str, Any]] = []
    primary: List[Dict[str, Any]] = []
    for item in findings:
        rule = str(item.get("rule_id") or "")
        if rule in _OVERLAY_RULE_IDS:
            overlays.append(item)
            continue
        if apply_canonical_family(item):
            primary.append(item)

    merged: List[Dict[str, Any]] = []
    index: Dict[tuple, Dict[str, Any]] = {}
    for item in primary:
        key = (item.get("absolute_file_path") or "", int(item.get("start_line") or 0), item.get("rule_id") or "")
        existing = index.get(key)
        if existing is not None:
            _merge_finding(existing, item)
            continue
        index[key] = item
        merged.append(item)

    for overlay in overlays:
        family = canonical_family_rule(overlay)
        if not family or family not in _FAMILY_RULE_TITLES:
            continue
        attached = False
        for item in merged:
            if item.get("rule_id") != family:
                continue
            if _findings_overlap(item, overlay):
                overlay["detection_tag"] = overlay.get("rule_id")
                _merge_finding(item, overlay)
                attached = True
                break
        if attached:
            continue
        overlay["rule_id"] = family
        if apply_canonical_family(overlay):
            merged.append(overlay)
    return merged


def trailmark_query_plan(query_mode: str) -> Dict[str, Any]:
    return {
        query_mode: {
            "query_mode": query_mode,
            "manifest_path": Path("trailmark://javascript-sinks+unconventional"),
            "recommendation": "trailmark_graph",
            "selection_reason": "engine:trailmark",
            "respect_profile": False,
        }
    }

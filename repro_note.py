"""把研判结果整理成入口/输入/输出/根因/触发，以及可打开的访问 URL 和无害示例。"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

HARMLESS_MARKER = "vscheck"
HARMLESS_URL = "https://example.com/"
_TRANSPORT_MARKERS = (
    "error code: 50",
    "auth_unavailable",
    "permission-denied",
    "can't help with that",
    "cannot help with that",
    "providers=xai",
    "内容策略中断",
    "内容策略拒答",
    "internal_server_error",
)
_PROCESS_CAUSE_MARKERS = (
    "模型未能完成",
    "按静态事实槽",
    "不作为已验证漏洞",
    "缺少充分工具取证",
    "内容策略拒答",
    "内容策略中断",
    "未能形成稳定结论",
    "超出最大轮次",
    "按保守低危处理",
    "分析流程异常",
    "agent 执行",
)
_PARAM_NAME_RE = re.compile(
    r"(?:get(?:Parameter|Query)|searchParams\.get|URLSearchParams)[^'\"\n]{0,48}['\"]([A-Za-z_][\w-]*)['\"]"
    r"|[?&]([A-Za-z_][\w-]{0,40})=",
    re.IGNORECASE,
)
_REDIRECT_NAMES = {
    "url",
    "uri",
    "href",
    "src",
    "redirect",
    "redirect_uri",
    "redirecturi",
    "returnurl",
    "return_url",
    "next",
    "goto",
    "target",
    "continue",
    "callback",
    "dest",
    "destination",
    "returnto",
}


def denormalize_dest_name(name: str) -> str:
    value = str(name or "").strip()
    if not value:
        return ""
    if not value.startswith(("http://", "https://")) and "__" in value:
        scheme, rest = value.split("__", 1)
        if scheme in {"http", "https"} and rest:
            value = f"{scheme}://{rest}"
    # Dest folders use host_443 / host_80; that is not part of the public URL.
    value = re.sub(r"_(443|80)$", "", value)
    return value


def crawl_dest_url(finding: Dict[str, Any], result: Dict[str, Any] | None = None) -> str:
    """Host being scanned, from dest folder / project name. Ignores cross-host embed pages."""
    result = result or {}
    for source in (finding, result):
        for key in ("project", "project_name", "dest_name", "site_name"):
            url = denormalize_dest_name(str(source.get(key) or ""))
            if url.startswith(("http://", "https://")):
                return url
    root = finding.get("source_root") or ""
    return denormalize_dest_name(Path(str(root)).name)


def dest_url_from_finding(finding: Dict[str, Any]) -> str:
    for key in ("page_url", "public_url", "site_url", "dest_url"):
        url = str(finding.get(key) or "").strip()
        if url.startswith(("http://", "https://")):
            return url
    pack = finding.get("fact_pack") if isinstance(finding.get("fact_pack"), dict) else {}
    entry = pack.get("entry") if isinstance(pack.get("entry"), dict) else {}
    for url in [entry.get("public_url"), *list(entry.get("embed_urls") or []), *list(finding.get("embed_urls") or [])]:
        text = str(url or "").strip()
        if text.startswith(("http://", "https://")):
            return text
    for key in ("project", "project_name", "dest_name", "site_name"):
        url = denormalize_dest_name(str(finding.get(key) or ""))
        if url.startswith(("http://", "https://")):
            return url
    root = finding.get("source_root") or ""
    return denormalize_dest_name(Path(str(root)).name)


def has_transport_noise(text: str) -> bool:
    low = str(text or "").lower()
    return any(marker in low for marker in _TRANSPORT_MARKERS)


def is_process_placeholder(text: str) -> bool:
    blob = str(text or "").strip()
    if not blob:
        return True
    low = blob.lower()
    return any(marker in blob or marker in low for marker in _PROCESS_CAUSE_MARKERS)


def strip_transport_noise(text: str) -> str:
    """Drop grok/gateway 403/503 blobs so Feishu does not show auth_unavailable JSON."""
    raw = str(text or "").strip()
    if not raw:
        return ""
    if "\n" in raw:
        kept = []
        for line in raw.splitlines():
            piece = line.rstrip()
            if not piece or has_transport_noise(piece):
                continue
            kept.append(piece)
        return "\n".join(kept)
    parts = re.split(r"\s*\|\s*", raw)
    kept: List[str] = []
    for part in parts:
        piece = part.strip()
        if not piece or has_transport_noise(piece):
            continue
        kept.append(piece)
    return "；".join(kept)


def _host(url: str) -> str:
    try:
        return urlparse(str(url or "")).netloc.lower()
    except Exception:
        return ""


def _same_host_page(finding: Dict[str, Any], candidates: List[str], dest: str = "") -> str:
    dest = dest or crawl_dest_url(finding)
    dest_host = _host(dest)
    for url in candidates:
        text = str(url or "").strip()
        if not text.startswith(("http://", "https://")):
            continue
        if dest_host and _host(text) == dest_host:
            return text
    for url in candidates:
        text = str(url or "").strip()
        if text.startswith(("http://", "https://")):
            return text
    return dest


def _guess_param(finding: Dict[str, Any]) -> str:
    pack = finding.get("fact_pack") if isinstance(finding.get("fact_pack"), dict) else {}
    for raw in (pack.get("sink_arg_ident"), pack.get("sink_arg")):
        name = str(raw or "").strip()
        if re.fullmatch(r"[A-Za-z_][\w-]{0,40}", name):
            return name
    snippet = str(finding.get("code_snippet") or "")
    match = _PARAM_NAME_RE.search(snippet)
    if match:
        return next((g for g in match.groups() if g), "") or ""
    return ""


def _with_query(page: str, name: str, value: str) -> str:
    parsed = urlparse(page or "")
    if not parsed.scheme:
        return page
    query = [(k, v) for k, v in parse_qsl(parsed.query, keep_blank_values=True) if k != name]
    query.append((name, value))
    return urlunparse(parsed._replace(query=urlencode(query), fragment=""))


def _with_hash(page: str, marker: str) -> str:
    parsed = urlparse(page or "")
    if not parsed.scheme:
        return page
    return urlunparse(parsed._replace(fragment=marker))


def compose_harmless_demo(finding: Dict[str, Any], page: str) -> Dict[str, str]:
    """Build a clickable page URL plus a non-script marker. No HTML/JS payloads."""
    pack = finding.get("fact_pack") if isinstance(finding.get("fact_pack"), dict) else {}
    kind = str(pack.get("sink_arg_kind") or "").strip().lower()
    sink = str(pack.get("sink") or finding.get("rule_id") or "").lower()
    snippet = str(finding.get("code_snippet") or "")
    param = _guess_param(finding)
    page = str(page or "").strip()
    demo_url = page
    demo_input = HARMLESS_MARKER
    if kind == "hash" or "location.hash" in snippet or "location.hash" in sink:
        demo_url = _with_hash(page, HARMLESS_MARKER)
        demo_input = f"#{HARMLESS_MARKER}"
    elif kind in {"query", "url"} or "location.search" in snippet or "navigation" in sink or "redirect" in sink:
        name = param or ("url" if kind == "url" or "redirect" in sink else "q")
        value = HARMLESS_URL if name.lower() in _REDIRECT_NAMES or kind == "url" else HARMLESS_MARKER
        demo_url = _with_query(page, name, value)
        demo_input = f"{name}={value}"
    elif kind == "postmessage":
        demo_input = f'postMessage("{HARMLESS_MARKER}", location.origin)'
    elif kind in {"form_value", "dom_attr", "dom_text"}:
        demo_input = f"在对应输入/属性填 {HARMLESS_MARKER}"
    elif kind == "storage":
        demo_input = f'localStorage 写入 {HARMLESS_MARKER}'
    elif param:
        demo_url = _with_query(page, param, HARMLESS_MARKER)
        demo_input = f"{param}={HARMLESS_MARKER}"
    return {
        "visit_url": page,
        "demo_url": demo_url or page,
        "demo_input": demo_input,
    }


def _first_text(*values: Any) -> str:
    for value in values:
        text = str(value or "").strip()
        if text and text.lower() not in {"n/a", "none", "null", "-", "unknown", "unk"}:
            return text
    return ""


def _sink_label(finding: Dict[str, Any]) -> str:
    pack = finding.get("fact_pack") if isinstance(finding.get("fact_pack"), dict) else {}
    arg = str(pack.get("sink_arg") or "").strip()
    ident = str(pack.get("sink_arg_ident") or "").strip()
    kind = str(pack.get("sink_arg_kind") or "").strip()
    snippet = str(finding.get("code_snippet") or "")
    rule_id = str(finding.get("rule_id") or "")
    for token in (
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "dangerouslySetInnerHTML",
        "createContextualFragment",
        "parseFromString",
        "document.write",
        "eval(",
        "new Function",
        "location.href",
        "location.assign",
        "location.replace",
        "window.open",
        "srcdoc",
        "v-html",
        "fetch(",
    ):
        if token in snippet:
            label = token.rstrip("(")
            break
    else:
        rule_sink = {
            "js/html-fragment-parsing-from-input": "createContextualFragment",
            "js/html-parse-sink": "DOMParser.parseFromString",
            "js/xss-through-dom": "DOM HTML 写入",
            "js/client-side-url-redirect": "location 跳转",
            "js/client-side-unvalidated-url-redirection": "location 跳转",
            "js/request-forgery": "fetch/XHR",
            "js/jquery-plugin": "jQuery 插件 HTML 写入",
        }.get(rule_id, "")
        label = rule_sink or (kind if kind not in {"", "unknown", "unk"} else "") or "危险写入/求值点"
    parts = [label]
    if ident:
        parts.append(f"ident={ident}")
    if arg and arg != ident:
        parts.append(arg[:180])
    return "；".join(parts)


def _input_label(finding: Dict[str, Any]) -> str:
    pack = finding.get("fact_pack") if isinstance(finding.get("fact_pack"), dict) else {}
    kind = str(pack.get("sink_arg_kind") or "").strip()
    arg = str(pack.get("sink_arg") or "").strip()
    mapping = {
        "hash": "location.hash / URL fragment",
        "query": "URL query 参数",
        "url": "完整 URL / location",
        "postmessage": "window message 的 data",
        "storage": "localStorage / sessionStorage / cookie",
        "dom_attr": "DOM 属性或 dataset",
        "form_value": "表单或输入框 value",
        "document": "document / referrer / cookie",
        "window_name": "window.name",
        "mixed_attacker": "外部可控输入",
    }
    snippet = str(finding.get("code_snippet") or "")
    if kind in mapping:
        label = mapping[kind]
    else:
        sniff = (
            ("location.hash", "location.hash / URL fragment"),
            ("location.search", "URL query 参数"),
            ("URLSearchParams", "URL query 参数"),
            ("postMessage", "window message 的 data"),
            ("event.data", "window message 的 data"),
            ("getAttribute", "DOM 属性或 dataset"),
            ("dataset", "DOM 属性或 dataset"),
            ("window.name", "window.name"),
            ("localStorage", "localStorage / sessionStorage / cookie"),
            ("sessionStorage", "localStorage / sessionStorage / cookie"),
            ("document.cookie", "document / referrer / cookie"),
        )
        label = ""
        for token, name in sniff:
            if token in snippet:
                label = name
                break
        if not label:
            label = "外部输入（事实槽未标 kind）" if kind in {"", "unknown", "ident", "sink_only"} else (kind or "外部输入")
    if arg:
        return f"{label}：{arg[:180]}"
    return label


def static_root_cause(finding: Dict[str, Any]) -> str:
    """Technical 根因 from fact-pack slots; never grok 403/503 process text."""
    pack = finding.get("fact_pack") if isinstance(finding.get("fact_pack"), dict) else {}
    kind = str(pack.get("sink_arg_kind") or "").strip()
    origin = str(pack.get("origin_check_kind") or "").strip()
    filters = [str(x) for x in (pack.get("filters_in_window") or []) if str(x).strip()]
    src = _input_label(finding)
    sink = _sink_label(finding)
    if kind == "constant":
        return f"sink 参数是常量，不是外部输入；写入点 {sink}"
    if filters or origin == "origin-equals":
        extra = "、".join(filters[:3]) or origin
        return f"{src} 到达 {sink}，窗口内存在净化或 origin 校验（{extra}）"
    if kind in {
        "hash",
        "query",
        "url",
        "postmessage",
        "form_value",
        "storage",
        "document",
        "window_name",
        "mixed_attacker",
    }:
        return f"{src} 到达 {sink}，窗口内未见有效净化"
    if kind in {"ident", "unknown", "dom_attr", "sink_only", ""}:
        rule_id = str(finding.get("rule_id") or "")
        where = str(finding.get("relative_file_path") or finding.get("file_path") or "")
        line = finding.get("start_line") or ""
        loc = f"{where}:{line}" if where else "命中点"
        return (
            f"{src} 指向 {sink}（{loc}"
            f"{', ' + rule_id if rule_id else ''}），"
            "事实槽未闭合 ident→外部输入，不能当作已验证链路"
        )
    return f"命中 {sink}，事实槽未给出完整 source→sink"


def extract_repro_fields(finding: Dict[str, Any], result: Dict[str, Any] | None = None) -> Dict[str, str]:
    result = result or {}
    pack = finding.get("fact_pack") if isinstance(finding.get("fact_pack"), dict) else {}
    entry = pack.get("entry") if isinstance(pack.get("entry"), dict) else {}
    embed: List[str] = []
    for url in list(entry.get("embed_urls") or []) + list(finding.get("embed_urls") or []):
        text = str(url or "").strip()
        if text and text not in embed:
            embed.append(text)
    site = crawl_dest_url(finding, result) or dest_url_from_finding(finding)
    served = []
    if isinstance(entry.get("served_urls"), list):
        served = [str(u).strip() for u in entry.get("served_urls") if str(u).strip().startswith(("http://", "https://"))]
    model_entry = str(result.get("entry_url") or "")
    if has_transport_noise(model_entry):
        model_entry = ""
    entry_url = _same_host_page(
        finding,
        [
            model_entry,
            entry.get("public_url") or "",
            *embed,
            site,
        ],
        dest=site,
    )
    demo = compose_harmless_demo(finding, entry_url or site)
    model_input = strip_transport_noise(result.get("input_source"))
    if is_process_placeholder(model_input) or has_transport_noise(model_input):
        model_input = ""
    model_output = strip_transport_noise(result.get("output_sink"))
    if is_process_placeholder(model_output) or has_transport_noise(model_output):
        model_output = ""
    input_source = _first_text(model_input, _input_label(finding))
    output_sink = _first_text(model_output, _sink_label(finding))
    root_cause = strip_transport_noise(result.get("root_cause"))
    if not root_cause or has_transport_noise(root_cause) or is_process_placeholder(root_cause):
        reason = strip_transport_noise(result.get("reasoning_chain") or "")
        first = reason.split("；", 1)[0].strip()[:300] if reason.strip() else ""
        if first and not has_transport_noise(first) and not is_process_placeholder(first):
            root_cause = first
        else:
            root_cause = static_root_cause(finding)
    trigger_path = strip_transport_noise(result.get("trigger_path") or "")
    if not trigger_path or has_transport_noise(trigger_path) or is_process_placeholder(trigger_path):
        trigger_path = ""
    if not trigger_path:
        file_path = str(result.get("file_path") or finding.get("relative_file_path") or finding.get("file_path") or "")
        line = finding.get("start_line") or ""
        trigger_path = (
            f"打开 {demo['demo_url'] or entry_url or site or '站点页面'}，"
            f"无害示例 `{demo['demo_input']}` 应进入 `{file_path}:{line}` 的「{output_sink}」。"
        )
    note = _first_text(result.get("developer_note"), result.get("reproduction_note"), result.get("poc"))
    if has_transport_noise(note):
        note = strip_transport_noise(note)
    return {
        "site_url": site,
        "entry_url": entry_url,
        "visit_url": demo["visit_url"] or entry_url or site,
        "demo_url": demo["demo_url"] or entry_url or site,
        "demo_input": demo["demo_input"],
        "script_url": "；".join(served[:3]),
        "input_source": input_source,
        "output_sink": output_sink,
        "root_cause": root_cause,
        "trigger_path": trigger_path,
        "developer_note": note,
        "embed_urls": "；".join(embed[:5]),
        "file_path": str(result.get("file_path") or finding.get("relative_file_path") or finding.get("file_path") or ""),
        "code_snippet": str(finding.get("code_snippet") or "")[:1200],
    }


def compose_reproduction_note(finding: Dict[str, Any], result: Dict[str, Any] | None = None) -> str:
    fields = extract_repro_fields(finding, result)
    existing = str((result or {}).get("poc") or "").strip()
    if (
        existing.startswith("【入口】")
        and "【输入】" in existing
        and "【输出】" in existing
        and "【访问】" in existing
        and "【无害示例】" in existing
        and not has_transport_noise(existing)
    ):
        return existing
    live = {}
    pack = finding.get("fact_pack") if isinstance(finding.get("fact_pack"), dict) else {}
    if isinstance(pack.get("live_bind"), dict):
        live = pack["live_bind"]
    snapshot = ""
    if live and not live.get("matched"):
        snapshot = "快照推断（live 页面未绑定到该脚本）。"
    lines = [
        f"【入口】{fields['entry_url'] or '未绑定具体页面，使用站点根地址'}",
        f"【访问】{fields['demo_url'] or fields['visit_url'] or fields['entry_url']}",
        f"【无害示例】{fields['demo_input']}",
        f"【输入】{fields['input_source'] or '见命中代码中的外部数据'}",
        f"【输出】{fields['output_sink'] or '见命中代码中的写入/求值点'}",
        f"【根因】{strip_transport_noise(fields['root_cause'])}",
        f"【触发】{snapshot}{fields['trigger_path']}".strip(),
    ]
    if fields.get("script_url"):
        lines.append(f"【脚本】{fields['script_url']}")
    note = fields["developer_note"]
    if note and not note.startswith("【入口】") and not has_transport_noise(note):
        lines.append(f"【说明】{note}")
    return "\n".join(lines)

"""Structured markdown document for a dashboard finding."""

from __future__ import annotations

import json
import re
from typing import Any, Dict, List
from urllib.parse import urlparse

from dashboard.fields import parse_poc_fields

VERIFY_LABELS = {
    "structurally_verified": "结构已验证",
    "locally_verified": "本地已验证",
    "needs_manual_review": "待人工复核",
    "false_positive": "误报",
    "skipped": "已跳过",
}

_REASON_SPLIT = re.compile(
    r"(?:^|\n)\s*(命中点|source|传播|过滤|sink与影响|sink)[:：]\s*",
    re.IGNORECASE,
)
_URL_RE = re.compile(r"https?://[^\s）)】；'\"<>\\]+")
_CODEISH_RE = re.compile(
    r"(function\s*\(|<script|<iframe|<img |postMessage\(|eval\(|innerHTML|</[a-z]+>|const |var |=>)",
    re.IGNORECASE,
)
_STEP_LINE_RE = re.compile(r"^\s*(?:\d+[.)、]|[一二三四五六七八九十]+[、.])\s+(.+)$")


def _text(value: Any) -> str:
    return str(value or "").replace("\r\n", "\n").strip()


def _cell(value: Any) -> str:
    return _text(value).replace("|", "\\|").replace("\n", " ")


def verify_label(status: str) -> str:
    status = _text(status)
    return VERIFY_LABELS.get(status, status or "未标注")


def markdown_filename(item: Dict[str, Any]) -> str:
    domain = re.sub(r"[^a-zA-Z0-9.-]+", "_", _text(item.get("domain")) or "finding")
    uid = _text(item.get("uid"))[:8] or "note"
    return f"{domain}-{uid}.md"


def restore_poc_text(poc: Any) -> str:
    raw = _text(poc)
    if not raw:
        return ""
    if "\n" in raw:
        return raw
    if "；" not in raw:
        return raw
    if "【" in raw and "】" in raw:
        return re.sub(r"；\s*", "\n", raw)
    if _CODEISH_RE.search(raw) or raw.count("；") >= 2:
        return re.sub(r"；\s*", "\n", raw)
    return raw


def _structure_reasoning(text: str) -> str:
    raw = _text(text)
    if not raw:
        return ""
    parts = _REASON_SPLIT.split(raw)
    if len(parts) < 3:
        return raw
    lines = []
    lead = parts[0].strip()
    if lead:
        lines.append(lead)
        lines.append("")
    for i in range(1, len(parts), 2):
        title = parts[i].strip()
        body = parts[i + 1].strip() if i + 1 < len(parts) else ""
        if not body:
            continue
        lines.append(f"- **{title}**：{body}")
    return "\n".join(lines).strip()


def _load_local_repro(value: Any) -> Dict[str, Any]:
    if isinstance(value, dict):
        return value
    text = _text(value)
    if not text.startswith("{"):
        return {}
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return {}
    return data if isinstance(data, dict) else {}


def _fence_lang(text: str) -> str:
    low = text.lower()
    if "<script" in low or "<iframe" in low or "<html" in low or "<img " in low:
        return "html"
    if _CODEISH_RE.search(text):
        return "javascript"
    return "text"


def _unique_urls(*groups: Any) -> List[str]:
    seen: set[str] = set()
    urls: List[str] = []
    for group in groups:
        values = group if isinstance(group, (list, tuple)) else [group]
        for value in values:
            for match in _URL_RE.findall(_text(value)):
                url = match.rstrip(".,;，。")
                if url and url not in seen:
                    seen.add(url)
                    urls.append(url)
    return urls


def _same_host(url: str, base: str) -> bool:
    host = urlparse(url).netloc.lower()
    base_host = urlparse(base).netloc.lower()
    return bool(host and base_host and (host == base_host or host.endswith("." + base_host)))


def _poc_page_urls(entry: str, visit: str, poc: str) -> List[str]:
    pages: List[str] = []
    for url in _unique_urls(poc):
        if url in {entry, visit}:
            continue
        if _same_host(url, entry or visit):
            pages.append(url)
            continue
        if re.search(r"(打开|访问|构造|链接|iframe|window\.open)[^\n]{0,40}" + re.escape(url), poc):
            pages.append(url)
    return pages


def _family_matches(item: Dict[str, Any], local: Dict[str, Any]) -> bool:
    family = str(local.get("family") or local.get("plan_id") or "").lower()
    blob = " ".join(
        [
            str(item.get("vuln_type") or ""),
            str(item.get("sink") or ""),
            str(item.get("sink_kind") or ""),
            str(item.get("rule_id") or ""),
            restore_poc_text(item.get("poc")),
        ]
    ).lower()
    hints = {
        "postmessage": ("postmessage", "message", "onmessage", "eval"),
        "dom_xss": ("xss", "innerhtml", "dom", "html", "srcdoc"),
        "open_redirect": ("redirect", "navigation", "location.href"),
        "token_exposure": ("token", "jwt", "authorization", "secret"),
        "hardcoded_secret": ("secret", "hardcoded", "apikey", "key"),
        "jsbridge": ("jsbridge", "bridge", "javascriptinterface"),
    }
    for key, tokens in hints.items():
        if key in family:
            return any(token in blob for token in tokens)
    return True


def _poc_steps_and_body(poc: str) -> tuple[List[str], str]:
    tagged = parse_poc_fields(poc)
    if tagged.get("入口") or tagged.get("访问"):
        steps = []
        mapping = (
            ("入口", "打开入口页"),
            ("访问", "打开复现 URL"),
            ("无害示例", "填入无害示例"),
            ("输入", "可控输入"),
            ("输出", "观察输出/sink"),
            ("触发", "触发方式"),
            ("说明", "说明"),
        )
        for key, label in mapping:
            value = tagged.get(key) or ""
            if value:
                steps.append(f"{label}：{value}")
        extra = tagged.get("脚本") or ""
        return steps, extra
    steps: List[str] = []
    leftover: List[str] = []
    for line in poc.splitlines():
        match = _STEP_LINE_RE.match(line)
        if match:
            steps.append(match.group(1).strip())
        elif line.strip():
            leftover.append(line)
    return steps, "\n".join(leftover).strip()


def compose_poc_markdown(item: Dict[str, Any]) -> tuple[str, str]:
    entry = _text(item.get("entry_url") or item.get("site_url"))
    visit = _text(item.get("demo_url") or item.get("visit_url") or entry)
    payload = _text(item.get("demo_input"))
    trigger = _text(item.get("trigger_path"))
    poc = restore_poc_text(item.get("poc"))
    local = _load_local_repro(item.get("local_repro"))
    lines = ["## 复现 PoC", ""]
    lines.extend(["### 打开这些地址", ""])
    if entry:
        lines.append(f"- **入口**：<{entry}>")
    if visit and visit != entry:
        lines.append(f"- **无害访问 URL**：<{visit}>")
    elif visit:
        lines.append(f"- **访问 URL**：<{visit}>")
    extra_urls = _poc_page_urls(entry, visit, poc)
    for url in extra_urls:
        lines.append(f"- **PoC URL**：<{url}>")
    if not entry and not visit and not extra_urls:
        lines.append("- 未给出可打开的 URL")
    lines.append("")
    if payload:
        lines.extend(["### 无害示例", "", f"`{payload}`", ""])
    steps, body = _poc_steps_and_body(poc) if poc else ([], "")
    if steps:
        lines.extend(["### 复现步骤", ""])
        for i, step in enumerate(steps, 1):
            lines.append(f"{i}. {step}")
        lines.append("")
    if body:
        lang = _fence_lang(body)
        lines.extend(["### PoC 载荷", "", f"```{lang}", body, "```", ""])
    elif poc and not steps:
        lang = _fence_lang(poc)
        lines.extend(["### PoC 载荷", "", f"```{lang}", poc, "```", ""])
    if not poc:
        lines.extend(["### PoC 载荷", "", "记录里没有独立攻击载荷，按上面的入口/无害示例打开后观察 sink。", ""])
    expect = []
    if trigger:
        expect.append(trigger)
    use_local = _family_matches(item, local) and not (steps or body)
    if use_local:
        for item_text in local.get("success_criteria") or []:
            text = _text(item_text)
            if text and text not in expect:
                expect.append(text)
    if expect:
        lines.extend(["### 成功时会看到", ""])
        for row in expect:
            lines.append(f"- {row}")
        lines.append("")
    local_steps = local.get("steps") if isinstance(local.get("steps"), list) else []
    if use_local and local_steps:
        lines.extend(["### 本地验证步骤", ""])
        for row in local_steps:
            if isinstance(row, dict):
                n = row.get("step") or ""
                action = _text(row.get("action"))
                if action:
                    lines.append(f"{n}. {action}" if n else f"- {action}")
            else:
                text = _text(row)
                if text:
                    lines.append(f"- {text}")
        lines.append("")
    return "\n".join(lines).strip() + "\n", poc


def compose_finding_markdown(item: Dict[str, Any]) -> str:
    source = _text(item.get("input_source")) or "外部输入"
    sink = _text(item.get("output_sink") or item.get("sink")) or "危险点"
    cause = _text(item.get("root_cause"))
    summary = _text(item.get("verification_summary"))
    reasoning = _structure_reasoning(item.get("reasoning") or "")
    vuln_type = _text(item.get("vuln_type")) or "未分类"
    poc_md, _restored = compose_poc_markdown(item)
    lines = [
        f"# {vuln_type}",
        "",
        "| 项 | 内容 |",
        "| --- | --- |",
        f"| 危害 | {_cell(item.get('severity') or 'Low')} |",
        f"| 分数 | {_cell(item.get('score') if item.get('score') is not None else '-')} |",
        f"| 验证 | {_cell(verify_label(str(item.get('verification_status') or '')))} |",
        f"| 站点 | {_cell(item.get('domain'))} |",
        f"| 文件 | `{_cell(item.get('file_path') or '未知文件')}` |",
        f"| 扫描 | {_cell(item.get('scanned_at') or '-')} |",
    ]
    if item.get("exploitable"):
        lines.append("| 利用 | 可利用 |")
    if item.get("sink_kind"):
        lines.append(f"| sink 形态 | `{_cell(item.get('sink_kind'))}` |")
    lines.append("")
    if cause:
        lines.extend(["## 结论", "", cause, ""])
    lines.append(poc_md.rstrip())
    lines.append("")
    lines.extend(
        [
            "## 数据链路",
            "",
            f"- **输入**：{source}",
            f"- **输出**：{sink}",
            "",
        ]
    )
    extras = []
    if summary:
        extras.append(summary)
    if reasoning:
        extras.append(reasoning)
    if extras:
        lines.extend(["## 研判补充", ""])
        lines.extend(extras)
        lines.append("")
    return "\n".join(lines).strip() + "\n"

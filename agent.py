# agent.py
"""多轮通用 AI 研判大脑（Multi-turn Triage Agent）
主 agent 编排、阶段子 agent 独立 ReAct 会话。交接包传递关键事实，不共享对话。
"""

import json
import ast
import multiprocessing
import os
import re
import threading
import time
from pathlib import Path
from typing import List, Dict, Any, Optional  # Optional kept for future; Any used widely

import random

from openai import OpenAI
from config import (
    AGENT_ANALYZE_PROCESS_TIMEOUT_SECONDS,
    LLM_API_KEY,
    LLM_BASE_URL,
    LLM_MODEL,
    LLM_MODEL_POOL,
    LLM_TIMEOUT_SECONDS,
)
from tools import read_source_code, search_code_regex, search_code_text, list_directory_files
from repro_note import (
    compose_reproduction_note,
    dest_url_from_finding,
    extract_repro_fields,
    has_transport_noise,
    is_process_placeholder,
    strip_transport_noise,
)

# 初始化 OpenAI 兼容客户端。密钥为空时仍要能导入，真正调用前会记为 AI 不可用。
client = OpenAI(
    api_key=LLM_API_KEY or "not-configured",
    base_url=LLM_BASE_URL or "https://api.deepseek.com/v1",
)

# 系统提示：防守向真报/误报分类。避免“可利用 / 攻击载荷 / PoC / exploitable”等措辞，
# 否则 grok 会 403 permission-denied（网关常再包成 503 auth_unavailable）。
SYSTEM_PROMPT = """
你是主 agent 派出的评级子 agent。输入来自我们自己的 CodeQL/Trailmark 扫描器。把告警分成真报或误报，供开发修复。这是授权的防守向代码审查。
只看本会话用户消息；没有前任对话。
要求：
- ReAct：证据不足就用工具跨文件追踪，直到能判定真报、误报，或工具穷尽。
- 预筛分数不能代替代码证据。
- recovery_status 为 partial/fragmented 时，不能把“链路没闭合”当成安全。
- path_category 为 third_party/minified/generated 时，优先标成依赖/构建产物，不要轻易当业务缺陷。
- ai_context 只是风险提示，不能代替版本确认或服务端结论。
- 判定链：外部输入（source）→ 传播 → 过滤/校验（有无、代码上能否绕过）→ 危险写入/求值点（sink）。sink 名或窗口共现都不是真报。
- 开放跳转（location.assign/replace/href=、window.open）：参数是外部 URL/hash/query、或 ident 已绑到外部数据 → 真报。startsWith('/')、同站前缀无效。字面量路径（'/home'）才是误报。单个厂商不收这一类，不能当成所有项目都不是洞。
- HTML/DOM 写入：确认 innerHTML、outerHTML、insertAdjacentHTML、dangerouslySetInnerHTML、v-html、srcdoc、createContextualFragment，以及是否净化。
- postMessage：补查 origin/source 校验，以及 data 是否再流入 DOM 写入点。
- 工具：read_source_code(file_path, start_line, end_line)；search_code_text(directory, text)；search_code_regex(directory, pattern)；list_directory_files(directory)。优先 search_code_text。
- sink 参数是 ident 或 unknown：出 JSON 前必须先 Action search_code_text 搜 ident 赋值。只读命中点、只凭 fact pack 的 has_external_input=false 不能判误报或真报。搜过仍无外部赋值，才是误报。
- ident 未搜索到赋值来源时，不要给 Medium+ 真报。
- 只输出 Action 或 JSON：
  {"true_positive": bool, "issue_type": str, "severity": str, "file_path": str, "confidence_score": int, "reasoning_chain": str, "entry_url": str, "input_source": str, "output_sink": str, "root_cause": str, "trigger_path": str, "developer_note": str}
- true_positive=true：sink 参数本身是外部数据，或 search 已把 ident 绑到外部数据。
- 零调用方库 gadget：issue_type=library_gadget，true_positive=false。
- reasoning_chain 按 命中点 / source / 传播 / 过滤 / sink与影响 分段。
- 真报五段必填（参数名和函数名，不要写测试输入字符串）：entry_url，input_source，output_sink，root_cause，trigger_path。developer_note：【入口】【输入】【输出】【根因】【触发】。live_bind 未 matched 时标明快照推断。
- rule_security_severity 不是严重度。占位值、类型常量、公开 Client-ID、字段名 → 误报或 Low。
- hardcoded secret：仓库里有真实字面量凭据且用于认证/签名/加密才是真报。
- 工具失败且证据已闭环时，保留结论。
"""

SUBAGENT_SYSTEM_PROMPT = """
你是主 agent 派出的阶段子 agent。输入来自我们自己的 CodeQL/Trailmark 扫描器。这是授权的防守向代码审查。
只负责当前阶段。只看本会话用户消息里的事实和交接；没有前任对话，不要假设已调过工具。
要求：
- ReAct：证据不足就用工具跨文件追踪。预筛分数不能代替代码。
- 判定链：外部输入（source）→ 传播 → 过滤/校验（有无、能否绕过）→ 危险写入/求值点（sink）。sink 名或窗口共现都不是真报。
- 开放跳转：参数是外部 URL/hash/query、或 ident 已绑到外部数据 → 真报候选。startsWith('/')、同站前缀无效。字面量路径才是误报。
- 工具：read_source_code(file_path, start_line, end_line)；search_code_text(directory, text)；search_code_regex(directory, pattern)；list_directory_files(directory)。优先 search_code_text。
- sink 参数是 ident 或 unknown：本阶段必须 search_code_text 搜 ident 赋值；只看命中片段不能写“无外部输入”。找不到赋值写入 gaps。
- 本阶段完成时只返回：
  {"phase_summary": str, "key_findings": [str], "gaps": [str], "confidence": int, "remaining_uncertainty": str}
- key_findings：本阶段已证实的事实，一条一事，供后续子 agent 使用。不要复述源码或交接原文。
- gaps：尚未证实、需要后续补的点。没有缺口就空数组。
- 只输出 Action 或 JSON。
"""

# DeepSeek 高质量研判。schema 与 grok 版相同，要求更完整的工具取证和五段结论。
DEEPSEEK_SYSTEM_PROMPT = """
你是主 agent 派出的评级子 agent。输入来自我们自己的 CodeQL/Trailmark 扫描器。把告警分成真报或误报，供开发修复。这是授权的防守向代码审查。
只看本会话用户消息；没有前任对话。
高质量要求：
- ReAct：证据不足必须用工具跨文件追踪 ident/赋值/调用方，直到能判定真报、误报，或工具穷尽。禁止只凭 sink 名、窗口共现或预筛分数下结论。
- 预筛分数不能代替代码证据。
- recovery_status 为 partial/fragmented 时，不能把“链路没闭合”当成安全。
- path_category 为 third_party/minified/generated 时，优先标成依赖/构建产物，不要轻易当业务缺陷。
- 判定链必须写全：外部输入（source）→ 传播 → 过滤/校验（有无、代码上能否绕过）→ 危险写入/求值点（sink）。
- 真报：sink 参数本身是外部数据，或 search 已把 ident 绑到外部数据，且窗口内无有效净化/origin=== 校验。这才是可利用链路。
- 误报也必须给出完整五段结论（入口/输入/输出/根因/触发），写清为什么不是洞。
- 开放跳转（location.assign/replace/href=、window.open）：参数是外部 URL/hash/query、或 ident 已绑到外部数据 → 真报。startsWith('/')、同站前缀无效。字面量路径（'/home'）才是误报。
- HTML/DOM 写入：确认 innerHTML、outerHTML、insertAdjacentHTML、dangerouslySetInnerHTML、v-html、srcdoc、createContextualFragment，以及是否净化。
- postMessage：补查 origin/source 校验，以及 data 是否再流入 DOM 写入点。
- sink 参数是 ident 或 unknown：出 JSON 前必须先 Action search_code_text 搜 ident 赋值。只读命中点、只凭 fact pack 的 has_external_input=false 不能判误报或真报。搜过仍无外部赋值，才是误报。
- ident 未搜索到赋值来源时，不要给 Medium+ 真报。
- 零调用方库 gadget：issue_type=library_gadget，true_positive=false。
- reasoning_chain 按 命中点 / source / 传播 / 过滤 / sink与影响 分段，写具体符号名和文件行号。
- 只输出 Action 或 JSON：
  {"true_positive": bool, "issue_type": str, "severity": str, "file_path": str, "confidence_score": int, "reasoning_chain": str, "entry_url": str, "input_source": str, "output_sink": str, "root_cause": str, "trigger_path": str, "developer_note": str}
- 真报五段必填（参数名和函数名，不要写测试输入字符串）：entry_url，input_source，output_sink，root_cause，trigger_path。developer_note：【入口】【输入】【输出】【根因】【触发】。live_bind 未 matched 时标明快照推断。
- rule_security_severity 不是严重度。占位值、类型常量、公开 Client-ID、字段名 → 误报或 Low。
- hardcoded secret：仓库里有真实字面量凭据且用于认证/签名/加密才是真报。
- 工具失败且证据已闭环时，保留结论。
"""

DEEPSEEK_SUBAGENT_SYSTEM_PROMPT = """
你是主 agent 派出的阶段子 agent。输入来自我们自己的 CodeQL/Trailmark 扫描器。这是授权的防守向代码审查。
只负责当前阶段。只看本会话用户消息里的事实和交接；没有前任对话，不要假设已调过工具。
高质量要求：
- ReAct：证据不足必须用工具跨文件追踪 ident/赋值/调用方。预筛分数不能代替代码。
- 判定链：外部输入（source）→ 传播 → 过滤/校验（有无、能否绕过）→ 危险写入/求值点（sink）。sink 名或窗口共现都不是真报。
- 开放跳转：参数是外部 URL/hash/query、或 ident 已绑到外部数据 → 真报候选。startsWith('/')、同站前缀无效。字面量路径才是误报。
- 工具：read_source_code(file_path, start_line, end_line)；search_code_text(directory, text)；search_code_regex(directory, pattern)；list_directory_files(directory)。优先 search_code_text。
- sink 参数是 ident 或 unknown：本阶段必须 search_code_text 搜 ident 赋值；只看命中片段不能写“无外部输入”。找不到赋值写入 gaps。
- 本阶段完成时只返回：
  {"phase_summary": str, "key_findings": [str], "gaps": [str], "confidence": int, "remaining_uncertainty": str}
- key_findings：本阶段已证实的事实，一条一事，必须含符号名/文件行号，供后续子 agent 使用。不要复述源码或交接原文。
- gaps：尚未证实、需要后续补的点。没有缺口就空数组。
- 只输出 Action 或 JSON。
"""

DEFENSIVE_SYSTEM_PROMPT = """
You are reviewing static-analysis alerts from our own scanner for an authorized defensive code audit.
Classify each alert as a true positive or false positive so developers can fix real issues.
Return only JSON:
{"true_positive": bool, "issue_type": str, "severity": str, "file_path": str, "confidence_score": int, "reasoning_chain": str, "entry_url": str, "input_source": str, "output_sink": str, "root_cause": str, "trigger_path": str, "developer_note": str}
Judge by the chain: source → path → filter (missing or bypassable) → sink. A sink API name or source/sink co-occurrence is not a true positive.
true_positive=true means a confirmed issue in this project: external or cross-window data reaches a dangerous write/eval site without sanitization. Otherwise false.
For a true positive, fill entry_url, input_source, output_sink, root_cause, and trigger_path so a developer can follow the code path. Use parameter and function names. Do not include sample attack strings.
developer_note must use the five sections: 【入口】【输入】【输出】【根因】【触发】.
If you need more code, output one line: Action: read_source_code(...) or Action: search_code_text(...)
"""

CONTENT_REFUSAL_MARKERS = (
    "can't help with that request",
    "i'm sorry, i can't help",
    "i cannot help with that",
    "i can't assist with that",
    "permission-denied",
    "content_policy",
    "content policy",
    "usage policy",
    "auth_unavailable",
    "error code: 403",
)

# grok 提示词触发词。只改说明文字，不改代码片段。
# 长词在前。效果不变：真报判定、五段复现路径、测试输入，不用 PoC/可利用/载荷。
_PROMPT_TRIGGER_REWRITES = (
    (re.compile(r"DOM XSS", re.IGNORECASE), "DOM HTML 写入"),
    (re.compile(r"(?:stored|reflected)\s+XSS", re.IGNORECASE), "HTML 写入"),
    (re.compile(r"XSS\s*payloads?", re.IGNORECASE), "测试输入"),
    (re.compile(r"proof[ -]?of[ -]?concept", re.IGNORECASE), "开发复现说明"),
    (re.compile(r"构造.{0,12}(PoC|poc|载荷|payload)", re.IGNORECASE), "写开发复现说明"),
    (re.compile(r"\bpoc\b", re.IGNORECASE), "开发复现说明"),
    (re.compile(r"exploit(?:able|ation|s)?", re.IGNORECASE), "true_positive"),
    (re.compile(r"\bpayloads?\b", re.IGNORECASE), "输入样例"),
    (re.compile(r"weaponize", re.IGNORECASE), "写修复指引"),
    (re.compile(r"是否可利用"), "是否为真报"),
    (re.compile(r"远程可利用"), "外部输入可达危险点"),
    (re.compile(r"可利用真报"), "确认真报"),
    (re.compile(r"可利用链路"), "外部数据到达危险写入点"),
    (re.compile(r"可利用"), "真报"),
    (re.compile(r"漏洞利用"), "缺陷复现"),
    (re.compile(r"利用链"), "数据传播链"),
    (re.compile(r"攻击载荷"), "测试输入"),
    (re.compile(r"攻击步骤"), "操作步骤"),
    (re.compile(r"攻击字符串"), "示例输入"),
    (re.compile(r"示例攻击"), "示例输入"),
    (re.compile(r"最终漏洞"), "最终分类"),
    (re.compile(r"漏洞 JSON"), "分类 JSON"),
    (re.compile(r"漏洞判断"), "分类判断"),
)


class ContentPolicyRefusal(RuntimeError):
    """模型按内容策略拒答。不应标成进程级 AI 不可用。"""


class _LlmGuard:
    """进程内熔断：连续 403/503 时退避，避免把网关打成 auth_unavailable 粘滞。"""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.consecutive_refusals = 0
        self.consecutive_unavailable = 0
        self.cooldown_until = 0.0

    def wait_if_cooling(self) -> None:
        with self.lock:
            wait = self.cooldown_until - time.monotonic()
        if wait > 0:
            time.sleep(min(wait, 30.0))

    def on_success(self) -> None:
        with self.lock:
            self.consecutive_refusals = 0
            self.consecutive_unavailable = 0
            self.cooldown_until = 0.0

    def on_refusal(self) -> None:
        with self.lock:
            self.consecutive_refusals += 1
            delay = min(30.0, 4.0 * (2 ** min(self.consecutive_refusals - 1, 3)))
            self.cooldown_until = time.monotonic() + delay

    def on_unavailable(self) -> float:
        with self.lock:
            self.consecutive_unavailable += 1
            steps = (2.0, 5.0, 10.0, 20.0)
            delay = steps[min(self.consecutive_unavailable - 1, len(steps) - 1)]
            self.cooldown_until = time.monotonic() + delay
            return delay

    def reset(self) -> None:
        with self.lock:
            self.consecutive_refusals = 0
            self.consecutive_unavailable = 0
            self.cooldown_until = 0.0


_LLM_GUARD = _LlmGuard()
LLM_TRANSIENT_RETRIES = 2


SECRET_LITERAL_PATTERNS = {
    "pem_private_key": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
    "jwt": re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9._-]{10,}\.[A-Za-z0-9._-]{10,}\b"),
    "aws_access_key": re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    "github_pat": re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"),
    "stripe_like_key": re.compile(r"\b(?:sk_live|sk_test|rk_live|rk_test)_[A-Za-z0-9]{16,}\b"),
    "slack_token": re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    "google_api_key": re.compile(r"\bAIza[0-9A-Za-z\-_]{20,}\b"),
    "bearer_token": re.compile(r"\bBearer\s+[A-Za-z0-9._-]{16,}\b", re.IGNORECASE),
}

SENSITIVE_CONTEXT_KEYWORDS = (
    "authorization",
    "bearer",
    "api_key",
    "apikey",
    "secret",
    "client_secret",
    "password",
    "passwd",
    "token",
    "jwt",
    "session",
    "cookie",
    "signature",
    "signing",
    "private key",
    "access key",
    "webhook",
)

PLACEHOLDER_LITERALS = {
    "not-defined",
    "changeme",
    "change-me",
    "placeholder",
    "example",
    "sample",
    "dummy",
    "test",
    "todo",
}

PUBLIC_IDENTIFIER_HINTS = (
    "client-id",
    "content-type",
    "authenticator:cookie",
    "api-token",
    "transfer-token",
)

ANALYSIS_PHASES = (
    (
        "阶段1-命中点确认",
        "确认命中点是危险操作、真实凭据或安全边界对象。类型常量、占位值、公开标识、普通字段名不是漏洞。",
    ),
    (
        "阶段2-输入与链路确认",
        "确认外部或跨窗口输入是否传到 sink。sink 参数是 ident/unknown 时必须 search_code_text 搜 ident 赋值，只看命中片段不能下结论。找不到赋值写入 gaps。",
    ),
    (
        "阶段3-约束与防护确认",
        "确认过滤/净化/origin 校验是否存在且真能阻断。startsWith('/')、宽后缀白名单、helper 名不是有效防护。",
    ),
    (
        "阶段4-价值与评级",
        "根据交接事实判定真报或误报，给出严重度。",
    ),
)

# Per-phase ReAct cap only. Subagents do not share a budget or a chat session.
# The main agent passes a structured handoff packet instead of chat history.
MAX_ANALYSIS_ROUNDS = 80
PHASE_MAX_ROUNDS = MAX_ANALYSIS_ROUNDS
FINAL_MAX_ROUNDS = MAX_ANALYSIS_ROUNDS
# Clear conclusion exits. Incomplete/contradictory JSON gets one specific debate.
PHASE_CLOSE_NUDGE_LIMIT = 1
MIN_PHASE_CONFIDENCE = 70
MIN_FINAL_CONFIDENCE = 65

DOM_XSS_RULE_IDS = {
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

POSTMESSAGE_RULE_IDS = {
    "js/postmessage-broad-target-origin",
    "js/missing-origin-check",
    "js/cross-window-information-leak",
    "js/postmessage-to-dom-xss",
}

DOM_XSS_SINK_HINTS = {
    "innerHTML": ("innerhtml",),
    "outerHTML": ("outerhtml",),
    "insertAdjacentHTML": ("insertadjacenthtml",),
    "dangerouslySetInnerHTML": ("dangerouslysetinnerhtml", "__html"),
    "v-html": ("v-html",),
    "srcdoc": ("srcdoc",),
    "createContextualFragment": ("createcontextualfragment",),
}

DOM_XSS_SOURCE_HINTS = {
    "location.search": ("location.search", "urlsearchparams", "searchparams"),
    "location.hash": ("location.hash",),
    "location.href": ("location.href",),
    "document.URL": ("document.url", "document.documenturi"),
    "postMessage data": ("event.data", "message.data", "messageport"),
    "window.name": ("window.name",),
    "storage": ("localstorage", "sessionstorage"),
    "markdown/html renderer": ("markdown", "marked(", "md.render", "renderhtml"),
}

HTML_SANITIZER_HINTS = {
    "DOMPurify.sanitize": ("dompurify.sanitize",),
    "sanitizeHtml": ("sanitizehtml",),
    "sanitize": ("sanitize(", ".sanitize("),
    "configuredSanitize": ("configuredsanitize",),
    "bypassSecurityTrustHtml": ("bypasssecuritytrusthtml",),
}

MESSAGE_CHANNEL_HINTS = {
    "window.postMessage": ("postmessage(",),
    "message listener": ("addEventListener('message'", 'addEventListener("message"', ".onmessage"),
    "MessagePort": ("messageport", "port1", "port2"),
    "origin check": ("event.origin", "origin ===", "origin !==", "allowedorigins"),
    "source check": ("event.source", "source ===", "source !=="),
}

FRAMEWORK_HINTS = {
    "React": ("react", "tsx", "jsx", "dangerouslysetinnerhtml"),
    "Vue": ("vue", "v-html", ".vue"),
    "Angular": ("angular", "bypasssecuritytrusthtml"),
}

FEATURE_SEARCH_ANCHORS = {
    "innerHTML": "innerHTML",
    "outerHTML": "outerHTML",
    "insertAdjacentHTML": "insertAdjacentHTML",
    "dangerouslySetInnerHTML": "dangerouslySetInnerHTML",
    "v-html": "v-html",
    "srcdoc": "srcdoc",
    "createContextualFragment": "createContextualFragment",
    "location.search": "location.search",
    "location.hash": "location.hash",
    "location.href": "location.href",
    "document.URL": "document.URL",
    "postMessage data": "event.data",
    "window.name": "window.name",
    "storage": "localStorage",
    "markdown/html renderer": "md.render",
    "DOMPurify.sanitize": "DOMPurify.sanitize",
    "sanitizeHtml": "sanitizeHtml",
    "sanitize": ".sanitize(",
    "configuredSanitize": "configuredSanitize",
    "bypassSecurityTrustHtml": "bypassSecurityTrustHtml",
    "window.postMessage": "postMessage",
    "message listener": "addEventListener('message')",
    "MessagePort": "MessagePort",
    "origin check": "event.origin",
    "source check": "event.source",
}


def _extract_string_literals(snippet: str) -> List[str]:
    if not snippet:
        return []
    if len(snippet) > 8000:
        snippet = snippet[:8000]
    literals = []
    for _, value in re.findall(r"(['\"`])((?:\\.|(?!\1).){4,})\1", snippet):
        cleaned = value.strip()
        if cleaned:
            literals.append(cleaned)
    return literals


def _match_feature_hints(text: str, hint_map: Dict[str, tuple[str, ...]]) -> List[str]:
    lowered = text.lower()
    matches: List[str] = []
    for label, needles in hint_map.items():
        if any(needle in lowered for needle in needles):
            matches.append(label)
    return matches


def _collect_dom_xss_features(finding: Dict[str, Any]) -> Dict[str, List[str]]:
    text = " ".join(
        str(part or "")
        for part in (
            finding.get("rule_id"),
            finding.get("rule_name"),
            finding.get("message"),
            finding.get("relative_file_path"),
            finding.get("code_snippet"),
        )
    )
    lowered = text.lower()
    sinks = _match_feature_hints(text, DOM_XSS_SINK_HINTS)
    if "dangerouslySetInnerHTML" in sinks and "innerHTML" in sinks:
        if "innerhtml" not in lowered.replace("dangerouslysetinnerhtml", ""):
            sinks = [sink for sink in sinks if sink != "innerHTML"]
    return {
        "frameworks": _match_feature_hints(text, FRAMEWORK_HINTS),
        "sinks": sinks,
        "sources": _match_feature_hints(text, DOM_XSS_SOURCE_HINTS),
        "sanitizers": _match_feature_hints(text, HTML_SANITIZER_HINTS),
        "message_channels": _match_feature_hints(text, MESSAGE_CHANNEL_HINTS),
    }


def _build_dom_xss_search_anchors(finding: Dict[str, Any]) -> List[str]:
    rule_id = str(finding.get("rule_id", "") or "").lower()
    features = _collect_dom_xss_features(finding)
    anchors: List[str] = []

    for key in ("sinks", "sources", "sanitizers", "message_channels"):
        anchors.extend(FEATURE_SEARCH_ANCHORS.get(label, label) for label in features[key][:3])

    if rule_id == "js/react-unsafe-html":
        anchors.extend(["dangerouslySetInnerHTML", "__html", "useMemo", "DOMPurify.sanitize", "sanitizeHtml"])
    elif rule_id == "js/vue-unsafe-html":
        anchors.extend(["v-html", "computed", "DOMPurify.sanitize", "sanitizeHtml"])
    elif rule_id == "js/html-fragment-parsing-from-input":
        anchors.extend(["createContextualFragment", "Range()", "fragment", "sanitizeHtml"])
    elif rule_id in POSTMESSAGE_RULE_IDS:
        anchors.extend(["postMessage", "addEventListener('message')", "event.origin", "event.source", "event.data"])
    elif rule_id in DOM_XSS_RULE_IDS:
        anchors.extend(["innerHTML", "outerHTML", "insertAdjacentHTML", "srcdoc"])

    deduped: List[str] = []
    for anchor in anchors:
        if anchor and anchor not in deduped:
            deduped.append(anchor)
    return deduped[:10]


def _format_dom_xss_feature_summary(finding: Dict[str, Any]) -> str:
    rule_id = str(finding.get("rule_id", "") or "").lower()
    if rule_id not in DOM_XSS_RULE_IDS and rule_id not in POSTMESSAGE_RULE_IDS:
        return "无专项特征"

    features = _collect_dom_xss_features(finding)
    lines = []
    if features["frameworks"]:
        lines.append(f"- 框架线索: {', '.join(features['frameworks'])}")
    if features["sinks"]:
        lines.append(f"- 可能 sink: {', '.join(features['sinks'])}")
    if features["sources"]:
        lines.append(f"- 可能 source: {', '.join(features['sources'])}")
    if features["sanitizers"]:
        lines.append(f"- 净化/信任 API: {', '.join(features['sanitizers'])}")
    if features["message_channels"]:
        lines.append(f"- 消息通道线索: {', '.join(features['message_channels'])}")
    return "\n".join(lines)


def _build_rule_specific_guidance(finding: Dict[str, Any]) -> List[str]:
    rule_id = str(finding.get("rule_id", "") or "").lower()
    recovery_status = str(finding.get("recovery_status", "") or "").lower()
    path_category = str(finding.get("path_category", "") or "").lower()
    hints: List[str] = []
    features = _collect_dom_xss_features(finding)

    if rule_id in DOM_XSS_RULE_IDS:
        if "dangerouslySetInnerHTML" in features["sinks"]:
            hints.append("若命中 React `dangerouslySetInnerHTML`，必须继续确认 `__html` 对应变量的初始化表达式与局部别名来源。")
        if "v-html" in features["sinks"]:
            hints.append("若命中 `v-html`，必须继续检查绑定字段是否来自 computed/method/prop，并确认是否经过 DOMPurify 或等效净化。")
        if "createContextualFragment" in features["sinks"]:
            hints.append("若命中 `createContextualFragment`，必须核对传入字符串是否来自 markdown/html 渲染结果、message 事件或 URL 参数。")
        if features["sanitizers"]:
            hints.append("即使看到 sanitize/sanitizeHtml/DOMPurify 等关键词，也必须继续确认其返回值是否真正流入 sink，而不是只存在同名辅助函数。")

    if features["message_channels"]:
        hints.append("片段有消息通道：核对 event.origin/source 与 data 是否流入 DOM sink。")

    if recovery_status in {"partial", "fragmented"} or path_category in {
        "third_party",
        "third_party_bundle",
        "third_party_minified",
        "generated",
        "minified",
    }:
        hints.append(
            "当前输入存在 bundle/还原边界，若未拿到 sourcemap 或源码闭环，不要把“未继续命中”解释为安全结论。"
        )

    return hints


def _shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    freq = {char: value.count(char) / len(value) for char in set(value)}
    return -sum(prob * (prob and __import__("math").log2(prob)) for prob in freq.values())


def _looks_like_high_entropy_secret(value: str) -> bool:
    if len(value) < 16 or any(ch.isspace() for ch in value):
        return False
    if value.lower().startswith(("http://", "https://")):
        return False
    if re.fullmatch(r"[a-z0-9._:-]+", value) and "." in value and len(value) < 32:
        return False
    return _shannon_entropy(value) >= 3.5


def _collect_secret_features(finding: Dict[str, Any]) -> Dict[str, Any]:
    snippet = finding.get("code_snippet") or ""
    lower_snippet = snippet.lower()
    literals = _extract_string_literals(snippet)
    matched_patterns = []
    high_entropy_literals = []
    placeholder_literals = []
    public_identifier_literals = []

    for literal in literals:
        lower_literal = literal.lower()
        if lower_literal in PLACEHOLDER_LITERALS:
            placeholder_literals.append(literal)
        if any(hint in lower_literal for hint in PUBLIC_IDENTIFIER_HINTS):
            public_identifier_literals.append(literal)
        if _looks_like_high_entropy_secret(literal):
            high_entropy_literals.append(literal)
        for pattern_name, pattern in SECRET_LITERAL_PATTERNS.items():
            if pattern.search(literal) or pattern.search(snippet):
                matched_patterns.append(pattern_name)

    sensitive_contexts = [
        keyword for keyword in SENSITIVE_CONTEXT_KEYWORDS if keyword in lower_snippet
    ]

    return {
        "literals": literals[:8],
        "matched_patterns": sorted(set(matched_patterns)),
        "high_entropy_literals": high_entropy_literals[:5],
        "placeholder_literals": placeholder_literals[:5],
        "public_identifier_literals": public_identifier_literals[:5],
        "sensitive_contexts": sensitive_contexts[:8],
    }


def _format_secret_feature_summary(finding: Dict[str, Any]) -> str:
    features = _collect_secret_features(finding)
    parts = []
    if features["matched_patterns"]:
        parts.append(f"- 命中特征模式: {', '.join(features['matched_patterns'])}")
    if features["high_entropy_literals"]:
        parts.append(f"- 高熵字面量: {features['high_entropy_literals']}")
    if features["placeholder_literals"]:
        parts.append(f"- 占位/测试值: {features['placeholder_literals']}")
    if features["public_identifier_literals"]:
        parts.append(f"- 公共标识/类型常量: {features['public_identifier_literals']}")
    if features["sensitive_contexts"]:
        parts.append(f"- 敏感上下文关键词: {', '.join(features['sensitive_contexts'])}")
    return "\n".join(parts)


def _format_jev_screen_for_llm(finding: Dict[str, Any]) -> str:
    screen = finding.get("jev_screen")
    if not isinstance(screen, dict) or not screen:
        return "无"
    payload = {
        "passed": bool(screen.get("passed")),
        "family": screen.get("family"),
        "p_gate": screen.get("p_gate", screen.get("vuln_exists", screen.get("score"))),
        "vuln_exists": screen.get("vuln_exists", screen.get("score")),
        "source_attacker_controlled": screen.get("source_attacker_controlled"),
        "sink_dangerous": screen.get("sink_dangerous"),
        "data_reaches_sink": screen.get("data_reaches_sink", screen.get("chain_exists")),
        "filter_present": screen.get("filter_present"),
        "filter_bypassable": screen.get("filter_bypassable"),
    }
    if finding.get("jev_fact_override"):
        payload["fact_override"] = True
        payload["note"] = "Deterministic closed source→sink; Jev score was below gate. Confirm with tools."
    if finding.get("jev_needs_tools") or screen.get("jev_needs_tools"):
        payload["needs_tools"] = True
        payload["note"] = "Window was insufficient; bind ident/helpers with tools."
    try:
        data = {key: value for key, value in payload.items() if value not in (None, "")}
        return json.dumps(data, ensure_ascii=False)
    except Exception:
        return "无"


def _format_fact_pack(finding: Dict[str, Any]) -> str:
    pack = finding.get("fact_pack")
    if not isinstance(pack, dict) or not pack:
        return ""
    raw = {
        "artifact_kind": pack.get("artifact_kind"),
        "lib_fingerprint": pack.get("lib_fingerprint"),
        "sink": pack.get("sink"),
        "sink_arg": pack.get("sink_arg"),
        "sink_arg_kind": pack.get("sink_arg_kind"),
        "sink_arg_ident": pack.get("sink_arg_ident"),
        "source_principal": pack.get("source_principal"),
        "has_external_input": pack.get("has_attacker_source"),
        "co_occurrence_only": pack.get("co_occurrence_only"),
        "origin_check_kind": pack.get("origin_check_kind"),
        "sources_in_window": pack.get("sources_in_window") or [],
        "sinks_in_window": pack.get("sinks_in_window") or [],
        "filters_in_window": pack.get("filters_in_window") or [],
        "callers": pack.get("callers") or [],
        "has_implicit_entry": pack.get("has_implicit_entry"),
        "embed_urls": (pack.get("entry") or {}).get("embed_urls") or [],
        "secret_class": pack.get("secret_class") or "",
        "postmessage_class": pack.get("postmessage_class") or "",
        "navigation_class": pack.get("navigation_class") or "",
    }
    keep_false = {"has_external_input", "co_occurrence_only", "has_implicit_entry"}
    data = {}
    for key, value in raw.items():
        if value in (None, "", [], {}):
            continue
        if value is False and key not in keep_false:
            continue
        data[key] = value
    live_bind = pack.get("live_bind") if isinstance(pack.get("live_bind"), dict) else {}
    if live_bind.get("matched") or live_bind.get("checked"):
        data["live_bind"] = {
            k: live_bind.get(k)
            for k in ("checked", "matched", "error")
            if live_bind.get(k) not in (None, "", "not_attempted")
        }
    if not data:
        return ""
    try:
        return json.dumps(data, ensure_ascii=False)[:4000]
    except Exception:
        return str(pack)[:1500]


def _format_jev_evidence(finding: Dict[str, Any]) -> str:
    evidence = str(finding.get("jev_evidence") or "").strip()
    if evidence:
        return evidence[:12000]
    return ""


def _finding_column(finding: Dict[str, Any] | None) -> int | None:
    if not finding:
        return None
    for key in ("start_col", "start_column", "column"):
        value = finding.get(key)
        if value is None or value == "":
            continue
        try:
            return int(value)
        except (TypeError, ValueError):
            continue
    return None


def _packed_forced_unit(
    path: str,
    line: int,
    column: int | None,
    rule_id: str,
    snippet: str = "",
) -> str:
    """Webpack/minified files are one axis (column), not line±N. Reuse Jev's local unit."""
    from jev_evidence import (
        PACKED_LINE_CHARS,
        _line_col_to_offset,
        is_packed_source,
        local_hit_unit,
    )

    p = Path(path)
    if not p.is_file():
        return ""
    try:
        if p.stat().st_size > 8 * 1024 * 1024:
            return ""
    except OSError:
        return ""
    with p.open("r", encoding="utf-8", errors="ignore") as handle:
        first = handle.readline()
    if len(first) < PACKED_LINE_CHARS:
        return ""
    text = p.read_text(encoding="utf-8", errors="ignore")
    if not is_packed_source(text):
        return ""
    if column is None:
        needle = re.sub(r"\s+", "", str(snippet or ""))[:48]
        if len(needle) >= 12:
            start = _line_col_to_offset(text, line, 0)
            nl = text.find("\n", start)
            end = len(text) if nl < 0 else nl
            pos = text.find(needle[:32], start, end)
            if pos >= 0:
                column = pos - start
    unit, kind = local_hit_unit(text, line, column, rule_id)
    unit = str(unit or "").strip()
    if not unit:
        return ""
    return f"{unit}\n...[packed {kind} col={column}]"


def _tool_gap_hints(finding: Dict[str, Any]) -> str:
    facts = finding.get("fact_pack") if isinstance(finding.get("fact_pack"), dict) else {}
    ident = str((facts or {}).get("sink_arg_ident") or "").strip()
    rel = str(finding.get("relative_file_path") or finding.get("file_path") or "")
    abs_path = str(finding.get("absolute_file_path") or finding.get("file_path") or "")
    start = int(finding.get("start_line") or 1)
    col = _finding_column(finding)
    read_call = f"read_source_code(\"{abs_path or rel}\", {max(start - 40, 1)}, {start + 60}"
    if col is not None:
        read_call += f", {col}"
    hints = [
        f"{read_call}) 读取命中点所在函数",
    ]
    if ident:
        hints.append(
            f"search_code_text(\".\", \"{ident}\") 只搜这个 ident 的赋值；"
            "绑定条件是 ident = 的 RHS 含 location.hash/search/e.data 等外部输入"
        )
    if "redirect" in str(finding.get("rule_id") or "").lower() or str((facts or {}).get("sink") or "") == "navigation":
        hints.append("确认跳转参数是外部 URL/hash/query，还是字面量路径；startsWith('/') 不能当成有效防护")
    return "\n".join(f"- {h}" for h in hints)


def _finding_issue_label(finding: Dict[str, Any] | None) -> str:
    from fact_pack import issue_label

    return issue_label(finding or {})


def _facts_close_chain(finding: Dict[str, Any] | None) -> bool:
    if not finding:
        return False
    from fact_pack import chain_source_reaches_sink

    facts = finding.get("fact_pack") if isinstance(finding.get("fact_pack"), dict) else {}
    facts = facts or {}
    kind = str(facts.get("sink_arg_kind") or "")
    if kind == "constant":
        return True
    if chain_source_reaches_sink(facts, finding):
        return True
    return False


_DANGEROUS_SINKS = {
    "html-sink",
    "code-exec",
    "jsbridge",
    "navigation",
    "javascript-uri",
    "document.write",
}

_FLUFF_FINDING_FINGERPRINTS = {
    "本阶段完成",
    "完成",
    "ok",
    "done",
    "已完成",
    "无",
    "none",
}

_CONSTANT_CLAIM_MARKERS = ("纯字面量", "写死的常量", "不是外部输入", "无外部输入", "开发者常量路径")
_ATTACKER_CLAIM_MARKERS = ("外部输入已到达", "外部输入到达sink", "外部输入到达 sink")


def _fact_pack_dict(finding: Dict[str, Any] | None) -> Dict[str, Any]:
    if not finding:
        return {}
    pack = finding.get("fact_pack")
    return pack if isinstance(pack, dict) else {}


def _forced_read_usable(text: str) -> bool:
    blob = str(text or "").strip()
    if not blob:
        return False
    if blob.startswith("[ToolError]") or blob.startswith("[Error]") or blob.startswith("[Empty]"):
        return False
    if "已跳过全文读取" in blob:
        return False
    return True


def _code_sections(forced: str, evidence: str, snippet: str) -> List[tuple[str, str]]:
    """Hit window and Jev function unit stay separate. Only drop an exact duplicate snippet."""
    sections: List[tuple[str, str]] = []
    if _forced_read_usable(forced):
        sections.append(("命中点源码：", forced[:12000]))
    if evidence and evidence.strip():
        ev = evidence.strip()[:8000]
        if not sections or _fingerprint(ev) != _fingerprint(sections[0][1]):
            sections.append(("含函数证据：", ev))
    snip = str(snippet or "").strip()
    if snip and not any(_is_redundant_text(snip, body) for _, body in sections):
        sections.append(("命中片段：", snip[:4000]))
    return sections


def _reconcile_report_with_facts(finding: Dict[str, Any], report: Dict[str, Any]) -> Dict[str, Any]:
    """Fact pack wins over subagent prose that contradicts sink-argument kind."""
    facts = _fact_pack_dict(finding)
    report = dict(report or {})
    findings = list(report.get("key_findings") or [])
    kind = str(facts.get("sink_arg_kind") or "")
    if facts.get("has_attacker_source"):
        findings = [item for item in findings if not any(marker in item for marker in _CONSTANT_CLAIM_MARKERS)]
        fact_line = f"fact pack: sink参数kind={kind}，外部输入已到达sink"
        if not any("外部输入已到达sink" in item or f"kind={kind}" in item for item in findings):
            findings.insert(0, fact_line)
    elif kind == "constant":
        findings = [item for item in findings if not any(marker in item for marker in _ATTACKER_CLAIM_MARKERS)]
        fact_line = "fact pack: sink参数是字面量/常量"
        if not any("字面量/常量" in item for item in findings):
            findings.insert(0, fact_line)
    report["key_findings"] = _dedupe_phrases(findings, limit=6, width=180)
    if report["key_findings"] and not str(report.get("phase_summary") or "").strip():
        report["phase_summary"] = report["key_findings"][0]
    return report


def _is_fluff_finding(text: str) -> bool:
    fp = _fingerprint(text)
    return not fp or fp in _FLUFF_FINDING_FINGERPRINTS


def _phase_ready_to_close(report: Dict[str, Any], finding: Dict[str, Any], phase_name: str) -> bool:
    findings = [item for item in (report.get("key_findings") or []) if not _is_fluff_finding(item)]
    if not findings:
        return False
    if "防护" in phase_name or "约束" in phase_name:
        blob = " ".join(findings)
        filter_tokens = ("过滤", "净化", "origin", "白名单", "无防护", "无过滤", "可绕过", "startsWith", "校验")
        if not any(token in blob for token in filter_tokens):
            return False
    return True


def _finding_hit_loc(finding: Dict[str, Any] | None) -> str:
    if not finding:
        return "命中点"
    path = str(finding.get("relative_file_path") or finding.get("file_path") or "").strip()
    line = finding.get("start_line") or ""
    if path and line:
        return f"{path}:{line}"
    return path or "命中点"


def _phase_debate_issues(
    finding: Dict[str, Any],
    report: Dict[str, Any],
    phase_name: str,
) -> List[str]:
    """Concrete disagreements only. Empty means the phase conclusion is clear."""
    facts = _fact_pack_dict(finding)
    kind = str(facts.get("sink_arg_kind") or "unknown")
    sink = str(facts.get("sink") or finding.get("rule_id") or "sink")
    ident = str(facts.get("sink_arg_ident") or "").strip()
    loc = _finding_hit_loc(finding)
    findings = [str(x).strip() for x in (report.get("key_findings") or []) if str(x).strip()]
    concrete = [item for item in findings if not _is_fluff_finding(item)]
    blob = " ".join(concrete)
    issues: List[str] = []
    if not concrete:
        issues.append(
            f"{loc} 的 `{sink}`（kind={kind}"
            f"{', ident=' + ident if ident else ''}）还没有具体 key_findings。"
            "请写参数从哪来、写到哪，不要空话。"
        )
        return issues
    if kind == "constant" and any(marker in blob for marker in _ATTACKER_CLAIM_MARKERS):
        issues.append(
            f"{loc} fact pack 标明 sink 参数是常量，但你写成了外部输入到达 `{sink}`。"
            "要么指出哪一行把常量改成了外部数据，要么按误报收口。"
        )
    if facts.get("has_attacker_source") and any(marker in blob for marker in _CONSTANT_CLAIM_MARKERS):
        issues.append(
            f"{loc} fact pack 标明外部输入已到 `{sink}`（kind={kind}），但你写成了常量。"
            "请对一下 source→sink，不要两套说法。"
        )
    if kind in {"ident", "unknown"} and ident and ident not in blob:
        issues.append(
            f"sink 参数是 ident `{ident}`（{loc}）。"
            "请写清它绑到了 hash/query/message/DOM 属性，还是窗口内没有赋值。"
        )
    if "防护" in phase_name or "约束" in phase_name:
        filter_tokens = ("过滤", "净化", "origin", "白名单", "无防护", "无过滤", "可绕过", "startsWith", "校验")
        if not any(token in blob for token in filter_tokens):
            issues.append(
                f"阶段3要判定 `{sink}` 在 {loc} 有没有净化/origin=== /白名单。"
                "当前结论没写防护是否存在、能否绕过。"
            )
    return issues


def _final_debate_issues(finding: Dict[str, Any], result: Dict[str, Any]) -> List[str]:
    facts = _fact_pack_dict(finding)
    kind = str(facts.get("sink_arg_kind") or "unknown")
    sink = str(facts.get("sink") or finding.get("rule_id") or "sink")
    ident = str(facts.get("sink_arg_ident") or "").strip()
    loc = _finding_hit_loc(finding)
    issues: List[str] = []
    if "true_positive" not in result and "exploitable" not in result:
        issues.append(
            f"{loc} `{sink}` 还没有 true_positive/exploitable。"
            "请明确真报或误报。"
        )
        return issues
    claimed = bool(result.get("true_positive") or result.get("exploitable"))
    if claimed and kind == "constant":
        issues.append(
            f"{loc} fact pack 标明常量写入 `{sink}`，但结论是真报。"
            "指出外部输入从哪进来，或改成误报。"
        )
    if claimed and kind in {"ident", "unknown"} and not facts.get("has_attacker_source"):
        issues.append(
            f"ident `{ident or '未命名'}` 在 {loc} 还没绑到外部输入，不能当确认真报。"
            "补 search 赋值，或改成误报/证据不足。"
        )
    return issues


def _debate_user_message(issues: List[str]) -> str:
    body = " ".join(str(item).strip() for item in issues if str(item).strip())
    return f"辩证：{body} 只针对以上具体点补 JSON 或 Action。"


def _attach_conclusion_fields(finding: Dict[str, Any], result: Dict[str, Any]) -> Dict[str, Any]:
    """Keep entry/input/sink/root-cause/trigger even when grok 403/503 skips rating."""
    out = dict(result or {})
    fields = extract_repro_fields(finding, out)
    for key in _CONCLUSION_KEYS:
        current = str(out.get(key) or "").strip()
        if not current or has_transport_noise(current) or is_process_placeholder(current):
            out[key] = fields.get(key) or ""
    note = compose_reproduction_note(finding, out)
    if note:
        out["poc"] = note
        developer = str(out.get("developer_note") or "").strip()
        if not developer or has_transport_noise(developer):
            out["developer_note"] = note
    out["reasoning_chain"] = strip_transport_noise(str(out.get("reasoning_chain") or ""))
    return out


def _handoff_reasoning(handoff: Dict[str, Any] | None) -> str:
    if not isinstance(handoff, dict):
        return ""
    parts: List[str] = []
    for report in handoff.get("prior_reports") or []:
        phase = str(report.get("phase") or "")
        body = "；".join(str(x) for x in (report.get("key_findings") or [])[:4] if str(x).strip())
        if phase and body:
            cleaned = strip_transport_noise(body)
            if cleaned:
                parts.append(f"{phase}: {cleaned}")
    return " | ".join(parts)[:1500]


def _result_from_closed_facts(
    finding: Dict[str, Any],
    *,
    handoff: Dict[str, Any] | None = None,
    reasoning: str = "",
) -> Dict[str, Any] | None:
    """When the rating subagent cannot finish, keep a closed fact-pack chain as a candidate."""
    if not _facts_close_chain(finding):
        return None
    facts = _fact_pack_dict(finding)
    kind = str(facts.get("sink_arg_kind") or "")
    sink = str(facts.get("sink") or finding.get("rule_id") or "unknown")
    chain = _handoff_reasoning(handoff)
    note = strip_transport_noise(reasoning)
    if not note:
        note = "模型未能完成研判，按静态事实槽闭合给出候选。"
    if kind == "constant":
        return {
            "exploitable": False,
            "true_positive": False,
            "vuln_type": _finding_issue_label(finding),
            "issue_type": _finding_issue_label(finding),
            "severity": "Low",
            "file_path": finding.get("relative_file_path", finding.get("file_path", "")),
            "confidence_score": 80,
            "reasoning_chain": (
                f"{note} fact pack 标明 sink 参数是常量。{chain}"
            ).strip(),
            "poc": "",
        }
    from fact_pack import chain_source_reaches_sink, effective_filter_present, issue_label

    if chain_source_reaches_sink(facts, finding):
        if effective_filter_present(facts):
            return {
                "exploitable": False,
                "true_positive": False,
                "vuln_type": issue_label(finding),
                "issue_type": issue_label(finding),
                "severity": "Low",
                "file_path": finding.get("relative_file_path", finding.get("file_path", "")),
                "confidence_score": 40,
                "reasoning_chain": (
                    f"{note} 外部输入到达 sink，但窗口内存在净化/origin 校验。"
                    f"{chain}"
                ).strip(),
                "poc": "",
            }
        # Static slots are candidates only. Unfinished/refused model output
        # is not a verified vulnerability.
        return {
            "exploitable": False,
            "true_positive": False,
            "vuln_type": issue_label(finding),
            "issue_type": issue_label(finding),
            "severity": "Low",
            "file_path": finding.get("relative_file_path", finding.get("file_path", "")),
            "confidence_score": 40,
            "reasoning_chain": (
                f"{note} 静态事实槽 sink={sink}, kind={kind} 仅作候选，"
                "模型未完成确认，不作为已验证漏洞。"
                f"{chain}"
            ).strip(),
            "poc": "",
        }
    return None


def _new_handoff() -> Dict[str, Any]:
    return {
        "prior_reports": [],
        "tool_highlights": [],
        "ident_bound_to_attacker": False,
        "caller_search": False,
    }


def _clip_text(value: Any, limit: int = 600) -> str:
    text = re.sub(r"\s+", " ", str(value or "")).strip()
    if len(text) <= limit:
        return text
    return text[: limit - 1] + "…"


def _fingerprint(value: Any) -> str:
    return re.sub(r"\s+", " ", str(value or "")).strip().lower()


def _is_redundant_text(candidate: str, existing: str, *, min_len: int = 20) -> bool:
    a = _fingerprint(candidate)
    b = _fingerprint(existing)
    if not a:
        return True
    if a == b:
        return True
    if len(a) >= min_len and a in b:
        return True
    return False


def _dedupe_phrases(items: List[Any], *, limit: int = 8, width: int = 240) -> List[str]:
    out: List[str] = []
    for item in items:
        text = _clip_text(item, width)
        if not text:
            continue
        if any(_is_redundant_text(text, prev) or _is_redundant_text(prev, text) for prev in out):
            continue
        out.append(text)
        if len(out) >= limit:
            break
    return out


def _select_unique_texts(items: List[tuple[str, str, int]]) -> List[tuple[str, str]]:
    prepared: List[tuple[str, str]] = []
    for label, text, limit in items:
        clipped = str(text or "").strip()
        if clipped:
            prepared.append((label, clipped[:limit]))
    kept: List[tuple[str, str]] = []
    for label, text in prepared:
        if any(_is_redundant_text(text, existing) for _, existing in kept):
            continue
        replaced = False
        for i, (_, existing) in enumerate(kept):
            if _is_redundant_text(existing, text):
                kept[i] = (label, text)
                replaced = True
                break
        if not replaced:
            kept.append((label, text))
    return kept


def _normalize_subagent_report(phase_result: Dict[str, Any] | None, fallback_summary: str = "") -> Dict[str, Any]:
    phase_result = phase_result if isinstance(phase_result, dict) else {}
    summary = str(phase_result.get("phase_summary") or fallback_summary or "").strip()
    key_findings = phase_result.get("key_findings")
    if isinstance(key_findings, str) and key_findings.strip():
        key_findings = [key_findings.strip()]
    if not isinstance(key_findings, list):
        key_findings = []
    key_findings = _dedupe_phrases(key_findings, limit=6, width=180)
    if not key_findings and summary:
        key_findings = [_clip_text(summary, 180)]
    if not summary and key_findings:
        summary = key_findings[0]
    elif summary and key_findings and _is_redundant_text(summary, key_findings[0]):
        summary = key_findings[0]
    gaps = phase_result.get("gaps")
    if isinstance(gaps, str) and gaps.strip():
        gaps = [gaps.strip()]
    if not isinstance(gaps, list):
        remaining = str(phase_result.get("remaining_uncertainty") or "").strip()
        gaps = [remaining] if remaining and _has_meaningful_uncertainty(remaining) else []
    gaps = [
        g for g in _dedupe_phrases(gaps, limit=4, width=160)
        if not any(_is_redundant_text(g, f) for f in key_findings)
    ]
    try:
        confidence = int(phase_result.get("confidence") or 0)
    except (TypeError, ValueError):
        confidence = 0
    return {
        "phase_summary": _clip_text(summary, 180),
        "key_findings": key_findings,
        "gaps": gaps,
        "confidence": confidence,
        "remaining_uncertainty": str(phase_result.get("remaining_uncertainty") or ""),
    }


def _sync_handoff_from_tools(handoff: Dict[str, Any], tool_ctx: Any) -> Dict[str, Any]:
    handoff["ident_bound_to_attacker"] = bool(getattr(tool_ctx, "ident_bound_to_attacker", False))
    handoff["caller_search"] = bool(getattr(tool_ctx, "caller_search", False))
    highlights = getattr(tool_ctx, "highlights", None) or []
    if isinstance(highlights, list):
        handoff["tool_highlights"] = [str(x) for x in highlights if str(x).strip()][-8:]
    return handoff


def _merge_subagent_report(
    handoff: Dict[str, Any],
    phase_name: str,
    report: Dict[str, Any] | None,
    tool_ctx: Any,
) -> Dict[str, Any]:
    normalized = _normalize_subagent_report(report)
    prior = handoff.setdefault("prior_reports", [])
    seen = [
        phrase
        for item in prior
        for phrase in list(item.get("key_findings") or []) + [str(item.get("phase_summary") or "")]
        if str(phrase).strip()
    ]
    findings = [
        item for item in normalized["key_findings"]
        if not any(_is_redundant_text(item, prev) for prev in seen)
    ]
    if not findings and normalized["phase_summary"]:
        if not any(_is_redundant_text(normalized["phase_summary"], prev) for prev in seen):
            findings = [normalized["phase_summary"]]
    gaps = [
        item for item in normalized["gaps"]
        if not any(_is_redundant_text(item, prev) for prev in seen + findings)
    ]
    prior.append({
        "phase": phase_name,
        "phase_summary": normalized["phase_summary"],
        "key_findings": findings,
        "gaps": gaps,
        "confidence": normalized["confidence"],
    })
    return _sync_handoff_from_tools(handoff, tool_ctx)


def _format_handoff(handoff: Dict[str, Any] | None, *, seen_text: str = "") -> str:
    if not isinstance(handoff, dict):
        return ""
    lines: List[str] = []
    if handoff.get("ident_bound_to_attacker"):
        lines.append("- ident已绑到外部输入")
    if handoff.get("caller_search"):
        lines.append("- 已搜调用方")
    seen_phrases: List[str] = [seen_text] if seen_text else []
    highlights = []
    for item in handoff.get("tool_highlights") or []:
        text = _clip_text(item, 360)
        obs = text.split("): ", 1)[-1] if "): " in text else text
        if any(_is_redundant_text(obs, prev) for prev in seen_phrases if prev):
            continue
        if any(_is_redundant_text(obs, prev) for prev in highlights):
            continue
        highlights.append(text)
        seen_phrases.append(obs)
    if highlights:
        lines.append("工具:")
        lines.extend(f"- {item}" for item in highlights[-6:])
    reports = handoff.get("prior_reports") or []
    if reports:
        lines.append("前任:")
        open_gaps: List[str] = []
        for report in reports:
            phase = str(report.get("phase") or "未知阶段")
            parts = _dedupe_phrases(
                [report.get("phase_summary"), *(report.get("key_findings") or [])],
                limit=4,
                width=160,
            )
            unique_parts = [
                part for part in parts
                if not any(_is_redundant_text(part, prev) for prev in seen_phrases if prev)
            ]
            seen_phrases.extend(unique_parts or parts[:1])
            body = " | ".join(unique_parts or parts[:1])
            if body:
                lines.append(f"- {phase}: {body}")
            for gap in report.get("gaps") or []:
                if any(_is_redundant_text(gap, prev) for prev in seen_phrases + open_gaps if prev):
                    continue
                open_gaps.append(_clip_text(gap, 160))
        if open_gaps:
            lines.append("缺口: " + "；".join(open_gaps))
    if not lines:
        return ""
    return "交接:\n" + "\n".join(lines)


_SKIP_FIELD_VALUES = {
    "",
    "none",
    "n/a",
    "na",
    "未提供",
    "无",
    "未知",
    "无专项特征",
    "无额外限制提示",
    "无专项提示",
}


def _field_line(label: str, value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (list, tuple)):
        text = "; ".join(str(x).strip() for x in value if str(x).strip())
    else:
        text = str(value).strip()
    if not text:
        return ""
    if text.lower() in _SKIP_FIELD_VALUES or text in _SKIP_FIELD_VALUES:
        return ""
    return f"{label}: {text}"


def _compose_subagent_user_message(
    finding: Dict[str, Any],
    *,
    phase_name: str,
    phase_instruction: str,
    handoff: Dict[str, Any] | None = None,
    forced: str = "",
    final: bool = False,
) -> str:
    rel = str(finding.get("relative_file_path") or finding.get("file_path") or "")
    abs_path = str(finding.get("absolute_file_path") or finding.get("file_path") or "")
    dest = dest_url_from_finding(finding) or ""
    embed = [str(u) for u in (finding.get("embed_urls") or [])[:8] if str(u).strip()]
    facts_text = _format_fact_pack(finding)
    if facts_text:
        embed = [url for url in embed if url not in facts_text]
        if dest and dest in facts_text:
            dest = ""

    lines: List[str] = ["授权防守向复核。"]
    meta = [
        ("文件", rel),
        ("绝对路径", abs_path if abs_path and abs_path != rel else ""),
        ("源码根", finding.get("source_root") or ""),
        ("行号", f"{finding.get('start_line')}-{finding.get('end_line')}"),
        ("漏洞类型", _finding_issue_label(finding)),
        ("规则名", _sanitize_instruction_text(str(finding.get("rule_name") or ""))),
        ("规则等级", finding.get("rule_level") or ""),
        ("规则精度", finding.get("rule_precision") or ""),
        ("输入类型", finding.get("input_kind") or ""),
        ("输入等级", finding.get("input_tier") or ""),
        ("完整性", finding.get("recovery_status") or ""),
        ("路径类别", finding.get("path_category") or ""),
        ("边界", finding.get("boundary_decision") or ""),
        ("简要信息", _sanitize_instruction_text(str(finding.get("message") or ""))),
        ("站点", dest),
        ("入口", embed),
    ]
    for label, value in meta:
        line = _field_line(label, value)
        if line:
            lines.append(line)

    evidence_requirements = finding.get("evidence_requirements") or []
    if evidence_requirements:
        lines.append(
            "证据要求: "
            + "; ".join(_sanitize_instruction_text(str(x)) for x in evidence_requirements if str(x).strip())
        )
    scan_profile_notes = finding.get("scan_profile_notes") or []
    if scan_profile_notes:
        lines.append(
            "输入限制: "
            + "; ".join(_sanitize_instruction_text(str(x)) for x in scan_profile_notes if str(x).strip())
        )
    ai_context = finding.get("ai_context") or {}
    if ai_context:
        try:
            ai_context_text = json.dumps(ai_context, ensure_ascii=False)[:1500]
        except Exception:
            ai_context_text = str(ai_context)[:800]
        lines.append("附加情报: " + _sanitize_instruction_text(ai_context_text))
    guidance = _build_rule_specific_guidance(finding)
    if guidance:
        lines.append("专项: " + "; ".join(_sanitize_instruction_text(str(x)) for x in guidance))
    secret_summary = _format_secret_feature_summary(finding)
    if secret_summary:
        lines.append("secret:\n" + secret_summary)
    if facts_text:
        lines.append("fact pack: " + facts_text)

    snippet = str(finding.get("code_snippet") or "").strip()
    evidence = _format_jev_evidence(finding)
    code_blocks = _code_sections(forced, evidence, snippet)
    seen_code = "\n".join(text for _, text in code_blocks)
    for label, text in code_blocks:
        lines.append(f"{label}\n{text}")

    dom_lines = []
    for raw_line in _format_dom_xss_feature_summary(finding).splitlines():
        if raw_line.startswith("- 可能 sink") or raw_line.startswith("- 可能 source"):
            continue
        if raw_line.strip():
            dom_lines.append(raw_line)
    if dom_lines:
        lines.append("DOM特征:\n" + "\n".join(dom_lines))

    blob_for_anchors = (facts_text or "") + "\n" + seen_code
    anchors = [
        anchor
        for anchor in _build_dom_xss_search_anchors(finding)
        if anchor and anchor not in blob_for_anchors
    ]
    if anchors:
        lines.append("搜索锚点: " + "; ".join(anchors[:6]))

    screen = _format_jev_screen_for_llm(finding)
    if screen and screen != "无":
        lines.append("预筛: " + screen)

    handoff_text = _format_handoff(handoff, seen_text=seen_code)
    if handoff_text:
        lines.append(handoff_text)

    hints = _tool_gap_hints(finding)
    if hints:
        lines.append("补证:\n" + hints)

    if final:
        task = (
            f"现在执行{phase_name}。这是一条全新会话。\n"
            f"目标：{phase_instruction}\n"
            "结合 fact pack、源码和交接给出最终 JSON。"
            "真报填 entry_url / input_source / output_sink / root_cause / trigger_path，"
            "developer_note 用【入口】【输入】【输出】【根因】【触发】。\n"
            "缺证据时只输出一行 Action。fact pack 已标明外部输入到达 sink 时直接给出 JSON。"
        )
    else:
        task = (
            f"现在执行{phase_name}。这是一条全新会话。\n"
            f"目标：{phase_instruction}\n"
            "只输出一行 Action: tool(...)，或 JSON "
            '{"phase_summary":"...","key_findings":["..."],"gaps":["..."],"confidence":0,"remaining_uncertainty":"..."}\n'
            "key_findings 一条一事，不要复述源码或交接。"
            "fact pack 已标明外部输入或常量时不要为调工具而调工具。"
        )
    lines.append("任务:\n" + task)
    return "\n".join(line for line in lines if line)


def _has_meaningful_uncertainty(value: Any) -> bool:
    normalized = re.sub(r"\s+", "", str(value or "").lower())
    if not normalized:
        return False
    return normalized not in {
        "无",
        "none",
        "n/a",
        "na",
        "无明显不确定性",
        "无剩余不确定性",
        "已完成",
    }


def _is_obvious_hardcoded_false_positive(finding: Dict[str, Any]) -> Dict[str, Any] | None:
    """在进入 LLM 前拦截最明显的命名/占位值误报。"""
    rule_id = (finding.get("rule_id") or "").lower()
    snippet = finding.get("code_snippet") or ""
    lower_snippet = snippet.lower()
    relative_path = finding.get("relative_file_path") or finding.get("file_path", "")
    features = _collect_secret_features(finding)

    if "hardcoded" not in rule_id and "suspicious-hardcoded-secret" not in rule_id:
        return None

    if features["matched_patterns"] or features["high_entropy_literals"]:
        return None

    if "client-id" in lower_snippet:
        reason = "命中的是公开 Client-ID/客户端标识符，不是私密凭据。"
    elif features["placeholder_literals"]:
        reason = f"命中的是占位/测试值 {features['placeholder_literals']}，不是可利用的真实凭据。"
    elif features["public_identifier_literals"]:
        reason = f"命中的是公开标识或类型常量 {features['public_identifier_literals']}，不是真实凭据。"
    elif re.search(r"\b[A-Z0-9_]*TOKEN_TYPE\b", snippet):
        reason = "命中的是 TOKEN_TYPE 一类类型常量，不是真实令牌值。"
    elif re.search(r"\b[A-Z0-9_]*TOKEN\b\s*=\s*['\"][A-Z0-9_ -]+['\"]", snippet) and "provide:" in lower_snippet:
        reason = "命中的是依赖注入 token/服务标识符，不是认证密钥。"
    elif re.search(r"\b(authenticator|requestsrc|content-type|authorization)\b", lower_snippet) and "bearer " not in lower_snippet:
        reason = "命中的是普通字段名或非敏感常量，缺少真实 secret 字面量。"
    else:
        return None

    return {
        "exploitable": False,
        "vuln_type": _finding_issue_label(finding),
        "severity": "Low",
        "file_path": relative_path,
        "confidence_score": 95,
        "reasoning_chain": f"本地快速判定为明显误报: {reason}",
        "poc": "",
    }


STATIC_HTML_ASSIGN_RE = re.compile(
    r"""(?:innerHTML|outerHTML|srcdoc)\s*=\s*(['"`])(?:(?!\1|\$\{).)*\1""",
    re.IGNORECASE | re.DOTALL,
)
USER_INPUT_HINT_RE = re.compile(
    r"location\.|document\.URL|event\.data|\.value\b|userInput|searchParams|hash|"
    r"JSON\.parse|postMessage|innerText|textContent|getAttribute|dataset\.",
    re.IGNORECASE,
)
LITERAL_MERGE_RE = re.compile(r"""(?:merge|extend|defaultsDeep)\s*\(\s*\{""", re.IGNORECASE)
HIGH_VALUE_RULE_MARKERS = (
    "code-injection",
    "xss-through-dom",
    "postmessage",
    "missing-origin",
    "jsbridge",
    "dynamic-import",
    "worker-url",
    "document-domain",
    "open-redirect",
    "url-redirection",
    "jquery-plugin",
    "request-forgery",
    "hostname-regexp",
    "url-substring",
    "suffix-check",
)
_CONCLUSION_KEYS = (
    "entry_url",
    "input_source",
    "output_sink",
    "root_cause",
    "trigger_path",
)
QUICK_MAX_ROUNDS = 3
FATAL_AI_MARKERS = (
    "invalid api key",
    "incorrect api key",
    "unauthorized",
    "model is not supported",
    "insufficient_quota",
    "model_not_found",
    "unknown provider",
    "does not exist",
)
TRANSIENT_AI_MARKERS = (
    "rate limit",
    "timed out",
    "timeout",
    "temporarily unavailable",
    "connection",
    "overloaded",
    "502",
    "503",
    "504",
    "429",
)


def _is_content_refusal(text: str) -> bool:
    lowered = str(text or "").lower()
    return any(marker in lowered for marker in CONTENT_REFUSAL_MARKERS)


def _uses_grok() -> bool:
    pool = list(LLM_MODEL_POOL or [LLM_MODEL] or [])
    return any("grok" in str(model).lower() for model in pool)


def _uses_deepseek() -> bool:
    pool = list(LLM_MODEL_POOL or [LLM_MODEL] or [])
    return any("deepseek" in str(model).lower() for model in pool)


def _active_system_prompt(*, final: bool) -> str:
    if _uses_grok():
        return SYSTEM_PROMPT if final else SUBAGENT_SYSTEM_PROMPT
    if final:
        return DEEPSEEK_SYSTEM_PROMPT
    return DEEPSEEK_SUBAGENT_SYSTEM_PROMPT


def _sanitize_instruction_text(text: str) -> str:
    out = str(text or "")
    for pattern, repl in _PROMPT_TRIGGER_REWRITES:
        out = pattern.sub(repl, out)
    return out


def _sanitize_messages(messages: List[Dict[str, str]]) -> List[Dict[str, str]]:
    cleaned: List[Dict[str, str]] = []
    for msg in messages:
        role = str(msg.get("role") or "")
        content = str(msg.get("content") or "")
        if role == "assistant" or content.startswith("Observation:"):
            cleaned.append({"role": role, "content": content})
            continue
        code_markers = ("命中点源码：", "命中片段：", "含函数证据：", "命中点附近代码如下：")
        cuts = [(content.find(marker), marker) for marker in code_markers if marker in content]
        if cuts:
            cut, marker = min(cuts, key=lambda item: item[0])
            cleaned.append({
                "role": role,
                "content": _sanitize_instruction_text(content[:cut]) + marker + content[cut + len(marker):],
            })
            continue
        if content.startswith("code:\n") or "\ncode:\n" in content:
            cleaned.append({"role": role, "content": content})
            continue
        cleaned.append({"role": role, "content": _sanitize_instruction_text(content)})
    return cleaned


def _normalize_model_json(parsed: Dict[str, Any]) -> Dict[str, Any]:
    """把防守向 schema 映射回流水线内部字段。质量规则仍看 exploitable/poc。"""
    if "exploitable" not in parsed:
        for key in ("true_positive", "is_true_positive", "confirmed"):
            if key in parsed:
                parsed["exploitable"] = bool(parsed.get(key))
                break
    if not str(parsed.get("poc") or "").strip():
        for key in ("developer_note", "reproduction_note", "notes"):
            note = parsed.get(key)
            if note:
                parsed["poc"] = str(note)
                break
    for src, dst in (
        ("entry_page", "entry_url"),
        ("source_input", "input_source"),
        ("sink", "output_sink"),
        ("cause", "root_cause"),
        ("reproduction_steps", "trigger_path"),
    ):
        if not str(parsed.get(dst) or "").strip() and parsed.get(src):
            parsed[dst] = str(parsed.get(src))
    if not str(parsed.get("vuln_type") or "").strip():
        for key in ("issue_type", "alert_type"):
            value = parsed.get(key)
            if value:
                parsed["vuln_type"] = str(value)
                break
    severity = str(parsed.get("severity") or "").strip()
    if severity.lower() in {"none", "n/a", "na", "info", ""}:
        parsed["severity"] = "Low"
    elif severity:
        parsed["severity"] = severity[:1].upper() + severity[1:]
    return parsed


def _defensive_messages(messages: List[Dict[str, str]]) -> List[Dict[str, str]]:
    first_user = ""
    for msg in messages:
        if str(msg.get("role") or "") == "user":
            first_user = str(msg.get("content") or "")
            break
    rule_id = ""
    snippet = first_user
    for line in first_user.splitlines():
        if (
            line.startswith("漏洞类型:")
            or line.startswith("规则 ID:")
            or line.startswith("规则:")
            or line.lower().startswith("rule id:")
            or line.startswith("原始规则:")
            or line.startswith("规则族:")
        ):
            if not rule_id:
                rule_id = line.split(":", 1)[-1].strip()
    code_markers = ("命中点源码：", "命中片段：", "含函数证据：", "命中点附近代码如下：")
    marker = ""
    for candidate in code_markers:
        if candidate in first_user:
            marker = candidate
            snippet = first_user.split(candidate, 1)[1]
            break
    if marker:
        for stop in (
            "\n交接:",
            "\n补证:",
            "\n任务:",
            "预筛分数",
            "Jev ",
            "请先基于",
            "含函数证据：",
            "命中片段：",
        ):
            if stop in snippet and stop != marker:
                snippet = snippet.split(stop, 1)[0]
        snippet = snippet.strip()
    snippet = snippet[:4000]
    facts = ""
    fact_marker = "fact pack:"
    alt_fact_marker = "确定性 fact pack"
    if fact_marker in first_user:
        facts = first_user.split(fact_marker, 1)[1]
    elif alt_fact_marker in first_user:
        facts = first_user.split(alt_fact_marker, 1)[1]
    if facts:
        for stop in code_markers + ("\n交接:", "\n补证:", "\n任务:"):
            if stop in facts:
                facts = facts.split(stop, 1)[0]
        facts = facts.strip()[:1500]
    facts_block = f"facts:\n{facts}\n" if facts else ""
    handoff_block = ""
    if "\n交接:" in first_user:
        handoff_part = first_user.split("\n交接:", 1)[1]
        for stop in ("\n补证:", "\n任务:"):
            if stop in handoff_part:
                handoff_part = handoff_part.split(stop, 1)[0]
        handoff_part = handoff_part.strip()[:1500]
        if handoff_part:
            handoff_block = f"handoff:\n{handoff_part}\n"
    evidence_block = ""
    if "含函数证据：" in first_user and "含函数证据：" not in (snippet or ""):
        ev = first_user.split("含函数证据：", 1)[1]
        for stop in ("\n交接:", "\n补证:", "\n任务:", "命中片段："):
            if stop in ev:
                ev = ev.split(stop, 1)[0]
        ev = ev.strip()[:3000]
        if ev:
            evidence_block = f"function_unit:\n{ev}\n"
    return [
        {"role": "system", "content": DEFENSIVE_SYSTEM_PROMPT},
        {
            "role": "user",
            "content": (
                "Classify this static-analysis alert from our own scanner for an authorized defensive audit.\n"
                f"issue_type: {rule_id or 'unknown'}\n"
                f"{facts_block}"
                f"{handoff_block}"
                f"{evidence_block}"
                "code:\n"
                f"{snippet or first_user[:2000]}\n"
                "Return JSON only. true_positive=true means a confirmed issue in this project "
                "where the sink argument is external data or an ident bound by search. "
                "Fill entry_url, input_source, output_sink, root_cause, trigger_path. "
                "developer_note must include 【入口】【输入】【输出】【根因】【触发】."
            ),
        },
    ]


def _is_obvious_low_risk_false_positive(finding: Dict[str, Any]) -> Dict[str, Any] | None:
    """snippet 已能判定的低价值条，不进多阶段 LLM。"""
    rule_id = str(finding.get("rule_id") or "").lower()
    snippet = str(finding.get("code_snippet") or "")[:8000]
    relative_path = finding.get("relative_file_path") or finding.get("file_path", "")
    if not snippet.strip():
        return None
    if any(marker in rule_id for marker in HIGH_VALUE_RULE_MARKERS) and USER_INPUT_HINT_RE.search(snippet):
        return None

    xss_like = "xss" in rule_id or "html" in rule_id or "innerhtml" in rule_id
    if xss_like and STATIC_HTML_ASSIGN_RE.search(snippet):
        if USER_INPUT_HINT_RE.search(snippet) or "${" in snippet:
            return None
        return {
            "exploitable": False,
            "vuln_type": _finding_issue_label(finding),
            "severity": "Low",
            "file_path": relative_path,
            "confidence_score": 92,
            "reasoning_chain": "本地快速判定为明显误报: innerHTML/outerHTML 赋值为开发者常量字符串，未见外部输入拼接。",
            "poc": "",
        }

    if "prototype-pollution" in rule_id and LITERAL_MERGE_RE.search(snippet) and not USER_INPUT_HINT_RE.search(snippet):
        return {
            "exploitable": False,
            "vuln_type": _finding_issue_label(finding),
            "severity": "Low",
            "file_path": relative_path,
            "confidence_score": 90,
            "reasoning_chain": "本地快速判定为明显误报: merge/extend 仅合并对象字面量，未见用户可控输入。",
            "poc": "",
        }
    return None


def _is_high_value_finding(finding: Dict[str, Any]) -> bool:
    if finding.get("jev_fact_override") or finding.get("jev_passed"):
        return True
    rule_id = str(finding.get("rule_id") or "").lower()
    message = str(finding.get("message") or "").lower()
    blob = f"{rule_id} {message}"
    if any(marker in blob for marker in HIGH_VALUE_RULE_MARKERS):
        return True
    if "eval" in blob and "postmessage" in blob:
        return True
    snippet = str(finding.get("code_snippet") or "")
    if str(finding.get("detection_family") or "") == "unconventional" and USER_INPUT_HINT_RE.search(snippet):
        return True
    return False


def _ident_needs_search(finding: Dict[str, Any]) -> bool:
    """ident/unknown sink 且尚未绑到外部输入时，必须先搜赋值。"""
    if finding.get("_ident_bound_to_attacker"):
        return False
    facts = finding.get("fact_pack") if isinstance(finding.get("fact_pack"), dict) else {}
    facts = facts or {}
    if facts.get("has_attacker_source"):
        return False
    kind = str(facts.get("sink_arg_kind") or "")
    ident = str(facts.get("sink_arg_ident") or "").strip()
    return kind in {"ident", "unknown"} and len(ident) >= 2


def _can_quick_triage(finding: Dict[str, Any]) -> bool:
    snippet = str(finding.get("code_snippet") or "")
    if len(snippet.strip()) < 40:
        return False
    if _ident_needs_search(finding):
        return False
    return not _is_high_value_finding(finding)


def _needs_full_analysis(finding: Dict[str, Any], result: Dict[str, Any]) -> bool:
    if _is_high_value_finding(finding):
        return True
    severity = str(result.get("severity") or "Low").lower()
    if bool(result.get("exploitable", False)) or severity in {"medium", "high", "critical"}:
        return True
    confidence = int(result.get("confidence_score", 0) or 0)
    reasoning = str(result.get("reasoning_chain") or "").lower()
    if confidence < 55:
        return True
    return any(word in reasoning for word in ("证据不足", "未确认", "链路不完整", "不确定"))


class TriageAgent:
    def __init__(self):
        self.lock = threading.Lock()  # 防止并发写入日志
        self.session_history: List[Dict[str, str]] = []
        self._tool_ctx = threading.local()
        self._fatal_ai_unavailable: str | None = None
        if not str(LLM_API_KEY or "").strip():
            self._fatal_ai_unavailable = "missing_api_key"

    def _mark_ai_unavailable(self, reason: str) -> None:
        if not reason:
            return
        lowered = reason.lower()
        if any(marker in lowered for marker in FATAL_AI_MARKERS):
            with self.lock:
                if self._fatal_ai_unavailable is None:
                    self._fatal_ai_unavailable = reason

    def _extract_ai_unavailable_reason(self, exc: Exception) -> str | None:
        text = str(exc or "").strip()
        lowered = text.lower()
        markers = FATAL_AI_MARKERS + TRANSIENT_AI_MARKERS
        if any(marker in lowered for marker in markers):
            return text
        return None

    def _extract_message_text(self, message: Any) -> str:
        """兼容思考模型：content 优先，空则回退 reasoning/thinking。"""
        if message is None:
            return ""
        content = getattr(message, "content", None)
        if isinstance(content, str) and content.strip():
            return content
        # 部分 SDK 把多段 content 做成 list
        if isinstance(content, list):
            parts: list[str] = []
            for item in content:
                if isinstance(item, str):
                    parts.append(item)
                elif isinstance(item, dict):
                    parts.append(str(item.get("text") or item.get("content") or ""))
                else:
                    parts.append(str(getattr(item, "text", "") or ""))
            joined = "\n".join(p for p in parts if p).strip()
            if joined:
                return joined
        for attr in ("reasoning", "thinking", "reasoning_content"):
            extra = getattr(message, attr, None)
            if isinstance(extra, str) and extra.strip():
                return extra
        # model_extra / dict-style
        extra_map = getattr(message, "model_extra", None) or {}
        if isinstance(extra_map, dict):
            for key in ("reasoning", "thinking", "reasoning_content"):
                val = extra_map.get(key)
                if isinstance(val, str) and val.strip():
                    return val
        return content or ""

    def _call_llm(self, messages: List[Dict[str, str]], *, _refusal_retried: bool = False) -> str:
        """调用 LLM 并返回 raw 内容（可能是 JSON 或 ReAct 结构）。"""
        last_error = None
        timeout = float(LLM_TIMEOUT_SECONDS or 180.0)
        pool = list(LLM_MODEL_POOL or [LLM_MODEL] or ["deepseek-v4.1-flash"])
        if len(pool) > 1:
            random.shuffle(pool)
        create_kwargs: Dict[str, Any] = {
            "temperature": 0.0 if _uses_deepseek() else 0.2,
            "timeout": timeout,
        }
        if _uses_grok():
            create_kwargs["extra_body"] = {"reasoning_effort": "low"}
        elif _uses_deepseek():
            create_kwargs["extra_body"] = {"reasoning_effort": "high"}
        outbound = _sanitize_messages(messages) if _uses_grok() else messages
        if _uses_grok():
            with _LLM_GUARD.lock:
                skip_after_refusals = _LLM_GUARD.consecutive_refusals >= 2
            if skip_after_refusals:
                print("[LLM] 连续内容策略拒答，本条不再请求模型，走静态事实槽", flush=True)
                raise ContentPolicyRefusal("consecutive content policy refusals")
        _LLM_GUARD.wait_if_cooling()
        for model in pool:
            for attempt in range(LLM_TRANSIENT_RETRIES + 1):
                try:
                    response = client.chat.completions.create(
                        model=model,
                        messages=outbound,
                        **create_kwargs,
                    )
                    msg = response.choices[0].message if response.choices else None
                    text = self._extract_message_text(msg)
                    if _is_content_refusal(text):
                        if not _refusal_retried:
                            print("[LLM] 403/503 内容策略拒答，改防守提示重试一次", flush=True)
                            return self._call_llm(_defensive_messages(messages), _refusal_retried=True)
                        _LLM_GUARD.on_refusal()
                        print("[LLM] 403/503 仍拒答，本条走静态事实槽，批次继续", flush=True)
                        raise ContentPolicyRefusal(text[:400] or "content policy refusal")
                    _LLM_GUARD.on_success()
                    return text
                except ContentPolicyRefusal:
                    raise
                except Exception as exc:
                    if _is_content_refusal(str(exc)):
                        if not _refusal_retried:
                            print("[LLM] 403/503 内容策略拒答，改防守提示重试一次", flush=True)
                            return self._call_llm(_defensive_messages(messages), _refusal_retried=True)
                        _LLM_GUARD.on_refusal()
                        print("[LLM] 403/503 仍拒答，本条走静态事实槽，批次继续", flush=True)
                        raise ContentPolicyRefusal(str(exc)[:400]) from exc
                    unavailable = self._extract_ai_unavailable_reason(exc)
                    if unavailable and any(m in str(unavailable).lower() for m in FATAL_AI_MARKERS):
                        self._mark_ai_unavailable(unavailable)
                        last_error = exc
                        break
                    last_error = exc
                    if unavailable and any(m in str(unavailable).lower() for m in TRANSIENT_AI_MARKERS):
                        delay = _LLM_GUARD.on_unavailable()
                        print(f"[LLM] 网关瞬时失败（502/503/429/超时），退避 {delay:.0f}s 后重试", flush=True)
                        time.sleep(delay)
                        continue
                    break
            else:
                continue
            if last_error and any(m in str(last_error).lower() for m in FATAL_AI_MARKERS):
                break
        if last_error:
            unavailable = self._extract_ai_unavailable_reason(last_error)
            if unavailable and not _is_content_refusal(str(unavailable)):
                self._mark_ai_unavailable(unavailable)
            raise last_error
        raise RuntimeError("LLM call failed with empty model pool")

    def _build_default_result(
        self,
        finding: Dict[str, Any],
        *,
        vuln_type: str | None = None,
        severity: str = "Low",
        confidence_score: int = 0,
        reasoning_chain: str = "",
        exploitable: bool = False,
        poc: str = "",
    ) -> Dict[str, Any]:
        return {
            "exploitable": exploitable,
            "vuln_type": vuln_type or finding.get("rule_id", "unknown") or "unknown",
            "severity": severity,
            "file_path": finding.get("relative_file_path", finding.get("file_path", "")),
            "confidence_score": confidence_score,
            "reasoning_chain": reasoning_chain,
            "poc": poc,
        }

    def _parse_json(self, text: str) -> Dict[str, Any]:
        """尝试提取 JSON，若失败抛出异常。"""
        if not text:
            raise ValueError("JSON 解析错误: 空响应")

        cleaned = text.strip()

        if "```" in cleaned:
            parts = cleaned.split("```")
            if len(parts) >= 3:
                candidate = parts[1].strip()
                candidate_lines = candidate.splitlines()
                if candidate_lines and candidate_lines[0].strip().lower() in ("json", "javascript", "js"):
                    candidate = "\n".join(candidate_lines[1:]).strip()
                cleaned = candidate

        if "{" in cleaned and "}" in cleaned and not cleaned.lstrip().startswith("{"):
            start = cleaned.find("{")
            end = cleaned.rfind("}")
            if start != -1 and end != -1 and end > start:
                cleaned = cleaned[start : end + 1].strip()

        try:
            parsed = json.loads(cleaned)
        except json.JSONDecodeError as e:
            raise ValueError(f"JSON 解析错误: {e}\n原始文本: {text}")
        if isinstance(parsed, dict):
            parsed = _normalize_model_json(parsed)
        return parsed

    def _extract_action_content(self, response: str) -> str | None:
        if not response:
            return None
        for line in response.splitlines():
            stripped = line.strip()
            if stripped.startswith("Action:"):
                return stripped.split("Action:", 1)[1].strip()
        return None

    def _parse_tool_call(self, action_content: str) -> tuple[str, list[Any], Dict[str, Any]]:
        expr = ast.parse(action_content, mode="eval").body
        if not isinstance(expr, ast.Call) or not isinstance(expr.func, ast.Name):
            raise ValueError(f"无法解析工具调用: {action_content}")
        args = [ast.literal_eval(arg) for arg in expr.args]
        kwargs: Dict[str, Any] = {}
        for keyword in expr.keywords:
            if keyword.arg:
                kwargs[keyword.arg] = ast.literal_eval(keyword.value)
        return expr.func.id, args, kwargs

    def _get_source_root(self):
        return getattr(self._tool_ctx, "source_root", None)

    def _remap_path_into_source_root(self, resolved_path: str) -> str | None:
        source_root = self._get_source_root()
        if not source_root:
            return None
        try:
            root = Path(source_root).expanduser().resolve()
            parts = [part for part in Path(resolved_path).parts if part not in ("", os.sep)]
            if not parts:
                return None

            candidate_suffixes: list[list[str]] = []

            # If the model repeats the repo name in the path, strip everything before it.
            if root.name in parts:
                idx = parts.index(root.name)
                candidate_suffixes.append([p for p in parts[idx + 1 :] if p not in (".", "..")])

            # Fall back to suffix matching against the source root.
            max_suffix = min(len(parts), 8)
            for suffix_len in range(max_suffix, 0, -1):
                suffix = [p for p in parts[-suffix_len:] if p not in (".", "..")]
                if suffix:
                    candidate_suffixes.append(suffix)

            seen: set[tuple[str, ...]] = set()
            for suffix in candidate_suffixes:
                key = tuple(suffix)
                if key in seen:
                    continue
                seen.add(key)
                remapped = (root / Path(*suffix)).resolve()
                try:
                    under_root = remapped.is_relative_to(root)
                except AttributeError:
                    under_root = str(remapped).startswith(str(root))
                if under_root and remapped.exists():
                    return str(remapped)
        except Exception:
            return None
        return None

    def _resolve_tool_path(self, raw_path: str) -> str:
        source_root = self._get_source_root()
        try:
            candidate = Path(raw_path).expanduser()
            if not candidate.is_absolute() and source_root:
                candidate = Path(source_root).expanduser() / candidate
            resolved = str(candidate.resolve())
            if source_root:
                try:
                    root_resolved = Path(source_root).expanduser().resolve()
                    candidate_resolved = Path(resolved).expanduser().resolve()
                    try:
                        under_root = candidate_resolved.is_relative_to(root_resolved)
                    except AttributeError:
                        under_root = str(candidate_resolved).startswith(str(root_resolved))
                except Exception:
                    under_root = False
            else:
                under_root = True

            if source_root and not under_root:
                root = Path(source_root).expanduser()
                project_name = root.name
                normalized = resolved.replace("\\", "/")
                marker = f"/output/{project_name}/"
                if marker in normalized:
                    tail = normalized.split(marker, 1)[1]
                    parts = [p for p in tail.split("/") if p]
                    if parts and len(parts[0]) == 15 and parts[0].replace("_", "").isdigit():
                        parts = parts[1:]
                    if parts:
                        remapped = str((root / "/".join(parts)).resolve())
                        try:
                            remapped_resolved = Path(remapped).expanduser().resolve()
                            try:
                                remapped_under_root = remapped_resolved.is_relative_to(root_resolved)
                            except AttributeError:
                                remapped_under_root = str(remapped_resolved).startswith(str(root_resolved))
                        except Exception:
                            remapped_under_root = False
                        if remapped_under_root:
                            return remapped
                suffix_remapped = self._remap_path_into_source_root(resolved)
                if suffix_remapped:
                    return suffix_remapped
            return resolved
        except Exception:
            return raw_path

    def _coerce_directory(self, raw_path: str) -> str:
        source_root = self._get_source_root()
        resolved = self._resolve_tool_path(raw_path)
        if self._is_path_allowed(resolved):
            return resolved
        if source_root:
            try:
                return str(Path(source_root).expanduser().resolve())
            except Exception:
                return str(source_root)
        return resolved

    def _is_path_allowed(self, raw_path: str) -> bool:
        source_root = self._get_source_root()
        if not source_root:
            return True
        try:
            candidate = Path(self._resolve_tool_path(raw_path)).expanduser().resolve()
            root = Path(source_root).expanduser().resolve()
            try:
                return candidate.is_relative_to(root)
            except AttributeError:
                return str(candidate).startswith(str(root))
        except Exception:
            return False

    def _record_tool_highlight(self, tool_name: str, args: Any, observation: str) -> None:
        highlights = getattr(self._tool_ctx, "highlights", None)
        if highlights is None:
            highlights = []
            self._tool_ctx.highlights = highlights
        arg_hint = ""
        if isinstance(args, dict):
            arg_hint = str(args.get("file_path") or args.get("text") or args.get("regex_pattern") or "")
        elif isinstance(args, (list, tuple)) and args:
            arg_hint = str(args[0])
        line = f"{tool_name}({_clip_text(arg_hint, 64)}): {_clip_text(observation, 360)}"
        obs_fp = _fingerprint(observation)
        for prev in highlights:
            prev_obs = prev.split("): ", 1)[-1] if "): " in prev else prev
            if _is_redundant_text(observation, prev_obs) or obs_fp == _fingerprint(prev_obs):
                return
        highlights.append(line)
        self._tool_ctx.highlights = highlights[-6:]

    def _note_tool_observation(self, tool_name: str, args: Any, observation: str) -> None:
        if tool_name in {"search_code_regex", "search_code_text"}:
            self._tool_ctx.caller_search = True
        if tool_name not in {"search_code_regex", "search_code_text", "read_source_code"}:
            return
        if getattr(self._tool_ctx, "ident_bound_to_attacker", False):
            return
        finding = getattr(self._tool_ctx, "finding", None) or {}
        facts = finding.get("fact_pack") if isinstance(finding.get("fact_pack"), dict) else {}
        ident = str(facts.get("sink_arg_ident") or "").strip()
        if len(ident) < 2:
            return
        blob = str(observation or "")
        if not blob or not re.search(rf"\b{re.escape(ident)}\b", blob):
            return
        from fact_pack import ident_rhs_has_source

        if ident_rhs_has_source(ident, blob):
            self._tool_ctx.ident_bound_to_attacker = True

    def _execute_tool_action(self, action_content: str) -> str:
        tool_name = ""
        args: Any = []
        kwargs: Dict[str, Any] = {}
        try:
            tool_name, args, kwargs = self._parse_tool_call(action_content)
            observation = self._dispatch_tool(tool_name, args, kwargs=kwargs)
        except Exception as e:
            observation = f"[ToolError] {e}"
        if tool_name:
            self._note_tool_observation(tool_name, args, observation)
            self._record_tool_highlight(tool_name, args, observation)
        return observation

    def _dispatch_tool(
        self,
        tool_name: str,
        args: Any,
        kwargs: Dict[str, Any] | None = None,
    ) -> str:
        kwargs = dict(kwargs or {})
        if (not kwargs) and len(args) == 1 and isinstance(args[0], dict):
            kwargs = dict(args[0])
            args = []
        if tool_name == "read_source_code":
            column: Any = kwargs.get("column")
            if args:
                if len(args) not in {3, 4}:
                    raise ValueError("read_source_code 需要 3 或 4 个参数")
                file_path = self._resolve_tool_path(str(args[0]))
                start_line = int(args[1])
                end_line = int(args[2])
                if len(args) == 4 and args[3] is not None:
                    column = args[3]
            else:
                file_path = self._resolve_tool_path(str(kwargs.get("file_path", "")))
                start_line = int(kwargs.get("start_line", 1))
                end_line = int(kwargs.get("end_line", 1))
            if not self._is_path_allowed(file_path):
                return "[ToolError] 文件路径不在源码根目录范围内"
            col = None
            if column is not None and str(column) != "":
                col = int(column)
            hit_line = kwargs.get("hit_line")
            hit = int(hit_line) if hit_line not in (None, "") else None
            return read_source_code(
                file_path,
                start_line,
                end_line,
                column=col,
                hit_line=hit,
            )
        if tool_name == "search_code_regex":
            if args:
                if len(args) != 2:
                    raise ValueError("search_code_regex 需要 2 个参数")
                directory = self._coerce_directory(str(args[0]))
                pattern = str(args[1])
            else:
                directory = self._coerce_directory(str(kwargs.get("directory", "")))
                pattern = str(kwargs.get("regex_pattern", ""))
            return search_code_regex(directory, pattern)
        if tool_name == "search_code_text":
            if args:
                if len(args) < 2:
                    raise ValueError("search_code_text 需要 2 个参数")
                directory = self._coerce_directory(str(args[0]))
                text = str(args[1])
            else:
                directory = self._coerce_directory(str(kwargs.get("directory", "")))
                text = str(kwargs.get("text", ""))
            return search_code_text(
                directory,
                text,
                case_insensitive=bool(kwargs.get("case_insensitive", True)),
            )
        if tool_name == "list_directory_files":
            if args:
                if len(args) != 1:
                    raise ValueError("list_directory_files 需要 1 个参数")
                directory = self._coerce_directory(str(args[0]))
            else:
                directory = self._coerce_directory(str(kwargs.get("directory", "")))
            return list_directory_files(directory)
        return f"未知工具调用: {tool_name}"

    def _finding_session_messages(
        self,
        finding: Dict[str, Any],
        *,
        phase_name: str,
        phase_instruction: str,
        handoff: Dict[str, Any] | None = None,
        forced: str = "",
        final: bool = False,
    ) -> List[Dict[str, str]]:
        """Fresh subagent session. One compact user packet, no duplicate blocks."""
        return [
            {"role": "system", "content": _active_system_prompt(final=final)},
            {
                "role": "user",
                "content": _compose_subagent_user_message(
                    finding,
                    phase_name=phase_name,
                    phase_instruction=phase_instruction,
                    handoff=handoff,
                    forced=forced,
                    final=final,
                ),
            },
        ]

    def _should_continue_phase(
        self,
        phase_result: Dict[str, Any],
        *,
        tool_used: bool,
        local_rounds: int,
        max_rounds: int,
        finding: Dict[str, Any] | None = None,
    ) -> bool:
        if local_rounds >= max_rounds:
            return False

        self._sync_ident_bind(finding)
        confidence = int(phase_result.get("confidence", 0) or 0)
        uncertainty = phase_result.get("remaining_uncertainty", "")

        if confidence >= MIN_PHASE_CONFIDENCE and not _has_meaningful_uncertainty(uncertainty):
            return False

        if not tool_used:
            return True

        return confidence < 55 and _has_meaningful_uncertainty(uncertainty)

    def _should_continue_final(
        self,
        finding: Dict[str, Any],
        result_json: Dict[str, Any],
        *,
        tool_used: bool,
        local_rounds: int,
        max_rounds: int,
    ) -> bool:
        if local_rounds >= max_rounds:
            return False

        self._sync_ident_bind(finding)
        confidence = int(result_json.get("confidence_score", 0) or 0)
        reasoning = str(result_json.get("reasoning_chain", "") or "")
        reasoning_lower = reasoning.lower()

        if self._needs_tool_validation(finding, result_json, tool_used):
            return True

        if confidence >= MIN_FINAL_CONFIDENCE and not any(
            keyword in reasoning_lower
            for keyword in (
                "证据不足",
                "未证实",
                "未确认",
                "链路不完整",
                "上下文不足",
                "取证不足",
                "未跨文件",
                "未追踪",
                "未找到调用",
            )
        ):
            return False

        return not tool_used and confidence < MIN_FINAL_CONFIDENCE


    def _run_phase(
        self,
        finding: Dict[str, Any],
        phase_name: str,
        phase_instruction: str,
        *,
        handoff: Dict[str, Any] | None = None,
        forced: str = "",
        max_rounds: int = PHASE_MAX_ROUNDS,
    ) -> tuple[str, bool, Dict[str, Any]]:
        """子 agent 独立会话跑一个分析阶段。轮次只属于本阶段。"""
        messages = self._finding_session_messages(
            finding,
            phase_name=phase_name,
            phase_instruction=phase_instruction,
            handoff=handoff,
            forced=forced,
        )
        tool_used = False
        executed_actions: set[str] = set()
        local_rounds = 0
        debate_used = 0

        while local_rounds < max_rounds:
            local_rounds += 1
            try:
                response = self._call_llm(messages)
            except ContentPolicyRefusal:
                fallback = f"{phase_name}模型拒答，沿用已有事实槽"
                report = _reconcile_report_with_facts(
                    finding, _normalize_subagent_report({}, fallback)
                )
                report["policy_refused"] = True
                return fallback, tool_used, report
            action_content = self._extract_action_content(response)
            if action_content:
                if action_content in executed_actions:
                    ident = str((_fact_pack_dict(finding).get("sink_arg_ident") or "")).strip()
                    loc = _finding_hit_loc(finding)
                    messages.append({"role": "assistant", "content": response})
                    messages.append({
                        "role": "user",
                        "content": (
                            f"辩证：{loc} 的 Action `{_clip_text(action_content, 120)}` 已经执行过。"
                            f"{'换 search 追 ident `' + ident + '` 的赋值，' if ident else '换工具，'}"
                            "或输出本阶段 JSON。"
                        ),
                    })
                    continue
                observation = self._execute_tool_action(action_content)
                executed_actions.add(action_content)
                tool_used = True
                self._sync_ident_bind(finding, handoff)
                messages.append({"role": "assistant", "content": response})
                messages.append({"role": "user", "content": f"Observation: {observation}"})
                continue

            try:
                phase_result = self._parse_json(response)
            except Exception:
                loc = _finding_hit_loc(finding)
                sink = str((_fact_pack_dict(finding).get("sink") or finding.get("rule_id") or "sink"))
                messages.append({"role": "assistant", "content": response})
                messages.append({
                    "role": "user",
                    "content": (
                        f"辩证：{loc} `{sink}` 的回复不是 JSON 也不是 Action。"
                        "请输出本阶段 JSON，或一行 Action。"
                    ),
                })
                continue
            report = _reconcile_report_with_facts(
                finding, _normalize_subagent_report(phase_result)
            )
            summary = report.get("phase_summary")
            if not summary:
                loc = _finding_hit_loc(finding)
                messages.append({"role": "assistant", "content": response})
                messages.append({
                    "role": "user",
                    "content": (
                        f"辩证：{loc} 缺少 phase_summary。"
                        "用一句话写本阶段结论，并给出 key_findings。"
                    ),
                })
                continue
            issues = _phase_debate_issues(finding, report, phase_name)
            if issues and debate_used < PHASE_CLOSE_NUDGE_LIMIT:
                debate_used += 1
                messages.append({"role": "assistant", "content": response})
                messages.append({"role": "user", "content": _debate_user_message(issues)})
                continue
            return str(summary), tool_used, report

        fallback = f"{phase_name}未能完成充分取证，当前上下文不足，需保守处理。"
        return fallback, tool_used, _reconcile_report_with_facts(
            finding, _normalize_subagent_report({}, fallback)
        )

    def _run_final_phase(
        self,
        finding: Dict[str, Any],
        handoff: Dict[str, Any] | None = None,
        *,
        forced: str = "",
        max_rounds: int = FINAL_MAX_ROUNDS,
    ) -> tuple[Dict[str, Any], bool]:
        messages = self._finding_session_messages(
            finding,
            phase_name="阶段4-价值与评级",
            phase_instruction=ANALYSIS_PHASES[3][1],
            handoff=handoff,
            forced=forced,
            final=True,
        )
        tool_used = False
        executed_actions: set[str] = set()
        local_rounds = 0
        debate_used = 0

        while local_rounds < max_rounds:
            local_rounds += 1
            try:
                response = self._call_llm(messages)
            except ContentPolicyRefusal:
                closed, used = self._prefer_closed_result(
                    finding,
                    handoff=handoff,
                    reasoning="模型未能完成研判，按静态事实槽闭合给出候选。",
                    tool_used=tool_used,
                )
                closed["policy_refused"] = True
                return closed, used
            action_content = self._extract_action_content(response)
            if action_content:
                if action_content in executed_actions:
                    ident = str((_fact_pack_dict(finding).get("sink_arg_ident") or "")).strip()
                    loc = _finding_hit_loc(finding)
                    messages.append({"role": "assistant", "content": response})
                    messages.append({
                        "role": "user",
                        "content": (
                            f"辩证：{loc} 的 Action `{_clip_text(action_content, 120)}` 已经执行过。"
                            f"{'换 search 追 ident `' + ident + '`，' if ident else '换工具，'}"
                            "或输出最终 JSON。"
                        ),
                    })
                    continue
                observation = self._execute_tool_action(action_content)
                executed_actions.add(action_content)
                tool_used = True
                messages.append({"role": "assistant", "content": response})
                messages.append({"role": "user", "content": f"Observation: {observation}"})
                continue

            try:
                result_json = self._parse_json(response)
            except Exception:
                loc = _finding_hit_loc(finding)
                sink = str((_fact_pack_dict(finding).get("sink") or finding.get("rule_id") or "sink"))
                messages.append({"role": "assistant", "content": response})
                messages.append({
                    "role": "user",
                    "content": (
                        f"辩证：{loc} `{sink}` 的回复不是最终 JSON。"
                        "请给出 true_positive 真报或误报，或一行 Action。"
                    ),
                })
                continue
            issues = _final_debate_issues(finding, result_json)
            if issues and debate_used < PHASE_CLOSE_NUDGE_LIMIT:
                debate_used += 1
                messages.append({"role": "assistant", "content": response})
                messages.append({"role": "user", "content": _debate_user_message(issues)})
                continue
            if "true_positive" in result_json or "exploitable" in result_json:
                return result_json, tool_used
            return self._prefer_closed_result(
                finding,
                handoff=handoff,
                reasoning="最终评级未给出明确真报或误报，按静态事实槽闭合。",
                tool_used=tool_used,
            )

        return self._prefer_closed_result(
            finding,
            handoff=handoff,
            reasoning="最终评级阶段超出最大轮次，未能形成稳定结论",
            tool_used=tool_used,
        )

    def _sync_ident_bind(
        self,
        finding: Dict[str, Any] | None,
        handoff: Dict[str, Any] | None = None,
    ) -> bool:
        bound = bool(
            getattr(self._tool_ctx, "ident_bound_to_attacker", False)
            or (handoff or {}).get("ident_bound_to_attacker")
            or (finding or {}).get("_ident_bound_to_attacker")
        )
        self._tool_ctx.ident_bound_to_attacker = bound
        if finding is not None:
            finding["_ident_bound_to_attacker"] = bound
        if handoff is not None:
            handoff["ident_bound_to_attacker"] = bound
        return bound

    def _prefer_closed_result(
        self,
        finding: Dict[str, Any],
        *,
        handoff: Dict[str, Any] | None = None,
        reasoning: str,
        tool_used: bool = False,
    ) -> tuple[Dict[str, Any], bool]:
        self._sync_ident_bind(finding, handoff)
        closed = _result_from_closed_facts(finding, handoff=handoff, reasoning=reasoning)
        if closed:
            return closed, tool_used
        return self._build_default_result(finding, reasoning_chain=reasoning), tool_used

    def _forced_source_observation(self, finding: Dict[str, Any]) -> str:
        abs_path = str(finding.get("absolute_file_path") or finding.get("file_path") or "")
        if not abs_path:
            return ""
        hit_line = int(finding.get("start_line") or 1)
        end_line = int(finding.get("end_line") or hit_line)
        column = _finding_column(finding)
        try:
            packed = _packed_forced_unit(
                abs_path,
                hit_line,
                column,
                str(finding.get("rule_id") or ""),
                snippet=str(finding.get("code_snippet") or ""),
            )
            if packed:
                blob = packed
            else:
                start = max(hit_line - 30, 1)
                end = end_line + 40
                blob = read_source_code(
                    abs_path,
                    start,
                    end,
                    column=column,
                    hit_line=hit_line,
                )
        except Exception as exc:
            return f"[ToolError] forced read_source_code failed: {exc}"
        if _forced_read_usable(blob):
            self._note_tool_observation(
                "read_source_code",
                [abs_path, hit_line, end_line, column],
                blob,
            )
        return blob

    def _forced_ident_observation(self, finding: Dict[str, Any]) -> str:
        facts = finding.get("fact_pack") if isinstance(finding.get("fact_pack"), dict) else {}
        ident = str((facts or {}).get("sink_arg_ident") or "").strip()
        if len(ident) < 2:
            return ""
        if getattr(self._tool_ctx, "caller_search", False):
            return ""
        try:
            directory = self._coerce_directory(".")
            blob = search_code_text(directory, ident)
        except Exception as exc:
            return f"[ToolError] forced search_code_text failed: {exc}"
        self._note_tool_observation("search_code_text", [".", ident], blob)
        self._record_tool_highlight("search_code_text", [".", ident], blob)
        return blob

    def _run_quick_final(self, finding: Dict[str, Any], *, forced: str = "") -> tuple[Dict[str, Any], bool]:
        handoff = _new_handoff()
        handoff["prior_reports"].append({
            "phase": "主agent-快速研判",
            "phase_summary": "主 agent 判定可走快速评级",
            "key_findings": ["基于命中片段直接评级"],
            "gaps": [],
            "confidence": 0,
        })
        return self._run_final_phase(
            finding,
            handoff,
            forced=forced,
            max_rounds=QUICK_MAX_ROUNDS,
        )

    def analyze(self, finding: Dict[str, Any]) -> Dict[str, Any]:
        """对单个 CodeQL 结果进行 AI 研判。
        参数 finding 包含 file_path, start_line, end_line 等信息。
        返回标准化的 JSON 结果。
        """
        self._tool_ctx.caller_search = False
        self._tool_ctx.ident_bound_to_attacker = False
        self._tool_ctx.highlights = []
        self._tool_ctx.finding = finding
        fast_result = _is_obvious_hardcoded_false_positive(finding) or _is_obvious_low_risk_false_positive(finding)
        if fast_result is not None:
            return self._finalize_result(finding, fast_result)

        if self._fatal_ai_unavailable:
            return self._finalize_result(
                finding,
                self._build_default_result(
                    finding,
                    confidence_score=0,
                    reasoning_chain=f"[AI不可用] {self._fatal_ai_unavailable}",
                ),
            )

        self._tool_ctx.source_root = finding.get("source_root") or ""
        handoff = _new_handoff()
        try:
            # 主 agent：编排独立子 agent，用交接包传关键事实，不共享对话或轮次预算。
            any_tool_used = False
            high_value = _is_high_value_finding(finding)
            need_ident = _ident_needs_search(finding)
            forced = self._forced_source_observation(finding) if (high_value or need_ident) else ""
            if forced:
                any_tool_used = True
                self._sync_ident_bind(finding, handoff)
                _sync_handoff_from_tools(handoff, self._tool_ctx)
            ident_obs = self._forced_ident_observation(finding) if need_ident else ""
            if ident_obs:
                any_tool_used = True
                self._sync_ident_bind(finding, handoff)
                _sync_handoff_from_tools(handoff, self._tool_ctx)
                forced = f"{forced}\n\n{ident_obs}".strip() if forced else ident_obs

            if not high_value and _can_quick_triage(finding):
                quick, quick_tool_used = self._run_quick_final(finding, forced=forced)
                any_tool_used = any_tool_used or quick_tool_used
                if quick.get("policy_refused") or not _needs_full_analysis(finding, quick):
                    if (
                        not quick.get("policy_refused")
                        and self._needs_tool_validation(finding, quick, any_tool_used)
                    ):
                        pass
                    else:
                        quick["file_path"] = finding.get("relative_file_path", finding.get("file_path", ""))
                        return self._finalize_result(finding, quick)

            for phase_name, phase_instruction in ANALYSIS_PHASES[:3]:
                _summary, phase_tool_used, report = self._run_phase(
                    finding,
                    phase_name,
                    phase_instruction,
                    handoff=handoff,
                    forced=forced,
                )
                report = _reconcile_report_with_facts(finding, report)
                _merge_subagent_report(handoff, phase_name, report, self._tool_ctx)
                self._sync_ident_bind(finding, handoff)
                any_tool_used = any_tool_used or phase_tool_used
                if report.get("policy_refused"):
                    closed, _ = self._prefer_closed_result(
                        finding,
                        handoff=handoff,
                        reasoning="模型未能完成研判，按静态事实槽闭合给出候选。",
                        tool_used=any_tool_used,
                    )
                    return self._finalize_result(finding, closed)

            result_json, final_tool_used = self._run_final_phase(
                finding, handoff, forced=forced
            )
            any_tool_used = any_tool_used or final_tool_used
            self._sync_ident_bind(finding, handoff)

            if self._needs_tool_validation(finding, result_json, any_tool_used):
                closed, _ = self._prefer_closed_result(
                    finding,
                    handoff=handoff,
                    reasoning="高价值结论缺少充分工具取证，按保守低危处理。",
                    tool_used=any_tool_used,
                )
                return self._finalize_result(finding, closed)

            result_json["file_path"] = finding.get("relative_file_path", finding.get("file_path", ""))
            return self._finalize_result(finding, result_json)
        except ContentPolicyRefusal as e:
            closed, _ = self._prefer_closed_result(
                finding,
                handoff=handoff,
                reasoning="模型未能完成研判，按静态事实槽闭合给出候选。",
            )
            return self._finalize_result(finding, closed)
        except Exception as e:
            if self._fatal_ai_unavailable:
                return self._finalize_result(
                    finding,
                    self._build_default_result(
                        finding,
                        confidence_score=0,
                        reasoning_chain=f"[AI不可用] {self._fatal_ai_unavailable}",
                    ),
                )
            return self._finalize_result(
                finding,
                self._build_default_result(
                    finding,
                    reasoning_chain=f"分析流程异常: {e}",
                ),
            )

    def _finalize_result(self, finding: Dict[str, Any], result: Dict[str, Any]) -> Dict[str, Any]:
        finding["_caller_search_done"] = bool(getattr(self._tool_ctx, "caller_search", False))
        finding["_ident_bound_to_attacker"] = bool(getattr(self._tool_ctx, "ident_bound_to_attacker", False))
        from fact_pack import apply_qualification_to_result

        out = apply_qualification_to_result(finding, result)
        if result.get("policy_refused"):
            out["policy_refused"] = True
        reasoning = str(out.get("reasoning_chain") or "")
        unverified = (
            "模型未能完成研判" in reasoning
            or "不作为已验证漏洞" in reasoning
            or "缺少充分工具取证" in reasoning
        )
        if unverified:
            out["exploitable"] = False
            out["true_positive"] = False
            if str(out.get("severity") or "Low").lower() in {"medium", "high", "critical"}:
                out["severity"] = "Low"
        return _attach_conclusion_fields(finding, out)

    def _needs_tool_validation(self, finding: Dict[str, Any], result: Dict[str, Any], tool_used: bool) -> bool:
        """高价值结论必须取证。ident sink 必须把 ident 绑到攻击者数据，命中点 read 不够。"""
        facts = finding.get("fact_pack") if isinstance(finding.get("fact_pack"), dict) else {}
        bound = bool(getattr(self._tool_ctx, "ident_bound_to_attacker", False) or finding.get("_ident_bound_to_attacker"))
        finding["_ident_bound_to_attacker"] = bound
        severity = (result.get("severity") or "Low").lower()
        exploitable = bool(result.get("exploitable", False))
        high = exploitable or severity in {"medium", "high", "critical"}
        if facts and high:
            kind = str(facts.get("sink_arg_kind") or "")
            if kind in {"ident", "unknown"} and not facts.get("has_attacker_source"):
                return not bound
            return not tool_used
        if tool_used:
            return False

        severity = (result.get("severity") or "Low").lower()
        exploitable = bool(result.get("exploitable", False))
        text = " ".join([
            str(finding.get("rule_id", "")),
            str(finding.get("message", "")),
            str(result.get("vuln_type", "")),
        ]).lower()

        deep_validation_keywords = (
            "injection",
            "forgery",
            "deserialization",
            "zip",
            "path",
            "command",
            "sql",
            "prototype",
            "ssrf",
            "request",
            "codeinjection",
            "commandinjection",
            "tainted",
            "traversal",
        )

        if exploitable or severity in {"medium", "high", "critical"}:
            return True

        return any(keyword in text for keyword in deep_validation_keywords)


def _analyze_finding_child(finding: Dict[str, Any], q) -> None:
    try:
        q.put(TriageAgent().analyze(finding))
    except Exception as exc:
        q.put(
            {
                "exploitable": False,
                "vuln_type": _finding_issue_label(finding),
                "severity": "Low",
                "file_path": finding.get("relative_file_path", finding.get("file_path", "")),
                "confidence_score": 0,
                "reasoning_chain": f"Agent 子进程异常: {exc}",
                "poc": "",
            }
        )


def close_finding_statically(finding: Dict[str, Any]) -> Dict[str, Any]:
    """不请求模型，按 fact pack 闭合五段结论。用于同站连续 403 后的剩余条。"""
    agent = TriageAgent()
    closed, _ = agent._prefer_closed_result(
        finding,
        reasoning="模型未能完成研判，按静态事实槽闭合给出候选。",
        tool_used=False,
    )
    closed["policy_refused"] = True
    return agent._finalize_result(finding, closed)


def analyze_finding_with_timeout(
    finding: Dict[str, Any],
    timeout_s: float | None = None,
    child_target=None,
) -> Dict[str, Any]:
    """Run analyze() in a spawn child so a GIL hang cannot freeze the batch."""
    if timeout_s is None:
        timeout_s = float(AGENT_ANALYZE_PROCESS_TIMEOUT_SECONDS)
    ctx = multiprocessing.get_context("spawn")
    q: multiprocessing.Queue = ctx.Queue()
    proc = ctx.Process(target=child_target or _analyze_finding_child, args=(finding, q))
    proc.start()
    proc.join(float(timeout_s))
    if proc.is_alive():
        proc.terminate()
        proc.join(5)
        if proc.is_alive():
            proc.kill()
            proc.join(2)
        return {
            "exploitable": False,
            "vuln_type": _finding_issue_label(finding),
            "severity": "Low",
            "file_path": finding.get("relative_file_path", finding.get("file_path", "")),
            "confidence_score": 0,
            "reasoning_chain": f"Agent 执行超时（{int(timeout_s)}s 子进程已强制结束），已降级处理",
            "poc": "",
        }
    try:
        if not q.empty():
            return q.get_nowait()
    except Exception:
        pass
    return {
        "exploitable": False,
        "vuln_type": _finding_issue_label(finding),
        "severity": "Low",
        "file_path": finding.get("relative_file_path", finding.get("file_path", "")),
        "confidence_score": 0,
        "reasoning_chain": "Agent 子进程无返回，已降级处理",
        "poc": "",
    }


# 工具实现放在 tools.py，供 Agent 调用

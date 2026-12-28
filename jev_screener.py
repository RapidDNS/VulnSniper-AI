# jev_screener.py
"""用 Jev 按漏洞原理估计「真实漏洞存在」的概率。

原理：source（攻击者输入）→ 中间链路 → 过滤/校验（有无、能否绕过）→ sink。
不是识别 sink 长得像洞，也不是为了压数量。概率 ≥ 阈值才交给 DeepSeek 做跨文件确认。
"""

from __future__ import annotations

import time
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Dict, List, Tuple

from chain_facts import extract_chain_facts
from config import JEV_MODEL, JEV_RISK_THRESHOLD, TYPESAFE_API_KEY
from jev_evidence import build_jev_evidence


class JevUnavailableError(RuntimeError):
    """Jev API cannot score findings. Must not be recorded as a real drop."""


_JEV_TRANSPORT_MARKERS = (
    "request timed out",
    "timed out (timeout=",
    "unexpected_eof_while_reading",
    "eof occurred in violation of protocol",
    "connection error",
    "connection reset",
    "connection aborted",
    "ssl:",
    "ssleof",
    "max retries exceeded",
    "502 bad gateway",
    "503 service",
    "504 gateway",
    "temporary failure in name resolution",
    "name or service not known",
    "temporarily unavailable",
)


def jev_error_is_unavailable(exc: BaseException | str) -> bool:
    """True when Jev cannot score; every subsequent call will also fail.

    Billing 402 and TypeSafe transport/TLS/timeout storms must fail-closed.
    A local Trailmark timeout is not Jev being down.
    """
    text = str(exc)
    low = text.lower()
    if "trailmark" in low:
        return False
    if "no available typesafe api credits" in low:
        return True
    if "your organization has no available" in low:
        return True
    if "typesafe" in low and (" 402 " in f" {text}" or text.strip().startswith("402")):
        return True
    return any(marker in low for marker in _JEV_TRANSPORT_MARKERS)


def jev_error_is_billing(exc: BaseException | str) -> bool:
    text = str(exc)
    low = text.lower()
    if "no available typesafe api credits" in low:
        return True
    if "your organization has no available" in low:
        return True
    if "typesafe" in low and (" 402 " in f" {text}" or text.strip().startswith("402")):
        return True
    return False

JEV_FAMILY_CRITERIA = {
    "dom_xss": "Attacker data reaches an HTML sink; sanitizer missing or bypassable.",
    "code_injection": "Attacker data reaches eval/Function/dynamic import, including concatenated eval(event.data).",
    "postmessage": (
        "postMessage handler: missing origin check, origin helper whose allowlist is not shown, "
        "or a parent-domain/suffix allowlist (indexOf/includes/endsWith without a leading-dot), "
        "AND event.data reaches eval/HTML/navigation/bridge."
    ),
    "jsbridge": (
        "Attacker-controlled value is an argument to a native/JS bridge or mini-program API. "
        "A bridge identifier with no call is not_a_vuln."
    ),
    "open_redirect": (
        "Attacker URL, hash, or query reaches location.assign/replace/href= or window.open. "
        "startsWith('/'), indexOf/includes(own-host), endsWith without a leading-dot suffix, "
        "and parent-domain allowlists are bypassable. "
        "A literal path like location.href='/home' is not_a_vuln."
    ),
    "hardcoded_secret": "A real usable secret is embedded, not a placeholder or type name.",
    "prototype_pollution": (
        "User-controlled keys/values reach merge/extend or obj[key]= that can hit __proto__/constructor. "
        "Object.prototype.hasOwnProperty, Babel _setPrototypeOf(sub, super), and $.extend({}, options) literals are not_a_vuln."
    ),
    "client_exfil": (
        "Attacker-controlled URL reaches fetch/XHR/axios as the request destination, "
        "or secrets/cookies are sent to an untrusted host."
    ),
    "worker_or_sw": "Attacker controls Worker/serviceWorker script URL.",
    "document_domain": "document.domain / DOM clobbering that weakens origin isolation.",
    "other_client_risk": "Another real client exploit chain.",
    "insufficient_window": (
        "A called origin/url/html helper body is missing, or the unit is too small to judge. "
        "Do not pick this when the chain is clearly present or clearly absent."
    ),
    "not_a_vuln": (
        "No exploit chain in the visible window: sink-only with constant args, bundler/runtime plumbing, "
        "outbound postMessage with a fixed command payload, MQTT onmessage, "
        "or an effective tight origin/html filter."
    ),
}

_REAL_FAMILIES = {name for name in JEV_FAMILY_CRITERIA if name not in {"not_a_vuln", "insufficient_window"}}
_JEV_CALL_ATTEMPTS = 3

# Do not put program, vendor, or product names in questions or family text.
_JEV_PROMPT_BANNED = (
    "qq.com",
    "weixin",
    "wechat",
    "mqq",
    "milo",
    "playvideo",
    "youtube",
    "tesla",
    "isqqdomain",
)

_THREAD = threading.local()


def jev_configured() -> bool:
    return bool(TYPESAFE_API_KEY)


def _client():
    from typesafe_sdk import TypeSafeClient

    client = getattr(_THREAD, "client", None)
    if client is None:
        client = TypeSafeClient(api_key=TYPESAFE_API_KEY, model=JEV_MODEL or "jev-latest", timeout=45)
        _THREAD.client = client
    return client


def _questions():
    from typesafe_sdk import Choice, Noul, Score

    return {
        "source_attacker_controlled": Noul(
            instructions=(
                "In the provided functions there is attacker-controlled data: "
                "URL/hash/query, postMessage event.data, form field, storage, cookie, or a bridge payload. "
                "Answer no for string literals, bundler module ids, Object.prototype.hasOwnProperty, "
                "and outbound postMessage of a fixed command payload."
            )
        ),
        "sink_dangerous": Noul(
            instructions=(
                "There is a dangerous sink in the provided functions: HTML execution, eval/Function, "
                "navigation, native/JS bridge invoke with data, recursive merge of user objects, secret use. "
                "A bridge identifier with no call, or MQTT onmessage, is not a dangerous sink."
            )
        ),
        "data_reaches_sink": Noul(
            instructions=(
                "The attacker data is the sink argument or clearly flows into it in the provided functions "
                "(including eval(prefix + event.data) and bridge.invoke(..., location.hash)). "
                "Answer no if the sink argument is a constant or a different variable."
            )
        ),
        "filter_present": Noul(
            instructions=(
                "There is an effective protection on the sink argument: HTML sanitizer, "
                "tight origin equality (event.origin === 'https://specific.host'), or textContent. "
                "Read helper implementations in the evidence. "
                "A parent-domain or suffix allowlist (endsWith('.example')) is NOT an effective filter. "
                "startsWith('/') and same-site prefix checks are NOT an effective navigation filter. "
                "An origin/url helper is only effective if its body is a tight host equality."
            )
        ),
        "filter_bypassable": Noul(
            instructions=(
                "If a check exists, attacker can bypass it: parent-domain or suffix allowlist "
                "(any sibling of a registrable domain), startsWith('/'), sanitizer in the wrong layer, "
                "or encoding that does not match the sink. "
                "Answer no only when a tight check is applied to the sink argument."
            )
        ),
        "vuln_exists": Noul(
            instructions=(
                "A real client-side vulnerability exists given the provided functions and helpers: "
                "attacker source AND data reaches sink AND (no effective filter OR filter bypassable). "
                "This is the probability the bug is real, not the probability a sink API name appears. "
                "Outbound postMessage with a fixed command payload is not a vuln. "
                "eval(event.data) behind a helper that allows every sibling of a parent domain is a vuln."
            )
        ),
        "family": Choice(
            instructions=(
                "Which vulnerability exists in the provided functions? "
                "Pick not_a_vuln when there is no exploitable chain. "
                "Pick insufficient_window when a called helper body is missing or the unit is too small. "
                "Family and vuln_exists must agree: not_a_vuln means the chain is absent."
            ),
            criteria=dict(JEV_FAMILY_CRITERIA),
        ),
        "exploit_value": Score(
            instructions="If this vulnerability is real, how valuable is it as a bug bounty finding?",
            criteria=["none", "low", "medium", "high", "critical"],
        ),
    }


def _noul(resp: Any, key: str) -> float:
    nouls = getattr(resp, "nouls", None) or {}
    if key not in nouls:
        return 0.0
    return float(nouls[key].noul or 0)


def _parse_response(resp: Any) -> Dict[str, Any]:
    family = ""
    family_conf = 0.0
    if getattr(resp, "choices", None) and "family" in resp.choices:
        ans = resp.choices["family"]
        family = str(getattr(ans, "choice", "") or "")
        family_conf = float(getattr(ans, "confidence", 0) or 0)
    value = 0.0
    value_conf = 0.0
    if getattr(resp, "scores", None) and "exploit_value" in resp.scores:
        ans = resp.scores["exploit_value"]
        value = float(getattr(ans, "score", 0) or 0)
        value_conf = float(getattr(ans, "confidence", 0) or 0)
    vuln = _noul(resp, "vuln_exists")
    return {
        "source_attacker_controlled": _noul(resp, "source_attacker_controlled"),
        "sink_dangerous": _noul(resp, "sink_dangerous"),
        "data_reaches_sink": _noul(resp, "data_reaches_sink"),
        "filter_present": _noul(resp, "filter_present"),
        "filter_bypassable": _noul(resp, "filter_bypassable"),
        "vuln_exists": vuln,
        "chain_exists": _noul(resp, "data_reaches_sink"),
        "is_client_risk": vuln,
        "family": family,
        "family_confidence": family_conf,
        "exploit_value": value,
        "exploit_value_confidence": value_conf,
    }


def _prob(screen: Dict[str, Any], *keys: str) -> float:
    for key in keys:
        if key not in screen or screen[key] is None:
            continue
        try:
            return max(0.0, min(1.0, float(screen[key])))
        except (TypeError, ValueError):
            continue
    return 0.0


def combine_jev_probability(screen: Dict[str, Any]) -> float:
    """Conjunctive chain probability. Independent Nouls are diagnostics, not the gate."""
    source = _prob(screen, "source_attacker_controlled")
    sink = _prob(screen, "sink_dangerous")
    reach = _prob(screen, "data_reaches_sink", "chain_exists")
    filt = _prob(screen, "filter_present")
    bypass = _prob(screen, "filter_bypassable")
    model = _prob(screen, "vuln_exists", "is_client_risk")
    chain = min(source, sink, reach) * (1.0 - filt * (1.0 - bypass))
    if model == 0.0:
        return chain
    return min(model, chain)


def reconcile_family(screen: Dict[str, Any], threshold: float | None = None) -> str:
    """Bind family to the conjunctive score. not_a_vuln is the none class, not a veto."""
    thr = JEV_RISK_THRESHOLD if threshold is None else threshold
    family = str(screen.get("family") or "")
    p_gate = float(screen.get("p_gate") if screen.get("p_gate") is not None else combine_jev_probability(screen))
    if family == "insufficient_window":
        return family
    if family == "not_a_vuln":
        if p_gate >= thr:
            return "other_client_risk"
        return "not_a_vuln"
    if family in _REAL_FAMILIES:
        if p_gate < 0.2:
            return "not_a_vuln"
        return family
    if p_gate >= thr:
        return "other_client_risk"
    return "not_a_vuln"


def finalize_jev_screen(screen: Dict[str, Any], facts: Dict[str, Any] | None = None) -> Dict[str, Any]:
    out = dict(screen)
    out["p_gate"] = combine_jev_probability(out)
    out["family"] = reconcile_family(out)
    out["passed"] = should_pass_jev(out)
    if facts:
        out["chain_facts"] = {
            "sources": facts.get("sources"),
            "sinks": facts.get("sinks"),
            "filters": facts.get("filters"),
            "has_attacker_source": facts.get("has_attacker_source"),
            "has_dangerous_sink": facts.get("has_dangerous_sink"),
            "has_filter": facts.get("has_filter"),
        }
    return out


def should_keep_despite_jev(finding: Dict[str, Any]) -> bool:
    """Keep a structurally closed chain when Jev scored below 0.6.

    Does not lower JEV_RISK_THRESHOLD. Constants stay dropped.
    Closed DIRECT_SOURCE chains stay even when family was none.
    """
    facts = finding.get("fact_pack") if isinstance(finding.get("fact_pack"), dict) else {}
    facts = facts or {}
    if str(facts.get("sink_arg_kind") or "") == "constant":
        return False
    from fact_pack import chain_source_reaches_sink, effective_filter_present

    if effective_filter_present(facts):
        return False
    if chain_source_reaches_sink(facts, finding):
        return True
    return False


def should_pass_jev(screen: Dict[str, Any], threshold: float | None = None) -> bool:
    """Gate on conjunctive p_gate and a real family. Threshold stays 0.6."""
    thr = JEV_RISK_THRESHOLD if threshold is None else threshold
    screen = dict(screen)
    if screen.get("p_gate") is None:
        screen["p_gate"] = combine_jev_probability(screen)
    family = str(screen.get("family") or "")
    if family == "insufficient_window":
        return False
    if family == "not_a_vuln" or family not in _REAL_FAMILIES:
        if float(screen["p_gate"]) >= thr:
            family = "other_client_risk"
        else:
            return False
    return float(screen["p_gate"]) >= thr and family in _REAL_FAMILIES


def _omit_empty(value: Any) -> bool:
    return value in (None, "", [], {}, False)


def build_jev_state(facts: Dict[str, Any], pack: Dict[str, Any]) -> Dict[str, Any]:
    """Lean TypeSafe state: code + sink arg + sparse regex hints. No vendor copy."""
    hints: Dict[str, Any] = {}
    for key, dest in (
        ("sources", "sources_in_window"),
        ("sinks", "sinks_in_window"),
        ("filters", "filters_in_window"),
    ):
        items = [str(x) for x in (facts.get(key) or []) if str(x).strip()]
        if items:
            hints[dest] = items
    origin_kind = str(facts.get("origin_check_kind") or "")
    if origin_kind and origin_kind != "none":
        hints["origin_check_kind"] = origin_kind
    if facts.get("origin_helper_is_not_a_tight_check"):
        hints["origin_helper_unverified_or_suffix"] = True
    if facts.get("jsbridge_args_look_attacker"):
        hints["bridge_args_look_attacker"] = True
    if facts.get("constant_html_assign"):
        hints["constant_html_assign"] = True

    helpers = [str(x) for x in (pack.get("helpers") or {}) if str(x).strip()]
    callers = [str(x) for x in (pack.get("callers") or {}) if str(x).strip()]
    state: Dict[str, Any] = {
        "code": facts.get("code") or pack.get("evidence") or "",
        "rule_id": facts.get("rule_id") or "",
        "file": facts.get("file") or "",
        "sink_arg_kind": facts.get("sink_arg_kind") or "",
        "sink_arg": (facts.get("sink_arg") or "")[:400],
        "unit_kind": pack.get("unit_kind") or "",
        "task": (
            "Decide whether attacker-controlled data in the provided functions reaches a dangerous "
            "sink with a missing or bypassable check. Suffix/parent-domain allowlists and "
            "startsWith('/') are bypassable. Tight host equality or an HTML sanitizer on the sink "
            "argument is effective. Sink names, bundler runtime, and constant arguments are not vulns. "
            "If a helper is called but its body is missing, treat the check as unverified, not as safe."
        ),
    }
    if helpers:
        state["helpers_included"] = helpers
    if callers:
        state["callers_included"] = callers
    if hints:
        state["regex_hints"] = hints
        state["regex_hints_note"] = (
            "regex_hints are noisy substring matches. Judge from code. "
            "A bundler identifier elsewhere in the file is not a verdict."
        )
    return {key: value for key, value in state.items() if not _omit_empty(value)}


def jev_prompt_corpus() -> str:
    """All text shipped to TypeSafe questions/family (for target-agnostic checks)."""
    parts = list(JEV_FAMILY_CRITERIA.values())
    parts.extend(str(v) for v in JEV_FAMILY_CRITERIA)
    try:
        questions = _questions()
    except Exception:
        questions = {}
    for name, q in questions.items():
        parts.append(name)
        parts.append(str(getattr(q, "instructions", "") or ""))
        criteria = getattr(q, "criteria", None)
        if isinstance(criteria, dict):
            parts.extend(str(x) for x in criteria.values())
        elif isinstance(criteria, (list, tuple)):
            parts.extend(str(x) for x in criteria)
    parts.append(build_jev_state({}, {}).get("task") or "")
    return "\n".join(parts)


def _needs_more_evidence(facts: Dict[str, Any], pack: Dict[str, Any], screen: Dict[str, Any] | None = None) -> bool:
    if screen and str(screen.get("family") or "") == "insufficient_window":
        return True
    if str(facts.get("origin_check_kind") or "") == "origin-helper-call-body-not-shown" and not (
        pack.get("helpers") or {}
    ):
        return True
    if screen:
        source = _prob(screen, "source_attacker_controlled")
        reach = _prob(screen, "data_reaches_sink", "chain_exists")
        if source >= 0.6 and reach <= 0.3:
            return True
    return False


def _keep_insufficient(facts: Dict[str, Any], pack: Dict[str, Any]) -> bool:
    kind = str(facts.get("sink_arg_kind") or "")
    sinks = facts.get("sinks") or facts.get("sink")
    if kind in {"ident", "unknown"} and sinks:
        return True
    if str(facts.get("origin_check_kind") or "") == "origin-helper-call-body-not-shown":
        return True
    return False


def _call_jev(state: Dict[str, Any]) -> Dict[str, Any]:
    last: BaseException | None = None
    questions = _questions()
    for attempt in range(_JEV_CALL_ATTEMPTS):
        try:
            resp = _client().system_one(state=state, questions=questions)
            return _parse_response(resp)
        except Exception as exc:
            last = exc
            if jev_error_is_billing(exc):
                raise JevUnavailableError(str(exc)[:400]) from exc
            if jev_error_is_unavailable(exc) and attempt + 1 < _JEV_CALL_ATTEMPTS:
                time.sleep(0.4 * (attempt + 1))
                continue
            raise
    raise last or RuntimeError("Jev call failed")


def screen_one_finding(finding: Dict[str, Any]) -> Dict[str, Any]:
    from fact_pack import attach_fact_pack

    pack = build_jev_evidence(finding)
    item = dict(finding)
    if pack.get("containing_function"):
        item["code_snippet"] = pack["containing_function"]
    attach_fact_pack(item)
    facts = extract_chain_facts(item, evidence=pack["evidence"])
    facts["helpers_included"] = list(pack.get("helpers") or {})
    facts["caller_functions_included"] = list(pack.get("callers") or {})
    state = build_jev_state(facts, pack)
    screen = _call_jev(state)
    if _needs_more_evidence(facts, pack, screen):
        pack = build_jev_evidence(item)
        facts = extract_chain_facts(item, evidence=pack["evidence"])
        facts["helpers_included"] = list(pack.get("helpers") or {})
        facts["caller_functions_included"] = list(pack.get("callers") or {})
        screen = _call_jev(build_jev_state(facts, pack))
        screen["expanded"] = True
    screen = finalize_jev_screen(screen, facts)
    if str(screen.get("family") or "") == "insufficient_window" and _keep_insufficient(facts, pack):
        screen["passed"] = True
        screen["jev_needs_tools"] = True
    screen["_jev_evidence"] = pack.get("evidence") or ""
    screen["_fact_pack"] = item.get("fact_pack")
    screen["_qualification"] = item.get("qualification")
    return screen


def screen_findings_with_jev(
    findings: List[Dict[str, Any]],
    *,
    workers: int = 8,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """按漏洞存在概率排序后返回 (达标交给 DeepSeek, 未达标)。"""
    if not findings:
        return [], []
    if not jev_configured():
        raise RuntimeError("TYPESAFE_API_KEY 未配置，无法做 Jev 漏洞存在判断")

    scored: List[Dict[str, Any]] = []

    def work(item: Dict[str, Any]) -> Dict[str, Any]:
        try:
            screen = screen_one_finding(item)
            item = dict(item)
            evidence = str(screen.pop("_jev_evidence", "") or "")
            fact_pack = screen.pop("_fact_pack", None)
            qual = screen.pop("_qualification", None)
            if evidence:
                item["jev_evidence"] = evidence
            if isinstance(fact_pack, dict):
                item["fact_pack"] = fact_pack
            if isinstance(qual, dict):
                item["qualification"] = qual
            item["jev_screen"] = screen
            item["jev_passed"] = bool(screen.get("passed"))
            if screen.get("jev_needs_tools"):
                item["jev_needs_tools"] = True
            return item
        except JevUnavailableError:
            raise
        except Exception as exc:
            if jev_error_is_billing(exc):
                raise JevUnavailableError(str(exc)[:400]) from exc
            item = dict(item)
            item["jev_screen"] = {"error": str(exc)[:400], "passed": False, "vuln_exists": 0.0, "p_gate": 0.0}
            item["jev_passed"] = False
            item["pre_ai_ignored_reason"] = f"jev_error:{exc}"[:300]
            return item

    workers = max(1, min(workers, len(findings)))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futs = [pool.submit(work, finding) for finding in findings]
        try:
            for fut in as_completed(futs):
                scored.append(fut.result())
        except JevUnavailableError:
            for fut in futs:
                fut.cancel()
            raise

    scored.sort(key=lambda item: float((item.get("jev_screen") or {}).get("vuln_exists") or 0), reverse=True)
    nerr = sum(
        1
        for item in scored
        if str(item.get("pre_ai_ignored_reason") or "").startswith("jev_error:")
    )
    if scored and nerr == len(scored):
        raise JevUnavailableError(f"all {nerr} findings failed Jev API")
    passed: List[Dict[str, Any]] = []
    dropped: List[Dict[str, Any]] = []
    for item in scored:
        if item.get("jev_passed"):
            passed.append(item)
            continue
        err = str(item.get("pre_ai_ignored_reason") or "")
        if err.startswith("jev_error:"):
            dropped.append(item)
            continue
        if should_keep_despite_jev(item):
            item["jev_fact_override"] = True
            item.pop("pre_ai_ignored_reason", None)
            passed.append(item)
            continue
        if not item.get("pre_ai_ignored_reason"):
            item["pre_ai_ignored_reason"] = "jev_low_vuln_probability"
        dropped.append(item)
    return passed, dropped

"""Jev evidence: local syntactic unit + helper bodies, not the whole webpack line.

Packed bundles are often one multi‑10k/1MB line. Sending the outer IIFE or a
whole module factory drowns Jev. We pick the smallest complete function/block
that still covers the hit; if that block is huge, we take the local statement.
Helpers (origin/url/sanitize checks) are pulled separately so allowlists
are visible without the rest of the bundle.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

# Generic origin/url/html-guard names. No product or program identifiers.
HELPER_NAMES = (
    "isLegalOrigin",
    "isLegalSyncDomain",
    "isLegalUrl",
    "checkOrigin",
    "checkSource",
    "checkUrl",
    "sanitize",
    "sanitizeHtml",
    "escapeHtml",
    "DOMPurify",
    "filterXSS",
    "toStaticHTML",
    "isSafeUrl",
    "isSafeOrigin",
    "isValidUrl",
    "isValidOrigin",
    "isTrustedOrigin",
)

_CALL_NAME_RE = re.compile(r"\b([A-Za-z_$][\w$]{1,48})\s*\(")
_HELPER_INTEREST_RE = re.compile(
    r"(?i)(?:origin|domain|host|referrer|sanitize|xss|purify|escapehtml|"
    r"trustedtypes|safeurl|safeuri|validurl|validorigin|checkurl|checksrc|"
    r"allowlist|whitelist|alloworigin)"
)
_SKIP_CALL_NAMES = {
    "if",
    "for",
    "while",
    "switch",
    "catch",
    "function",
    "return",
    "typeof",
    "eval",
    "settimeout",
    "setinterval",
    "parseint",
    "parsefloat",
    "isnan",
    "isfinite",
    "encodeuricomponent",
    "decodeuricomponent",
    "encodeuri",
    "decodeuri",
    "string",
    "number",
    "boolean",
    "object",
    "array",
    "math",
    "json",
    "require",
    "define",
    "console",
    "log",
    "error",
    "warn",
    "map",
    "filter",
    "then",
    "catch",
    "promise",
}
_SKIP_CALLER_NAMES = {
    "unknown",
    "<anonymous>",
    "__webpack_require__",
    "webpackjsonp",
    "webpackchunk",
    "installedmodules",
}

# One packed webpack line easily exceeds this. A real handler/helper does not.
PACKED_LINE_CHARS = 2000
MAX_UNIT_CHARS = 8000
MAX_HELPER_CHARS = 4000
MAX_EVIDENCE_CHARS = 24000


def _line_col_to_offset(text: str, line: int, col: Optional[int]) -> int:
    if line <= 1:
        start = 0
    else:
        idx = 0
        seen = 1
        while seen < line:
            nxt = text.find("\n", idx)
            if nxt < 0:
                start = len(text)
                break
            idx = nxt + 1
            seen += 1
        else:
            start = idx
    if col is None:
        return min(start, len(text))
    return min(start + max(int(col), 0), len(text))


def _match_brace(text: str, open_idx: int) -> int:
    in_str: Optional[str] = None
    escape = False
    depth = 0
    i = open_idx
    n = len(text)
    while i < n:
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
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return n


def is_packed_source(text: str) -> bool:
    if len(text) >= PACKED_LINE_CHARS and text.count("\n") <= 2:
        return True
    nl = text.find("\n")
    first = text if nl < 0 else text[:nl]
    return len(first) >= PACKED_LINE_CHARS


def _alnum_snap(text: str, idx: int, lo: int, hi: int) -> int:
    idx = max(lo, min(idx, hi))
    if idx > lo and idx < hi and text[idx].isalnum() and text[idx - 1].isalnum():
        while idx > lo and text[idx - 1].isalnum():
            idx -= 1
    return idx


def _statement_bounds(text: str, offset: int, floor: int, ceil: int) -> Tuple[int, int]:
    """Nearest `;` / block edge around offset, staying inside floor..ceil."""
    start = offset
    while start > floor:
        c = text[start - 1]
        if c in ";{}":
            break
        start -= 1
    end = offset
    while end < ceil:
        c = text[end]
        end += 1
        if c in ";":
            break
        if c == "}" and end - start > 8:
            break
    if end - start < 8:
        return floor, ceil
    return start, end


def _snap_window(text: str, offset: int, budget: int, floor: int, ceil: int) -> Tuple[int, int]:
    half = max(64, budget // 2)
    start = _alnum_snap(text, offset - half, floor, ceil)
    end = min(ceil, max(offset + half, start + budget))
    end = _alnum_snap(text, end, start, ceil)
    # Prefer cutting on `;{}` just inside the window.
    cut_l = text.find(";", start, offset)
    if cut_l != -1:
        start = cut_l + 1
    cut_r = text.rfind(";", offset, end)
    if cut_r != -1 and cut_r + 1 > start:
        end = cut_r + 1
    return start, min(end, ceil)


_NEAR_FUNC_RE = re.compile(
    r"(?:async\s+)?function\s*[\w$]*\s*\("
    r"|=>\s*\{"
    r"|:\s*function\s*\("
)


def _functions_covering(text: str, offset: int, lookback: int) -> List[Tuple[int, int]]:
    """Functions whose body contains offset, found by scanning locally (not the whole file).

    A full-file brace walk miscounts `{` inside regex/strings earlier in the bundle
    and can treat a webpack IIFE as the containing function.
    """
    lo = max(0, offset - lookback)
    region = text[lo:offset]
    found: List[Tuple[int, int]] = []
    for match in _NEAR_FUNC_RE.finditer(region):
        abs_start = lo + match.start()
        brace = text.find("{", lo + match.start(), offset + 1)
        if brace < 0:
            continue
        close = _match_brace(text, brace)
        if close >= offset:
            found.append((abs_start, min(len(text), close + 1)))
    return found


def extract_containing_function(text: str, offset: int) -> Tuple[int, int, str]:
    """Smallest complete function/block covering offset."""
    start, end, _kind = extract_hit_span(text, offset)
    return start, end, text[start:end]


def extract_hit_span(text: str, offset: int) -> Tuple[int, int, str]:
    """Smallest local function covering the hit; packed giant modules fall back to a statement.

    Webpack one-liners wrap the file in `!function(e){...}`. Never return that outer IIFE.
    """
    if not text:
        return 0, 0, "empty"
    offset = max(0, min(offset, len(text)))
    budget = MAX_UNIT_CHARS
    packed = is_packed_source(text)
    lookback = max(budget, 12000) if packed else max(budget * 3, 24000)
    covering = _functions_covering(text, offset, lookback)
    covering.sort(key=lambda span: span[1] - span[0])
    for start, end in covering:
        size = end - start
        if size <= budget:
            return start, end, "function"
        if not packed and size <= budget * 2:
            return start, end, "function"
    floor = covering[0][0] if covering else max(0, offset - budget)
    ceil = covering[0][1] if covering else min(len(text), offset + budget)
    if covering:
        # innermost is last when sorted by size... use the tightest as floor/ceil
        start_i, end_i = covering[0]
        floor, ceil = start_i, end_i
    start, end = _statement_bounds(text, offset, floor, ceil)
    if 8 <= end - start <= budget:
        return start, end, "statement"
    start, end = _snap_window(text, offset, budget, floor, ceil)
    return start, end, "window"


def extract_named_function(text: str, name: str, *, near: int | None = None) -> str:
    if not name or not text:
        return ""
    escaped = re.escape(name)
    patterns = [
        rf"function\s+{escaped}\s*\(",
        rf"{escaped}\s*:\s*function\s*\(",
        rf"{escaped}\s*=\s*function\s*\(",
        rf"{escaped}\s*\([^)]*\)\s*\{{",
    ]
    found: List[Tuple[int, str]] = []
    for pat in patterns:
        for match in re.finditer(pat, text):
            brace = text.find("{", match.start())
            if brace < 0:
                continue
            end = _match_brace(text, brace)
            start = match.start()
            body = text[start : end + 1]
            if len(body) > MAX_HELPER_CHARS:
                cut = body.rfind("}", 0, MAX_HELPER_CHARS)
                body = body[: cut + 1] if cut >= 32 else body[:MAX_HELPER_CHARS]
            dist = abs(start - near) if near is not None else start
            found.append((dist, body))
    if not found:
        return ""
    found.sort(key=lambda item: item[0])
    return found[0][1]


def _is_interesting_helper(name: str) -> bool:
    if not name or name.lower() in _SKIP_CALL_NAMES:
        return False
    if name in HELPER_NAMES:
        return True
    return bool(_HELPER_INTEREST_RE.search(name))


def _helpers_in(text: str, file_text: str, *, near: int | None = None) -> Dict[str, str]:
    names: List[str] = []
    for name in HELPER_NAMES:
        if name in text:
            names.append(name)
    for match in _CALL_NAME_RE.finditer(text):
        name = match.group(1)
        if _is_interesting_helper(name) and name not in names:
            names.append(name)
    found: Dict[str, str] = {}
    for name in names:
        body = extract_named_function(file_text, name, near=near)
        if not body:
            continue
        if body.strip() == text.strip() or (len(body) <= len(text) and body in text):
            continue
        found[name] = body
    return found


def local_hit_unit(
    text: str,
    line: int,
    column: int | None,
    rule_id: str = "",
) -> Tuple[str, str]:
    """Packed-source local unit around a line/column hit, including nearby ident assign."""
    if not text:
        return "", "empty"
    offset = _line_col_to_offset(text, line, column)
    start, end, kind = extract_hit_span(text, offset)
    start, end = _expand_span_for_ident_assign(text, start, end, rule_id)
    return text[start:end], kind


def _expand_span_for_ident_assign(
    text: str,
    start: int,
    end: int,
    rule_id: str,
    max_lookback: int = 4000,
) -> Tuple[int, int]:
    """If the local statement sink arg is an ident, include its nearby assignment.

    Packed one-liners often keep `el.innerHTML=html` and drop `html=location.hash`
    a few statements earlier. That hides the source from Jev without loosening
    the threshold.
    """
    from fact_pack import extract_sink_argument

    containing = text[start:end]
    sink = extract_sink_argument(containing, rule_id)
    ident = str(sink.get("ident") or "").strip()
    if len(ident) < 2:
        return start, end
    lo = max(0, start - max_lookback)
    region = text[lo:start]
    pattern = re.compile(rf"(?:const|let|var)?\s*\b{re.escape(ident)}\s*=(?!=)")
    matches = list(pattern.finditer(region))
    if not matches:
        return start, end
    abs_start = lo + matches[-1].start()
    while abs_start > lo and text[abs_start - 1] not in ";{}":
        abs_start -= 1
    return abs_start, end


def _resolve_source_path(finding: Dict[str, Any]) -> Optional[Path]:
    for key in ("absolute_file_path", "file_path", "relative_file_path"):
        raw = finding.get(key)
        if not raw:
            continue
        path = Path(str(raw))
        if path.is_file():
            return path
    root = finding.get("source_root")
    rel = finding.get("relative_file_path") or finding.get("file_path")
    if root and rel:
        path = Path(str(root)) / str(rel)
        if path.is_file():
            return path
    return None


def build_jev_evidence(finding: Dict[str, Any]) -> Dict[str, Any]:
    """Local unit + helpers. Packed one-liners do not send the outer IIFE."""
    path = _resolve_source_path(finding)
    line = int(finding.get("start_line") or 1)
    col = finding.get("start_col")
    try:
        col_i = int(col) if col is not None else None
    except (TypeError, ValueError):
        col_i = None
    file_text = ""
    containing = str(finding.get("code_snippet") or "")
    helpers: Dict[str, str] = {}
    caller_bodies: Dict[str, str] = {}
    packed = False
    unit_kind = "snippet"
    if path is not None:
        file_text = path.read_text(encoding="utf-8", errors="replace")
        packed = is_packed_source(file_text)
        offset = _line_col_to_offset(file_text, line, col_i)
        start, end, unit_kind = extract_hit_span(file_text, offset)
        start, end = _expand_span_for_ident_assign(
            file_text, start, end, str(finding.get("rule_id") or "")
        )
        containing = file_text[start:end]
        helpers = _helpers_in(containing, file_text, near=offset)
        callers = finding.get("callers") or []
        if isinstance(callers, str):
            callers = [callers]
        helper_bodies = set(helpers.values())
        for name in callers:
            name_s = str(name).split(".")[-1].strip()
            if not name_s or name_s.lower() in _SKIP_CALLER_NAMES:
                continue
            if name_s in helpers:
                continue
            body = extract_named_function(file_text, name_s, near=offset)
            if not body or len(body) > MAX_UNIT_CHARS:
                continue
            if body in helper_bodies or body.strip() == containing.strip() or body in containing:
                continue
            caller_bodies[name_s] = body
    rel = str(finding.get("relative_file_path") or finding.get("file_path") or "")
    header = [
        f"file: {rel}",
        f"line: {line} col: {col_i if col_i is not None else ''}",
        f"rule_id: {finding.get('rule_id') or ''}",
        f"unit_kind: {unit_kind}",
        "",
        "## containing_function",
        containing or "[no function body]",
    ]
    parts = list(header)
    for name, body in helpers.items():
        parts.extend(["", f"## helper {name}", body])
    for name, body in caller_bodies.items():
        parts.extend(["", f"## caller {name}", body])
    evidence = "\n".join(parts)
    if len(evidence) > MAX_EVIDENCE_CHARS:
        parts = list(header)
        for name, body in helpers.items():
            parts.extend(["", f"## helper {name}", body])
        evidence = "\n".join(parts)
        caller_bodies = {}
    return {
        "containing_function": containing,
        "helpers": helpers,
        "callers": caller_bodies,
        "evidence": evidence,
        "file": str(path) if path else "",
        "packed": packed,
        "unit_kind": unit_kind,
        "truncated": False,
    }

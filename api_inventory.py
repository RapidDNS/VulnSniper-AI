"""前端 API 资产提取。

当前实现聚焦最常见的客户端请求模式：
- fetch(...)
- axios.get/post/...
- axios({...})
- XMLHttpRequest.open(...)

输出用于后续人工复核或外部系统继续做 API 相关安全测试，不直接等同于服务端漏洞结论。
"""

from __future__ import annotations

import json
import os
import re
import time
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple
from urllib.parse import urlparse

from config import INVENTORY_IGNORE_ROOT_SEGMENTS
from source_profile import classify_finding_path


JS_LIKE_SUFFIXES = {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".vue", ".svelte"}
# Fat webpack dumps make nested [\s\S] form/axios regexes run for tens of minutes.
MAX_API_INVENTORY_FILE_BYTES = 400_000
API_INVENTORY_MAX_SECONDS = 20.0
HTTP_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
AUTH_SIGNAL_KEYWORDS = (
    "authorization",
    "bearer",
    "token",
    "csrf",
    "cookie",
    "session",
    "tenant",
    "signature",
    "x-api-key",
    "apikey",
)

FETCH_RE = re.compile(
    r"""fetch\(\s*(?P<url>[^,\n]+)\s*(?:,\s*(?P<options>\{[\s\S]{0,800}?\}))?\s*\)""",
    re.MULTILINE,
)
AXIOS_METHOD_RE = re.compile(
    r"""axios\.(?P<method>get|post|put|patch|delete|head|options)\(\s*(?P<url>[^,\n]+)(?:,\s*(?P<rest>[\s\S]{0,800}?))?\)""",
    re.MULTILINE,
)
AXIOS_INSTANCE_CALL_TEMPLATE = r"""{name}\.(?P<method>get|post|put|patch|delete|head|options)\(\s*(?P<url>[^,\n]+)(?:,\s*(?P<rest>[\s\S]{{0,800}}?))?\)"""
AXIOS_CONFIG_RE = re.compile(
    r"""axios\(\s*(?P<config>\{[\s\S]{0,1200}?\})\s*\)""",
    re.MULTILINE,
)
AXIOS_CREATE_RE = re.compile(
    r"""(?m)^\s*(?P<export>export\s+)?(?:const|let|var)\s+(?P<name>[A-Za-z_$][\w$]*)\s*=\s*(?P<factory>[A-Za-z_$][\w$]*)\.create\(\s*(?P<config>\{[\s\S]{0,1200}?\})\s*\)\s*;"""
)
AXIOS_WRAPPER_RE = re.compile(
    r"""export\s+const\s+(?P<name>[A-Za-z_$][\w$]*)\s*=\s*\((?P<params>[^)]*)\)\s*=>\s*[\s\S]{0,400}?axios\s*\.\s*(?P<method>get|post|put|patch|delete|head|options)\(\s*(?P<url_arg>[A-Za-z_$][\w$]*)""",
    re.MULTILINE,
)
XHR_OPEN_RE = re.compile(
    r"""\.open\(\s*['"](?P<method>GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)['"]\s*,\s*(?P<url>[^,\n\)]+)""",
    re.MULTILINE | re.IGNORECASE,
)
FORM_ACTION_RE = re.compile(
    r"""(?P<target>[A-Za-z_$][\w$]*)\.action\s*=\s*(?P<url>(['"`])[^'"`\n]{0,300}\3)""",
    re.MULTILINE,
)
FORM_METHOD_RE = re.compile(
    r"""(?P<target>[A-Za-z_$][\w$]*)\.method\s*=\s*['"](?P<method>[A-Za-z]+)['"]""",
    re.MULTILINE,
)
BASE_URL_RE = re.compile(
    r"""baseURL\s*:\s*(?P<url>['"`][\s\S]{0,300}?['"`]|[A-Za-z0-9_.$]+)""",
    re.MULTILINE,
)
OBJECT_KEYS_RE = re.compile(r"""(?P<key>[A-Za-z_$][\w$]*|['"][^'"]+['"])\s*:""")
KEY_VALUE_RE = re.compile(
    r"""(?P<key>[A-Za-z_$][\w$]*|['"][^'"]+['"])\s*:\s*(?P<value>[^,}\n]{0,120})"""
)
FORMDATA_APPEND_RE = re.compile(r"""\.append\(\s*['"](?P<key>[^'"]+)['"]""", re.MULTILINE)
URLSEARCHPARAMS_NEW_RE = re.compile(r"""new\s+URLSearchParams\(\s*(?P<arg>\{[\s\S]{0,600}?\})\s*\)""")
JSON_STRINGIFY_RE = re.compile(r"""JSON\.stringify\(\s*(?P<arg>\{[\s\S]{0,800}?\})\s*\)""")
RESPONSE_FIELD_RE = re.compile(
    r"""\b(?:response|res|resp)\s*(?:\.\s*data)?\s*\.\s*(?P<field>[A-Za-z_$][\w$]{0,40})""",
    re.IGNORECASE,
)
IMPORT_NAMED_RE = re.compile(
    r"""import\s*\{(?P<body>[\s\S]{0,400}?)\}\s*from\s*['"](?P<spec>[^'"]+)['"]""",
    re.MULTILINE,
)
IMPORT_DEFAULT_RE = re.compile(
    r"""import\s+(?P<name>[A-Za-z_$][\w$]*)\s+from\s+['"](?P<spec>[^'"]+)['"]""",
    re.MULTILINE,
)
IMPORT_NAMESPACE_RE = re.compile(
    r"""import\s+\*\s+as\s+(?P<name>[A-Za-z_$][\w$]*)\s+from\s*['"](?P<spec>[^'"]+)['"]""",
    re.MULTILINE,
)
EXPORT_LIST_RE = re.compile(r"""export\s*\{(?P<body>[\s\S]{0,400}?)\}\s*;""", re.MULTILINE)
EXPORT_DEFAULT_RE = re.compile(r"""export\s+default\s+(?P<value>\{[\s\S]{0,1200}?\}|[^;]+);?""", re.MULTILINE)
VAR_DECL_RE = re.compile(r"""(?m)^\s*(?P<export>export\s+)?(?:const|let|var)\s+(?P<body>[^;]+);""")
ASSIGNMENT_RE = re.compile(
    r"""(?m)^\s*(?P<lhs>[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)?)\s*=\s*(?P<rhs>[^;]+);"""
)
IDENTIFIER_RE = re.compile(r"""^[A-Za-z_$][\w$]*$""")
MEMBER_EXPR_RE = re.compile(r"""^(?P<object>[A-Za-z_$][\w$]*)\.(?P<prop>[A-Za-z_$][\w$]*)$""")
CHAINED_MEMBER_EXPR_RE = re.compile(r"""^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)+$""")
REPLACE_CALL_RE = re.compile(
    r"""^(?P<base>[\s\S]+?)\.replace\(\s*(?P<old>['"][^'"]*['"])\s*,\s*(?P<new>[\s\S]+)\)$""",
    re.MULTILINE,
)
INTERCEPTOR_IF_START_RE = re.compile(
    r"""if\s*\(\s*config\.url\.includes\(\s*(?P<needle>['"`][\s\S]{0,200}?['"`])\s*\)\s*\)\s*\{""",
    re.MULTILINE,
)
HEADER_ASSIGN_RE = re.compile(
    r"""headers(?:\s*\[\s*['"](?P<bracket>[^'"]+)['"]\s*\]|\.(?P<dot>[A-Za-z0-9_-]+))\s*=""",
    re.MULTILINE,
)


def _iter_source_files(source_dir: Path, max_files: int = 5000, max_seconds: float = 8.0) -> Iterable[Path]:
    count = 0
    start_ts = time.monotonic()
    ignore_dirs = {segment.lower() for segment in INVENTORY_IGNORE_ROOT_SEGMENTS}
    for root, dirs, files in os.walk(source_dir):
        if time.monotonic() - start_ts > max_seconds:
            break
        dirs[:] = [d for d in dirs if d.lower() not in ignore_dirs]
        root_path = Path(root)
        for fname in files:
            if time.monotonic() - start_ts > max_seconds:
                return
            path = root_path / fname
            if path.suffix.lower() not in JS_LIKE_SUFFIXES:
                continue
            try:
                if path.stat().st_size > MAX_API_INVENTORY_FILE_BYTES:
                    continue
            except OSError:
                continue
            try:
                rel_path = path.relative_to(source_dir)
            except Exception:
                continue
            rel = rel_path.as_posix()
            rel_parts = [part.lower() for part in rel_path.parts]
            if any(part in ignore_dirs for part in rel_parts):
                continue
            boundary = classify_finding_path(rel)
            if boundary["path_category"] != "source":
                continue
            count += 1
            if count > max_files:
                return
            yield path


def _literal_value(expr: str) -> tuple[str, str]:
    raw = (expr or "").strip()
    if not raw:
        return "", "unresolved"
    if raw[0] in ("'", '"') and raw[-1:] == raw[0]:
        return raw[1:-1], "resolved"
    if raw.startswith("`") and raw.endswith("`"):
        value = raw[1:-1]
        if "${" in value:
            return value, "partially_resolved"
        return value, "resolved"
    return raw, "unresolved"


def _dedupe_keep_order(values: Iterable[str]) -> List[str]:
    seen: Set[str] = set()
    result: List[str] = []
    for value in values:
        value = re.sub(r"(?<!:)/{2,}", "/", value or "")
        if not value:
            continue
        if value in seen:
            continue
        seen.add(value)
        result.append(value)
    return result


def _top_level_split(text: str, delimiter: str) -> List[str]:
    parts: List[str] = []
    current: List[str] = []
    depth = 0
    quote: Optional[str] = None
    escape = False
    for char in text:
        if escape:
            current.append(char)
            escape = False
            continue
        if quote:
            current.append(char)
            if char == "\\":
                escape = True
            elif char == quote:
                quote = None
            continue
        if char in ("'", '"', "`"):
            quote = char
            current.append(char)
            continue
        if char in "([{":
            depth += 1
            current.append(char)
            continue
        if char in ")]}":
            depth = max(0, depth - 1)
            current.append(char)
            continue
        if char == delimiter and depth == 0:
            item = "".join(current).strip()
            if item:
                parts.append(item)
            current = []
            continue
        current.append(char)
    tail = "".join(current).strip()
    if tail:
        parts.append(tail)
    return parts


def _strip_wrapping_parentheses(expr: str) -> str:
    value = (expr or "").strip()
    while value.startswith("(") and value.endswith(")"):
        inner = value[1:-1].strip()
        if not inner:
            break
        depth = 0
        balanced = True
        quote: Optional[str] = None
        escape = False
        for index, char in enumerate(value):
            if escape:
                escape = False
                continue
            if quote:
                if char == "\\":
                    escape = True
                elif char == quote:
                    quote = None
                continue
            if char in ("'", '"', "`"):
                quote = char
                continue
            if char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
                if depth == 0 and index != len(value) - 1:
                    balanced = False
                    break
        if balanced:
            value = inner
            continue
        break
    return value


def _looks_like_concrete_url(value: str) -> bool:
    lowered = value.lower()
    if not value or "${" in value:
        return False
    return value.startswith("/") or lowered.startswith("http://") or lowered.startswith("https://")


def _candidate_score(value: str) -> int:
    lowered = value.lower()
    score = 0
    if not value:
        return -1000
    if "${" not in value:
        score += 100
    else:
        score += 15
    if value.startswith("/"):
        score += 70
    elif lowered.startswith("https://"):
        score += 60
    elif lowered.startswith("http://"):
        score += 45
    if "localhost" in lowered:
        score -= 35
    if ".json" in lowered:
        score -= 8
    if any(token in lowered for token in ("dev", "uat", "intdev", "test34", "test", "local")) and lowered.startswith(
        ("http://", "https://")
    ):
        score -= 12
    if IDENTIFIER_RE.fullmatch(value) or MEMBER_EXPR_RE.fullmatch(value):
        score -= 100
    return score


def _select_best_candidate(candidates: List[str], fallback: str) -> str:
    if not candidates:
        return fallback
    return max(candidates, key=_candidate_score)


def _join_resolved_parts(parts: List[List[str]], limit: int = 16) -> List[str]:
    results = [""]
    for options in parts:
        next_results: List[str] = []
        for prefix in results:
            for option in options[:limit]:
                next_results.append(prefix + option)
                if len(next_results) >= limit:
                    break
            if len(next_results) >= limit:
                break
        results = next_results[:limit]
        if not results:
            break
    return _dedupe_keep_order(results[:limit])


def _resolve_import_path(current_file: Path, import_spec: str) -> Optional[Path]:
    spec = (import_spec or "").strip()
    if not spec.startswith("."):
        return None
    base = (current_file.parent / spec).resolve()
    candidates = [base]
    if base.suffix:
        candidates.append(base.with_suffix(""))
    else:
        for suffix in JS_LIKE_SUFFIXES:
            candidates.append(base.with_suffix(suffix))
        for suffix in JS_LIKE_SUFFIXES:
            candidates.append(base / f"index{suffix}")
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return None


def _join_url(base: str, path: str) -> str:
    left = (base or "").strip()
    right = (path or "").strip()
    if not left:
        return right
    if not right:
        return left
    if right.startswith("http://") or right.startswith("https://"):
        return right
    return f"{left.rstrip('/')}/{right.lstrip('/')}"


def _record_object_literal(data: Dict[str, Any], object_name: str, object_expr: str) -> None:
    expr = (object_expr or "").strip()
    if not expr.startswith("{") or not expr.endswith("}"):
        return
    body = expr[1:-1]
    for item in _top_level_split(body, ","):
        if ":" not in item:
            continue
        key, rhs = item.split(":", 1)
        clean_key = _clean_key(key)
        if not clean_key:
            continue
        data["object_props"].setdefault(object_name, {}).setdefault(clean_key, []).append(rhs.strip())


def _extract_braced_block(text: str, start_brace_index: int) -> str:
    if start_brace_index < 0 or start_brace_index >= len(text) or text[start_brace_index] != "{":
        return ""
    depth = 0
    quote: Optional[str] = None
    escape = False
    for index in range(start_brace_index, len(text)):
        char = text[index]
        if escape:
            escape = False
            continue
        if quote:
            if char == "\\":
                escape = True
            elif char == quote:
                quote = None
            continue
        if char in ("'", '"', "`"):
            quote = char
            continue
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return text[start_brace_index + 1 : index]
    return ""


def _find_function_calls(text: str, func_name: str, max_span: int = 1600) -> List[Tuple[int, int, str]]:
    pattern = re.compile(rf"""(?<![\w$]){re.escape(func_name)}\s*\(""")
    calls: List[Tuple[int, int, str]] = []
    for match in pattern.finditer(text):
        start = match.end() - 1
        depth = 0
        quote: Optional[str] = None
        escape = False
        for index in range(start, min(len(text), start + max_span)):
            char = text[index]
            if escape:
                escape = False
                continue
            if quote:
                if char == "\\":
                    escape = True
                elif char == quote:
                    quote = None
                continue
            if char in ("'", '"', "`"):
                quote = char
                continue
            if char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
                if depth == 0:
                    calls.append((match.start(), index + 1, text[start + 1 : index]))
                    break
    return calls


class JSImportResolver:
    def __init__(self, source_dir: Path, source_files: List[Path]) -> None:
        self.source_dir = source_dir
        self.source_files = source_files
        self.file_data: Dict[Path, Dict[str, Any]] = {}
        for file_path in source_files:
            self.file_data[file_path] = self._parse_file(file_path)

    def get_axios_instance_configs(self, file_path: Path) -> Dict[str, str]:
        data = self.file_data.get(file_path) or {}
        return dict(data.get("axios_instances") or {})

    def resolve_wrapper(self, file_path: Path, identifier: str) -> Optional[Dict[str, Any]]:
        data = self.file_data.get(file_path) or {}
        local_wrapper = (data.get("wrappers") or {}).get(identifier)
        if local_wrapper:
            return dict(local_wrapper)
        imported = (data.get("imports") or {}).get(identifier)
        if not imported:
            return None
        target_file, export_name = imported
        target_data = self.file_data.get(target_file) or {}
        exported_local = (target_data.get("exports") or {}).get(export_name, export_name)
        wrapper = (target_data.get("wrappers") or {}).get(exported_local)
        if not wrapper:
            return None
        return dict(wrapper)

    def _parse_file(self, file_path: Path) -> Dict[str, Any]:
        try:
            text = file_path.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            text = ""
        data: Dict[str, Any] = {
            "imports": {},
            "locals": {},
            "object_props": {},
            "exports": {},
            "axios_instances": {},
            "wrappers": {},
        }

        for match in IMPORT_NAMED_RE.finditer(text):
            target = _resolve_import_path(file_path, match.group("spec") or "")
            if target is None:
                continue
            for item in _top_level_split(match.group("body") or "", ","):
                if not item:
                    continue
                local = item
                exported = item
                if " as " in item:
                    exported, local = [part.strip() for part in item.split(" as ", 1)]
                data["imports"][local.strip()] = (target, exported.strip())

        for match in IMPORT_NAMESPACE_RE.finditer(text):
            target = _resolve_import_path(file_path, match.group("spec") or "")
            if target is None:
                continue
            data["imports"][match.group("name")] = (target, "*")

        for match in IMPORT_DEFAULT_RE.finditer(text):
            if "{" in match.group(0):
                continue
            target = _resolve_import_path(file_path, match.group("spec") or "")
            if target is None:
                continue
            data["imports"][match.group("name")] = (target, "default")

        for match in VAR_DECL_RE.finditer(text):
            is_export = bool(match.group("export"))
            for declarator in _top_level_split(match.group("body") or "", ","):
                if "=" in declarator:
                    name, rhs = declarator.split("=", 1)
                    name = name.strip()
                    rhs = rhs.strip()
                    if name:
                        data["locals"].setdefault(name, []).append(rhs)
                        _record_object_literal(data, name, rhs)
                        if is_export:
                            data["exports"][name] = name
                else:
                    name = declarator.strip()
                    if name and is_export:
                        data["exports"][name] = name

        for match in AXIOS_CREATE_RE.finditer(text):
            name = match.group("name")
            config = (match.group("config") or "").strip()
            if name and config:
                data["axios_instances"][name] = config

        for match in AXIOS_WRAPPER_RE.finditer(text):
            name = (match.group("name") or "").strip()
            method = (match.group("method") or "").upper()
            params = [item.strip() for item in _top_level_split(match.group("params") or "", ",")]
            if not name or not method or not params:
                continue
            data["wrappers"][name] = {
                "name": name,
                "method": method,
                "params": params,
                "url_param": (match.group("url_arg") or "").strip(),
            }

        for match in ASSIGNMENT_RE.finditer(text):
            lhs = (match.group("lhs") or "").strip()
            rhs = (match.group("rhs") or "").strip()
            if not lhs or not rhs:
                continue
            if "." in lhs:
                object_name, prop_name = lhs.split(".", 1)
                data["object_props"].setdefault(object_name, {}).setdefault(prop_name, []).append(rhs)
            else:
                data["locals"].setdefault(lhs, []).append(rhs)
                _record_object_literal(data, lhs, rhs)

        for match in EXPORT_LIST_RE.finditer(text):
            for item in _top_level_split(match.group("body") or "", ","):
                if not item:
                    continue
                local = item
                exported = item
                if " as " in item:
                    local, exported = [part.strip() for part in item.split(" as ", 1)]
                data["exports"][exported.strip()] = local.strip()
        default_match = EXPORT_DEFAULT_RE.search(text)
        if default_match:
            default_value = (default_match.group("value") or "").strip()
            data["exports"]["default"] = "__default__"
            data["locals"].setdefault("__default__", []).append(default_value)
            _record_object_literal(data, "__default__", default_value)
        return data

    def _resolve_export(self, target_file: Path, export_name: str, depth: int, seen: Set[Tuple[str, str, str]]) -> List[str]:
        target_data = self.file_data.get(target_file) or {}
        local_name = (target_data.get("exports") or {}).get(export_name)
        if not local_name:
            return []
        if local_name in (target_data.get("locals") or {}):
            results: List[str] = []
            for rhs in target_data["locals"][local_name]:
                results.extend(self.resolve_expression(target_file, rhs, depth + 1, seen))
            return _dedupe_keep_order(results)
        return []

    def _resolve_member(self, file_path: Path, object_name: str, prop_name: str, depth: int, seen: Set[Tuple[str, str, str]]) -> List[str]:
        data = self.file_data.get(file_path) or {}
        results: List[str] = []
        for rhs in ((data.get("object_props") or {}).get(object_name) or {}).get(prop_name, []):
            results.extend(self.resolve_expression(file_path, rhs, depth + 1, seen))
        imported = (data.get("imports") or {}).get(object_name)
        if imported:
            target_file, export_name = imported
            target_data = self.file_data.get(target_file) or {}
            exported_local = (target_data.get("exports") or {}).get(export_name, export_name)
            for rhs in ((target_data.get("object_props") or {}).get(exported_local) or {}).get(prop_name, []):
                results.extend(self.resolve_expression(target_file, rhs, depth + 1, seen))
        return _dedupe_keep_order(results)

    def resolve_expression(
        self,
        file_path: Path,
        expr: str,
        depth: int = 0,
        seen: Optional[Set[Tuple[str, str, str]]] = None,
    ) -> List[str]:
        raw = _strip_wrapping_parentheses(expr)
        if not raw:
            return []
        if depth > 8:
            return []
        if seen is None:
            seen = set()
        cache_key = (str(file_path), raw, str(depth))
        if cache_key in seen:
            return []
        seen.add(cache_key)
        try:
            if raw[0] in ("'", '"') and raw[-1:] == raw[0]:
                return [raw[1:-1]]

            if raw.startswith("`") and raw.endswith("`"):
                content = raw[1:-1]
                parts: List[List[str]] = []
                last_index = 0
                for match in re.finditer(r"""\$\{(?P<expr>[^{}]+)\}""", content):
                    literal = content[last_index : match.start()]
                    if literal:
                        parts.append([literal])
                    placeholder_expr = (match.group("expr") or "").strip()
                    placeholder_values = self.resolve_expression(file_path, placeholder_expr, depth + 1, seen)
                    if not placeholder_values:
                        placeholder_values = [f"${{{placeholder_expr}}}"]
                    parts.append(placeholder_values)
                    last_index = match.end()
                tail = content[last_index:]
                if tail:
                    parts.append([tail])
                if not parts:
                    return [content]
                return _join_resolved_parts(parts)

            replace_match = REPLACE_CALL_RE.match(raw)
            if replace_match:
                base_values = self.resolve_expression(file_path, replace_match.group("base") or "", depth + 1, seen)
                old_literal, _ = _literal_value(replace_match.group("old") or "")
                replacement_values = self.resolve_expression(file_path, replace_match.group("new") or "", depth + 1, seen)
                if not replacement_values:
                    replacement_values = [f"${{{(replace_match.group('new') or '').strip()}}}"]
                values: List[str] = []
                for base_value in base_values:
                    for replacement in replacement_values:
                        values.append(base_value.replace(old_literal, replacement))
                return _dedupe_keep_order(values)

            concat_parts = _top_level_split(raw, "+")
            if len(concat_parts) > 1:
                resolved_parts: List[List[str]] = []
                for part in concat_parts:
                    part_values = self.resolve_expression(file_path, part, depth + 1, seen)
                    if not part_values:
                        part_values = [f"${{{part.strip()}}}"]
                    resolved_parts.append(part_values)
                return _join_resolved_parts(resolved_parts)

            member_match = MEMBER_EXPR_RE.fullmatch(raw)
            if member_match:
                return self._resolve_member(
                    file_path,
                    member_match.group("object"),
                    member_match.group("prop"),
                    depth,
                    seen,
                )

            if IDENTIFIER_RE.fullmatch(raw):
                data = self.file_data.get(file_path) or {}
                results: List[str] = []
                for rhs in (data.get("locals") or {}).get(raw, []):
                    results.extend(self.resolve_expression(file_path, rhs, depth + 1, seen))
                imported = (data.get("imports") or {}).get(raw)
                if imported:
                    target_file, export_name = imported
                    results.extend(self._resolve_export(target_file, export_name, depth, seen))
                return _dedupe_keep_order(results)

            if CHAINED_MEMBER_EXPR_RE.fullmatch(raw):
                return [raw]

            if _looks_like_concrete_url(raw):
                return [raw]
            return []
        finally:
            seen.discard(cache_key)


def _resolve_value(file_path: Path, expr: str, resolver: Optional[JSImportResolver]) -> Tuple[str, str, List[str], str]:
    raw_expr = (expr or "").strip()
    literal_value, literal_confidence = _literal_value(raw_expr)
    raw_value = literal_value or raw_expr
    candidates = _dedupe_keep_order(resolver.resolve_expression(file_path, raw_expr) if resolver else [])
    if candidates:
        best = _select_best_candidate(candidates, raw_value)
        if "${" not in best and best != raw_expr:
            return best, "resolved", candidates, raw_value
        if best != raw_expr:
            return best, "partially_resolved", candidates, raw_value
    return raw_value, literal_confidence, [], raw_value


def _extract_method_from_config(config: str) -> str:
    match = re.search(r"""method\s*:\s*['"](?P<method>[A-Za-z]+)['"]""", config or "", re.IGNORECASE)
    if not match:
        return "GET"
    method = match.group("method").upper()
    return method if method in HTTP_METHODS else "GET"


def _extract_headers(config_text: str) -> List[str]:
    lowered = (config_text or "").lower()
    return [keyword for keyword in AUTH_SIGNAL_KEYWORDS if keyword in lowered]


def _extract_header_names(config_text: str) -> List[str]:
    names: List[str] = []
    for match in HEADER_ASSIGN_RE.finditer(config_text or ""):
        name = (match.group("bracket") or match.group("dot") or "").strip()
        if not name:
            continue
        normalized = name.lower()
        if normalized not in names:
            names.append(normalized)
    return names


def _extract_body_signals(config_text: str) -> List[str]:
    signals: List[str] = []
    lowered = (config_text or "").lower()
    if "formdata" in lowered:
        signals.append("FormData")
    if "urlsearchparams" in lowered:
        signals.append("URLSearchParams")
    if re.search(r"""\bbody\s*:""", config_text or ""):
        signals.append("body")
    if re.search(r"""\bdata\s*:""", config_text or ""):
        signals.append("data")
    return signals


def _extract_query_param_names(url_value: str) -> List[str]:
    params: List[str] = []
    if not url_value:
        return params
    try:
        parsed = urlparse(url_value)
    except Exception:
        return params
    query = parsed.query or ""
    if not query:
        return params
    for item in query.split("&"):
        if not item:
            continue
        name = item.split("=", 1)[0].strip()
        if name and name not in params:
            params.append(name)
    return params


def _clean_key(raw: str) -> str:
    key = (raw or "").strip()
    if not key:
        return ""
    if (key[0] in ("'", '"') and key[-1:] == key[0]) and len(key) >= 2:
        return key[1:-1]
    return key


def _extract_object_fields(text: str) -> tuple[List[str], Dict[str, str]]:
    fields: List[str] = []
    sources: Dict[str, str] = {}
    if not text:
        return fields, sources
    for match in KEY_VALUE_RE.finditer(text):
        key = _clean_key(match.group("key"))
        if not key:
            continue
        if key not in fields:
            fields.append(key)
        value = (match.group("value") or "").strip()
        if not value:
            sources[key] = "unknown"
        elif value[0] in ("'", '"', "`") or re.match(r"^\d+(?:\.\d+)?$", value):
            sources[key] = "literal"
        else:
            sources[key] = "dynamic"
    return fields, sources


def _extract_axios_params(config_text: str) -> tuple[List[str], Dict[str, str]]:
    match = re.search(r"""params\s*:\s*(?P<obj>\{[\s\S]{0,800}?\})""", config_text or "", re.MULTILINE)
    if not match:
        return [], {}
    return _extract_object_fields(match.group("obj") or "")


def _extract_body_fields(config_text: str) -> tuple[List[str], Dict[str, str]]:
    if not config_text:
        return [], {}
    match = re.search(r"""data\s*:\s*(?P<obj>\{[\s\S]{0,1200}?\})""", config_text, re.MULTILINE)
    if match:
        return _extract_object_fields(match.group("obj") or "")
    match = re.search(r"""body\s*:\s*(?P<value>[\s\S]{0,1200}?)(?:,|\n|\})""", config_text, re.MULTILINE)
    if match:
        value = match.group("value") or ""
        json_match = JSON_STRINGIFY_RE.search(value)
        if json_match:
            return _extract_object_fields(json_match.group("arg") or "")
        url_params_match = URLSEARCHPARAMS_NEW_RE.search(value)
        if url_params_match:
            return _extract_object_fields(url_params_match.group("arg") or "")
        keys = []
        sources: Dict[str, str] = {}
        for k in FORMDATA_APPEND_RE.findall(value):
            if k not in keys:
                keys.append(k)
                sources[k] = "dynamic"
        return keys, sources
    return [], {}


def _extract_response_field_signals(text: str) -> List[str]:
    signals: List[str] = []
    if not text:
        return signals
    for match in RESPONSE_FIELD_RE.finditer(text):
        field = str(match.group("field") or "").strip()
        if not field:
            continue
        lowered = field.lower()
        if lowered in {"then", "catch", "finally", "json"}:
            continue
        if field not in signals:
            signals.append(field)
        if len(signals) >= 12:
            break
    return signals


def _derive_test_hints(entry: Dict[str, Any]) -> Dict[str, Any]:
    method = str(entry.get("method") or "GET").upper()
    url = str(entry.get("url") or "")
    path = str(entry.get("path") or "")
    auth_signals = [str(x).lower() for x in (entry.get("auth_signals") or [])]
    query_params = [str(x).lower() for x in (entry.get("query_params") or [])]
    body_fields = [str(x).lower() for x in (entry.get("body_fields") or [])]

    has_auth = any(signal in auth_signals for signal in ("authorization", "bearer", "token", "cookie", "x-api-key", "apikey"))
    identity_fields = {"id", "uid", "user", "userid", "user_id", "account", "accountid", "account_id", "owner", "tenant", "org", "orgid", "org_id"}
    permission_fields = {"role", "roles", "permission", "permissions", "scope", "scopes", "isadmin", "admin"}
    admin_path_tokens = ("admin", "manage", "internal", "debug", "ops", "console")

    field_hits = sorted(set(query_params + body_fields))
    has_identity = any(name in identity_fields or name.endswith("_id") for name in field_hits)
    has_permission = any(name in permission_fields for name in field_hits)
    path_lower = (path or url).lower()
    is_adminish = any(token in path_lower for token in admin_path_tokens)

    hints: Dict[str, Any] = {}
    hints["unauth_probe"] = {
        "recommended": bool(has_auth),
        "reasons": ["前端请求存在鉴权信号"] if has_auth else [],
    }
    hints["idor_probe"] = {
        "recommended": bool(has_identity),
        "reasons": ["请求参数存在身份/资源标识字段"] if has_identity else [],
    }
    hints["privilege_probe"] = {
        "recommended": bool(has_permission or is_adminish),
        "reasons": (
            (["请求参数存在权限相关字段"] if has_permission else [])
            + (["URL/Path 存在管理/内部特征"] if is_adminish else [])
        ),
    }
    hints["param_tamper_probe"] = {
        "recommended": bool(field_hits) and method in {"POST", "PUT", "PATCH", "DELETE"},
        "reasons": ["存在可枚举的请求字段"] if field_hits else [],
    }
    return hints


def _base_url(value: str) -> str:
    parsed = urlparse(value)
    if parsed.scheme and parsed.netloc:
        return f"{parsed.scheme}://{parsed.netloc}"
    return ""


def _extract_base_url_from_config(
    file_path: Path, config_text: str, resolver: Optional[JSImportResolver]
) -> Tuple[str, str, List[str]]:
    match = re.search(r"""baseURL\s*:\s*(?P<url>['"`][\s\S]{0,300}?['"`]|[A-Za-z0-9_.$]+)""", config_text or "")
    if not match:
        return "", "unresolved", []
    value, confidence, candidates, _ = _resolve_value(file_path, (match.group("url") or "").strip(), resolver)
    return value, confidence, candidates


def _apply_base_url(url_value: str, url_candidates: List[str], base_candidates: List[str]) -> Tuple[str, List[str], str]:
    if not base_candidates:
        return url_value, url_candidates, ""
    if _base_url(url_value):
        return url_value, url_candidates, _base_url(url_value)
    combined = _dedupe_keep_order(
        [_join_url(base, candidate) for base in base_candidates for candidate in (url_candidates or [url_value])]
    )
    best = _select_best_candidate(combined, url_value)
    return best, combined, _base_url(best)


def _collect_interceptor_rules(source_files: List[Path], resolver: Optional[JSImportResolver]) -> List[Dict[str, Any]]:
    rules: List[Dict[str, Any]] = []
    for file_path in source_files:
        try:
            text = file_path.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            continue
        if "interceptors.request.use" not in text or "config.url.includes" not in text:
            continue
        for match in INTERCEPTOR_IF_START_RE.finditer(text):
            needle_expr = (match.group("needle") or "").strip()
            needle_value, _, needle_candidates, raw_value = _resolve_value(file_path, needle_expr, resolver)
            body = _extract_braced_block(text, match.end() - 1)
            header_names = _extract_header_names(body)
            auth_signals = _extract_headers(" ".join(header_names) + " " + body)
            if not header_names and not auth_signals:
                continue
            rules.append(
                {
                    "match_substrings": _dedupe_keep_order(needle_candidates + [needle_value, raw_value]),
                    "header_names": header_names,
                    "auth_signals": auth_signals,
                    "source_file": file_path.name,
                }
            )
    return rules


def _apply_interceptor_rules(entry: Dict[str, Any], rules: List[Dict[str, Any]]) -> None:
    haystacks = " ".join(
        _dedupe_keep_order(
            [str(entry.get("url") or ""), str(entry.get("path") or "")]
            + [str(x) for x in (entry.get("url_candidates") or [])]
            + [str(x) for x in (entry.get("path_candidates") or [])]
        )
    )
    headers = set(entry.get("header_names") or [])
    auth_signals = set(entry.get("auth_signals") or [])
    for rule in rules:
        substrings = [str(x) for x in (rule.get("match_substrings") or []) if x]
        if not any(token in haystacks for token in substrings):
            continue
        headers.update(rule.get("header_names") or [])
        auth_signals.update(rule.get("auth_signals") or [])
    entry["header_names"] = sorted(headers)
    entry["auth_signals"] = sorted(auth_signals)


def _entry(
    *,
    source_dir: Path,
    file_path: Path,
    line_no: int,
    method: str,
    raw_url_expr: str,
    url_expr: str,
    confidence: str,
    source_kind: str,
    config_text: str = "",
    response_window: str = "",
    url_candidates: Optional[List[str]] = None,
) -> Dict[str, Any]:
    rel = file_path.relative_to(source_dir).as_posix()
    normalized_url = url_expr.strip()
    query_params = _extract_query_param_names(normalized_url)
    config_query_fields, config_query_sources = _extract_axios_params(config_text)
    for field in config_query_fields:
        if field not in query_params:
            query_params.append(field)
    body_fields, body_sources = _extract_body_fields(config_text)
    param_sources = {**config_query_sources, **body_sources}
    try:
        parsed = urlparse(normalized_url)
        path = parsed.path or ""
    except Exception:
        path = ""
    candidate_paths = _dedupe_keep_order([urlparse(item).path or item for item in (url_candidates or []) if item])
    candidate_base_urls = _dedupe_keep_order([_base_url(item) for item in (url_candidates or []) if _base_url(item)])
    return {
        "method": method,
        "raw_url": raw_url_expr.strip(),
        "url": normalized_url,
        "url_candidates": url_candidates or [],
        "base_url": _base_url(normalized_url),
        "base_url_candidates": candidate_base_urls,
        "path": path,
        "path_candidates": candidate_paths,
        "resolution": confidence,
        "source_kind": source_kind,
        "source_file": rel,
        "line": line_no,
        "header_names": _extract_header_names(config_text),
        "auth_signals": _extract_headers(config_text),
        "body_signals": _extract_body_signals(config_text),
        "query_params": query_params,
        "body_fields": body_fields,
        "param_sources": param_sources,
        "response_field_signals": _extract_response_field_signals(response_window or config_text),
        "test_hints": {},
    }


def _line_no(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _scan_fetch(source_dir: Path, file_path: Path, text: str, resolver: Optional[JSImportResolver]) -> List[Dict[str, Any]]:
    entries = []
    for match in FETCH_RE.finditer(text):
        raw_url_expr = match.group("url").strip()
        url_value, confidence, url_candidates, _ = _resolve_value(file_path, raw_url_expr, resolver)
        options = match.group("options") or ""
        method = _extract_method_from_config(options)
        window = text[match.start() : match.start() + 1200]
        entries.append(
            _entry(
                source_dir=source_dir,
                file_path=file_path,
                line_no=_line_no(text, match.start()),
                method=method,
                raw_url_expr=raw_url_expr,
                url_expr=url_value or raw_url_expr,
                confidence=confidence,
                source_kind="fetch",
                config_text=options,
                response_window=window,
                url_candidates=url_candidates,
            )
        )
    return entries


def _scan_axios_method(
    source_dir: Path, file_path: Path, text: str, resolver: Optional[JSImportResolver]
) -> List[Dict[str, Any]]:
    entries = []
    for match in AXIOS_METHOD_RE.finditer(text):
        raw_url_expr = match.group("url").strip()
        url_value, confidence, url_candidates, _ = _resolve_value(file_path, raw_url_expr, resolver)
        method = match.group("method").upper()
        rest = match.group("rest") or ""
        window = text[match.start() : match.start() + 1200]
        entries.append(
            _entry(
                source_dir=source_dir,
                file_path=file_path,
                line_no=_line_no(text, match.start()),
                method=method,
                raw_url_expr=raw_url_expr,
                url_expr=url_value or raw_url_expr,
                confidence=confidence,
                source_kind="axios_method",
                config_text=rest,
                response_window=window,
                url_candidates=url_candidates,
            )
        )
    return entries


def _scan_axios_instance_methods(
    source_dir: Path, file_path: Path, text: str, resolver: Optional[JSImportResolver]
) -> List[Dict[str, Any]]:
    entries: List[Dict[str, Any]] = []
    instance_configs = resolver.get_axios_instance_configs(file_path) if resolver else {}
    for instance_name, config_text in instance_configs.items():
        pattern = re.compile(AXIOS_INSTANCE_CALL_TEMPLATE.format(name=re.escape(instance_name)), re.MULTILINE)
        base_url_value, _, base_url_candidates = _extract_base_url_from_config(file_path, config_text, resolver)
        merged_base_candidates = _dedupe_keep_order(([base_url_value] if base_url_value else []) + base_url_candidates)
        for match in pattern.finditer(text):
            raw_url_expr = match.group("url").strip()
            url_value, confidence, url_candidates, _ = _resolve_value(file_path, raw_url_expr, resolver)
            method = match.group("method").upper()
            rest = match.group("rest") or ""
            combined_url, combined_candidates, combined_base_url = _apply_base_url(
                url_value or raw_url_expr,
                url_candidates or [url_value or raw_url_expr],
                merged_base_candidates,
            )
            window = text[match.start() : match.start() + 1200]
            entry = _entry(
                source_dir=source_dir,
                file_path=file_path,
                line_no=_line_no(text, match.start()),
                method=method,
                raw_url_expr=raw_url_expr,
                url_expr=combined_url,
                confidence=confidence,
                source_kind="axios_instance",
                config_text=f"{config_text}\n{rest}",
                response_window=window,
                url_candidates=combined_candidates,
            )
            if combined_base_url:
                entry["base_url"] = combined_base_url
            entry["base_url_candidates"] = _dedupe_keep_order(
                entry.get("base_url_candidates", []) + [_base_url(item) for item in combined_candidates if _base_url(item)]
            )
            entries.append(entry)
    return entries


def _scan_wrapper_calls(
    source_dir: Path, file_path: Path, text: str, resolver: Optional[JSImportResolver]
) -> List[Dict[str, Any]]:
    if resolver is None:
        return []
    identifiers: Set[str] = set()
    file_data = resolver.file_data.get(file_path) or {}
    identifiers.update((file_data.get("wrappers") or {}).keys())
    identifiers.update((file_data.get("imports") or {}).keys())
    entries: List[Dict[str, Any]] = []
    for identifier in sorted(identifiers):
        wrapper = resolver.resolve_wrapper(file_path, identifier)
        if not wrapper:
            continue
        method = str(wrapper.get("method") or "").upper()
        if method not in HTTP_METHODS:
            continue
        params = list(wrapper.get("params") or [])
        url_param = str(wrapper.get("url_param") or (params[0] if params else ""))
        for start, _, arg_text in _find_function_calls(text, identifier):
            args = _top_level_split(arg_text, ",")
            if not args:
                continue
            arg_map: Dict[str, str] = {}
            for idx, param in enumerate(params):
                param_name = (param.split("=", 1)[0] or "").strip()
                if not param_name:
                    continue
                if idx < len(args):
                    arg_map[param_name] = args[idx].strip()
            raw_url_expr = (arg_map.get(url_param) or args[0]).strip()
            url_value, confidence, url_candidates, _ = _resolve_value(file_path, raw_url_expr, resolver)
            config_parts: List[str] = []
            if method in {"GET", "DELETE", "HEAD", "OPTIONS"}:
                if len(args) >= 2:
                    config_parts.append(args[1].strip())
            else:
                if len(args) >= 2:
                    config_parts.append(f"data: {args[1].strip()}")
                if len(args) >= 3:
                    third_arg = args[2].strip()
                    if third_arg.startswith("{") and third_arg.endswith("}"):
                        config_parts.append(f"headers: {third_arg}")
                    else:
                        config_parts.append(f"headers: {third_arg}")
            config_text = "\n".join(config_parts)
            window = text[start : min(len(text), start + 1200)]
            entries.append(
                _entry(
                    source_dir=source_dir,
                    file_path=file_path,
                    line_no=_line_no(text, start),
                    method=method,
                    raw_url_expr=raw_url_expr,
                    url_expr=url_value or raw_url_expr,
                    confidence=confidence,
                    source_kind="wrapper_call",
                    config_text=config_text,
                    response_window=window,
                    url_candidates=url_candidates,
                )
            )
    return entries


def _scan_axios_instance_base_url_hints(
    source_dir: Path, file_path: Path, resolver: Optional[JSImportResolver]
) -> List[Dict[str, Any]]:
    hints: List[Dict[str, Any]] = []
    rel = file_path.relative_to(source_dir).as_posix()
    instance_configs = resolver.get_axios_instance_configs(file_path) if resolver else {}
    for instance_name, config_text in instance_configs.items():
        base_url_value, confidence, base_url_candidates = _extract_base_url_from_config(file_path, config_text, resolver)
        if not (base_url_value or base_url_candidates):
            continue
        hints.append(
            {
                "raw_base_url": instance_name,
                "base_url": base_url_value,
                "base_url_candidates": base_url_candidates,
                "resolution": confidence,
                "source_file": rel,
                "line": 1,
            }
        )
    return hints


def _scan_axios_config(
    source_dir: Path, file_path: Path, text: str, resolver: Optional[JSImportResolver]
) -> List[Dict[str, Any]]:
    entries = []
    for match in AXIOS_CONFIG_RE.finditer(text):
        config = match.group("config") or ""
        url_match = re.search(r"""url\s*:\s*(?P<url>['"`][\s\S]{0,300}?['"`]|[A-Za-z0-9_.$]+)""", config or "")
        if not url_match:
            continue
        raw_url_expr = url_match.group("url").strip()
        url_value, confidence, url_candidates, _ = _resolve_value(file_path, raw_url_expr, resolver)
        if not url_value:
            continue
        method = _extract_method_from_config(config)
        window = text[match.start() : match.start() + 1200]
        entries.append(
            _entry(
                source_dir=source_dir,
                file_path=file_path,
                line_no=_line_no(text, match.start()),
                method=method,
                raw_url_expr=raw_url_expr,
                url_expr=url_value,
                confidence=confidence,
                source_kind="axios_config",
                config_text=config,
                response_window=window,
                url_candidates=url_candidates,
            )
        )
    return entries


def _scan_xhr(source_dir: Path, file_path: Path, text: str, resolver: Optional[JSImportResolver]) -> List[Dict[str, Any]]:
    entries = []
    for match in XHR_OPEN_RE.finditer(text):
        raw_url_expr = match.group("url").strip()
        url_value, confidence, url_candidates, _ = _resolve_value(file_path, raw_url_expr, resolver)
        window = text[match.start() : match.start() + 1200]
        entries.append(
            _entry(
                source_dir=source_dir,
                file_path=file_path,
                line_no=_line_no(text, match.start()),
                method=match.group("method").upper(),
                raw_url_expr=raw_url_expr,
                url_expr=url_value or raw_url_expr,
                confidence=confidence,
                source_kind="xhr_open",
                config_text="",
                response_window=window,
                url_candidates=url_candidates,
            )
        )
    return entries


def _nearest_form_method(method_hits: List[tuple[int, str, str]], target: str, line_no: int) -> str:
    candidates = [
        (abs(hit_line - line_no), method)
        for hit_line, hit_target, method in method_hits
        if hit_target == target
    ]
    if not candidates:
        return "UNKNOWN"
    distance, method = min(candidates, key=lambda item: item[0])
    return method if distance <= 30 else "UNKNOWN"


def _scan_form_actions(
    source_dir: Path, file_path: Path, text: str, resolver: Optional[JSImportResolver]
) -> List[Dict[str, Any]]:
    method_hits: List[tuple[int, str, str]] = []
    for match in FORM_METHOD_RE.finditer(text):
        method = match.group("method").upper()
        if method in HTTP_METHODS:
            method_hits.append((_line_no(text, match.start()), match.group("target"), method))

    entries = []
    for match in FORM_ACTION_RE.finditer(text):
        raw_url_expr = match.group("url").strip()
        url_value, confidence, url_candidates, _ = _resolve_value(file_path, raw_url_expr, resolver)
        line_no = _line_no(text, match.start())
        method = _nearest_form_method(method_hits, match.group("target"), line_no)
        window = text[match.start() : match.start() + 1200]
        entries.append(
            _entry(
                source_dir=source_dir,
                file_path=file_path,
                line_no=line_no,
                method=method,
                raw_url_expr=raw_url_expr,
                url_expr=url_value or raw_url_expr,
                confidence=confidence,
                source_kind="form_action",
                config_text="",
                response_window=window,
                url_candidates=url_candidates,
            )
        )
    return entries


def _scan_base_url_hints(
    source_dir: Path, file_path: Path, text: str, resolver: Optional[JSImportResolver]
) -> List[Dict[str, Any]]:
    hints = []
    rel = file_path.relative_to(source_dir).as_posix()
    for match in BASE_URL_RE.finditer(text):
        raw_url_expr = match.group("url").strip()
        url_value, confidence, url_candidates, raw_value = _resolve_value(file_path, raw_url_expr, resolver)
        line_no = _line_no(text, match.start())
        hints.append(
            {
                "raw_base_url": raw_value,
                "base_url": url_value or raw_url_expr,
                "base_url_candidates": url_candidates,
                "resolution": confidence,
                "source_file": rel,
                "line": line_no,
            }
        )
    return hints


def scan_api_inventory(source_dir: Path) -> Dict[str, Any]:
    entries: List[Dict[str, Any]] = []
    base_url_hints: List[Dict[str, Any]] = []
    started = time.monotonic()
    source_files = list(_iter_source_files(source_dir, max_seconds=12.0))
    resolver = JSImportResolver(source_dir, source_files)
    interceptor_rules = _collect_interceptor_rules(source_files, resolver)
    scanned_files = 0
    for file_path in source_files:
        if time.monotonic() - started > API_INVENTORY_MAX_SECONDS:
            break
        scanned_files += 1
        try:
            text = file_path.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            continue
        entries.extend(_scan_fetch(source_dir, file_path, text, resolver))
        entries.extend(_scan_axios_method(source_dir, file_path, text, resolver))
        entries.extend(_scan_axios_instance_methods(source_dir, file_path, text, resolver))
        entries.extend(_scan_wrapper_calls(source_dir, file_path, text, resolver))
        entries.extend(_scan_axios_config(source_dir, file_path, text, resolver))
        entries.extend(_scan_xhr(source_dir, file_path, text, resolver))
        entries.extend(_scan_form_actions(source_dir, file_path, text, resolver))
        base_url_hints.extend(_scan_base_url_hints(source_dir, file_path, text, resolver))
        base_url_hints.extend(_scan_axios_instance_base_url_hints(source_dir, file_path, resolver))

    for entry in entries:
        _apply_interceptor_rules(entry, interceptor_rules)

    deduped: Dict[tuple[str, str], Dict[str, Any]] = {}
    for entry in entries:
        key = (entry["method"], entry["url"])
        current = deduped.get(key)
        if current is None:
            deduped[key] = {
                **entry,
                "source_files": [f"{entry['source_file']}:{entry['line']}"],
                "source_kinds": [entry.get("source_kind", "")],
            }
            deduped[key].pop("source_file", None)
            deduped[key].pop("line", None)
            deduped[key].pop("source_kind", None)
            continue
        source_ref = f"{entry['source_file']}:{entry['line']}"
        if source_ref not in current["source_files"]:
            current["source_files"].append(source_ref)
        kind = entry.get("source_kind", "")
        if kind and kind not in current.get("source_kinds", []):
            current["source_kinds"].append(kind)
        current["auth_signals"] = sorted(set(current["auth_signals"]) | set(entry["auth_signals"]))
        current["header_names"] = sorted(set(current.get("header_names") or []) | set(entry.get("header_names") or []))
        current["body_signals"] = sorted(set(current["body_signals"]) | set(entry["body_signals"]))
        current["query_params"] = sorted(set(current.get("query_params") or []) | set(entry.get("query_params") or []))
        current["body_fields"] = sorted(set(current.get("body_fields") or []) | set(entry.get("body_fields") or []))
        current["url_candidates"] = _dedupe_keep_order((current.get("url_candidates") or []) + (entry.get("url_candidates") or []))
        current["path_candidates"] = _dedupe_keep_order(
            (current.get("path_candidates") or []) + (entry.get("path_candidates") or [])
        )
        current["base_url_candidates"] = _dedupe_keep_order(
            (current.get("base_url_candidates") or []) + (entry.get("base_url_candidates") or [])
        )
        merged_sources = dict(current.get("param_sources") or {})
        for name, kind in (entry.get("param_sources") or {}).items():
            if name not in merged_sources:
                merged_sources[name] = kind
            elif merged_sources[name] == "unknown" and kind != "unknown":
                merged_sources[name] = kind
        current["param_sources"] = merged_sources
        current["response_field_signals"] = sorted(
            set(current.get("response_field_signals") or []) | set(entry.get("response_field_signals") or [])
        )
        if current["resolution"] == "unresolved" and entry["resolution"] != "unresolved":
            current["resolution"] = entry["resolution"]
        if _candidate_score(entry["url"]) > _candidate_score(current["url"]):
            current["url"] = entry["url"]
            current["path"] = entry["path"]
            current["base_url"] = entry["base_url"]
            current["raw_url"] = entry.get("raw_url", current.get("raw_url", ""))
            current["resolution"] = entry["resolution"]

    for item in deduped.values():
        item["test_hints"] = _derive_test_hints(item)
    inventory = sorted(deduped.values(), key=lambda item: (item["method"], item["url"]))
    deduped_hints: Dict[tuple[str, str], Dict[str, Any]] = {}
    for hint in base_url_hints:
        key = (hint["base_url"], hint["resolution"])
        current = deduped_hints.get(key)
        source_ref = f"{hint['source_file']}:{hint['line']}"
        if current is None:
            deduped_hints[key] = {
                "raw_base_url": hint.get("raw_base_url", ""),
                "base_url": hint["base_url"],
                "base_url_candidates": hint.get("base_url_candidates") or [],
                "resolution": hint["resolution"],
                "source_files": [source_ref],
            }
            continue
        if source_ref not in current["source_files"]:
            current["source_files"].append(source_ref)
        current["base_url_candidates"] = _dedupe_keep_order(
            (current.get("base_url_candidates") or []) + (hint.get("base_url_candidates") or [])
        )
    return {
        "scanned_files": scanned_files,
        "endpoint_count": len(inventory),
        "base_url_hint_count": len(deduped_hints),
        "base_url_hints": sorted(
            deduped_hints.values(),
            key=lambda item: (item["base_url"], item["resolution"]),
        ),
        "entries": inventory,
    }


def write_api_inventory(output_json: Path, output_md: Path, inventory: Dict[str, Any]) -> None:
    output_json.write_text(json.dumps(inventory, ensure_ascii=False, indent=2), encoding="utf-8")

    lines = [
        "# API Inventory",
        "",
        f"- 扫描文件数: {inventory.get('scanned_files', 0)}",
        f"- 去重后接口数: {inventory.get('endpoint_count', 0)}",
        f"- baseURL 线索数: {inventory.get('base_url_hint_count', 0)}",
        "- 说明: 该文档仅表示前端源码中观察到的调用模式，不等同于完整服务端契约，也不等同于已验证漏洞。",
        "",
    ]
    entries = inventory.get("entries") or []
    base_url_hints = inventory.get("base_url_hints") or []
    if base_url_hints:
        lines.extend(
            [
                "## Base URL 线索",
                "",
                "| Base URL | Resolution | Candidates | Sources |",
                "| -------- | ---------- | ---------- | ------- |",
            ]
        )
        for hint in base_url_hints:
            lines.append(
                "| {base_url} | {resolution} | {candidates} | {sources} |".format(
                    base_url=hint.get("base_url", ""),
                    resolution=hint.get("resolution", ""),
                    candidates="<br>".join(hint.get("base_url_candidates") or []) or "-",
                    sources="<br>".join(hint.get("source_files") or []) or "-",
                )
            )
        lines.append("")
    if not entries:
        lines.extend(["## 结果", "", "- 未提取到可识别的 API 调用。", ""])
    else:
        lines.extend(
            [
                "## 接口清单",
                "",
                "| Method | URL | Resolution | URL Candidates | Headers | Source Kinds | Auth Signals | Query Params | Body Fields | Sources |",
                "| ------ | --- | ---------- | -------------- | ------- | ----------- | ------------ | ---------- | ----------- | ------- |",
            ]
        )
        for entry in entries:
            lines.append(
                "| {method} | {url} | {resolution} | {candidates} | {headers} | {kinds} | {auth} | {query} | {body_fields} | {sources} |".format(
                    method=entry.get("method", ""),
                    url=entry.get("url", ""),
                    resolution=entry.get("resolution", ""),
                    candidates="<br>".join(entry.get("url_candidates") or []) or "-",
                    headers=", ".join(entry.get("header_names") or []) or "-",
                    kinds=", ".join(entry.get("source_kinds") or []) or "-",
                    auth=", ".join(entry.get("auth_signals") or []) or "-",
                    query=", ".join(entry.get("query_params") or []) or "-",
                    body_fields=", ".join(entry.get("body_fields") or []) or "-",
                    sources="<br>".join(entry.get("source_files") or []) or "-",
                )
            )
        lines.append("")
    output_md.write_text("\n".join(lines), encoding="utf-8")


def write_api_request_templates(output_json: Path, output_md: Path, inventory: Dict[str, Any]) -> Dict[str, Any]:
    entries = inventory.get("entries") or []
    templates: List[Dict[str, Any]] = []
    for entry in entries:
        method = str(entry.get("method") or "GET")
        url = str(entry.get("url") or "")
        resolution = str(entry.get("resolution") or "unresolved")
        headers: Dict[str, str] = {}
        auth_signals = [str(x) for x in (entry.get("auth_signals") or [])]
        if any(signal in auth_signals for signal in ("authorization", "bearer", "token")):
            headers["Authorization"] = "Bearer ${TOKEN}"
        if any(name in {"x-session-id", "session-id"} for name in (entry.get("header_names") or [])):
            headers["x-session-id"] = "${SESSION_ID}"
        if any(signal in auth_signals for signal in ("csrf",)):
            headers["X-CSRF-Token"] = "${CSRF_TOKEN}"
        if any(signal in auth_signals for signal in ("tenant",)):
            headers["X-Tenant"] = "${TENANT}"
        if any(signal in auth_signals for signal in ("x-api-key", "apikey", "api-key")):
            headers["X-API-Key"] = "${API_KEY}"

        query_params = [str(x) for x in (entry.get("query_params") or [])]
        body_fields = [str(x) for x in (entry.get("body_fields") or [])]
        query_template = {name: f"${{{name}}}" for name in query_params}
        body_template = {name: f"${{{name}}}" for name in body_fields}
        templates.append(
            {
                "method": method,
                "url": url,
                "base_url": entry.get("base_url", ""),
                "path": entry.get("path", ""),
                "resolution": resolution,
                "headers": headers,
                "query_params": query_params,
                "body_fields": body_fields,
                "header_names": entry.get("header_names") or [],
                "query": query_template,
                "json": body_template if method in {"POST", "PUT", "PATCH", "DELETE"} else {},
                "sources": entry.get("source_files") or [],
                "source_kinds": entry.get("source_kinds") or [],
                "test_hints": entry.get("test_hints") or {},
                "boundary": "client_observed",
            }
        )
    payload = {"template_count": len(templates), "templates": templates}
    output_json.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")

    lines = [
        "# API Request Templates",
        "",
        f"- 模板数: {payload.get('template_count', 0)}",
        "- 说明: 该输出是基于前端源码提取的请求模板，不等同于服务端真实契约；参数值为占位符，需要结合真实运行时上下文补齐。",
        "",
    ]
    if not templates:
        lines.extend(["## 结果", "", "- 未生成可用模板。", ""])
    else:
        lines.extend(
            [
                "## 模板清单",
                "",
                "| Method | URL | Resolution | Headers | Header Names | Query Params | Body Fields | Sources |",
                "| ------ | --- | ---------- | ------- | ------------ | ---------- | ----------- | ------- |",
            ]
        )
        for item in templates:
            lines.append(
                "| {method} | {url} | {resolution} | {headers} | {header_names} | {query} | {body} | {sources} |".format(
                    method=item.get("method", ""),
                    url=item.get("url", ""),
                    resolution=item.get("resolution", ""),
                    headers=", ".join(item.get("headers", {}).keys()) or "-",
                    header_names=", ".join(item.get("header_names") or []) or "-",
                    query=", ".join(item.get("query_params") or []) or "-",
                    body=", ".join(item.get("body_fields") or []) or "-",
                    sources="<br>".join(item.get("sources") or []) or "-",
                )
            )
        lines.append("")
    output_md.write_text("\n".join(lines), encoding="utf-8")
    return payload


def write_api_test_input(output_json: Path, inventory: Dict[str, Any], templates_payload: Dict[str, Any]) -> Dict[str, Any]:
    version = 1
    base_url_hints = inventory.get("base_url_hints") or []
    endpoints: List[Dict[str, Any]] = []
    templates_by_key: Dict[tuple[str, str], Dict[str, Any]] = {}
    for item in templates_payload.get("templates") or []:
        key = (str(item.get("method") or ""), str(item.get("url") or ""))
        templates_by_key[key] = item
    for entry in inventory.get("entries") or []:
        key = (str(entry.get("method") or ""), str(entry.get("url") or ""))
        template = templates_by_key.get(key) or {}
        endpoints.append(
            {
                "method": entry.get("method"),
                "url": entry.get("url"),
                "base_url": entry.get("base_url"),
                "path": entry.get("path"),
                "resolution": entry.get("resolution"),
                "auth_signals": entry.get("auth_signals") or [],
                "header_names": entry.get("header_names") or [],
                "query_params": entry.get("query_params") or [],
                "body_fields": entry.get("body_fields") or [],
                "param_sources": entry.get("param_sources") or {},
                "response_field_signals": entry.get("response_field_signals") or [],
                "sources": entry.get("source_files") or [],
                "source_kinds": entry.get("source_kinds") or [],
                "test_hints": entry.get("test_hints") or {},
                "request_template": {
                    "headers": template.get("headers") or {},
                    "query": template.get("query") or {},
                    "json": template.get("json") or {},
                },
                "boundary": "client_observed",
            }
        )
    payload = {"schema_version": version, "base_url_hints": base_url_hints, "endpoints": endpoints}
    output_json.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    return payload

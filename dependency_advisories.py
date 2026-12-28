"""依赖已知漏洞匹配。

当前实现仅匹配本地 advisory 数据文件，避免默认引入外部网络依赖。
支持两类输入：
1. 自定义格式：
   {
     "advisories": [
       {
         "advisory_id": "GHSA-xxxx",
         "package_name": "lodash",
         "affected_versions": ["<4.17.21"],
         "severity": "high",
         "source": "GHSA"
       }
     ]
   }
2. 精简 OSV 风格：
   {
     "id": "GHSA-xxxx",
     "affected": [{"package": {"name": "lodash"}, "ranges": [...]}]
   }
"""

from __future__ import annotations

import json
import re
import urllib.request
from pathlib import Path
from typing import Any, Dict, Iterable, List, Tuple


DEFAULT_ADVISORY_FILE = Path(__file__).parent / "spec" / "dependency_advisories.json"
OSV_QUERYBATCH_URL = "https://api.osv.dev/v1/querybatch"
_ADVISORY_BUNDLE_CACHE: Dict[Tuple[str, int, int], Dict[str, Any]] = {}


def _parse_version(value: str) -> Tuple[int, ...] | None:
    text = (value or "").strip()
    if not text:
        return None
    text = text.lstrip("=<>=vV")
    match = re.match(r"(\d+)(?:\.(\d+))?(?:\.(\d+))?", text)
    if not match:
        return None
    parts = [int(part) if part is not None else 0 for part in match.groups()]
    while parts and parts[-1] == 0:
        if len(parts) <= 1:
            break
        parts.pop()
    return tuple(parts)


def _cmp_versions(left: Tuple[int, ...], right: Tuple[int, ...]) -> int:
    max_len = max(len(left), len(right))
    padded_left = left + (0,) * (max_len - len(left))
    padded_right = right + (0,) * (max_len - len(right))
    if padded_left < padded_right:
        return -1
    if padded_left > padded_right:
        return 1
    return 0


def _match_constraint(version: str, constraint: str) -> bool:
    parsed_version = _parse_version(version)
    if parsed_version is None:
        return False
    raw = (constraint or "").strip()
    if not raw:
        return False
    for segment in [part.strip() for part in raw.split("||") if part.strip()]:
        if _match_range_segment(parsed_version, segment):
            return True
    return False


def _match_range_segment(parsed_version: Tuple[int, ...], segment: str) -> bool:
    raw = (segment or "").strip()
    if not raw or raw in {"*", "x", "X"}:
        return True
    hyphen = re.match(r"^(?P<a>[^-]+?)\s+-\s+(?P<b>.+)$", raw)
    if hyphen:
        a = hyphen.group("a").strip()
        b = hyphen.group("b").strip()
        return _match_single(parsed_version, f">={a}") and _match_single(parsed_version, f"<={b}")
    tokens = [t for t in re.split(r"[\s,]+", raw) if t]
    expanded: List[str] = []
    for token in tokens:
        expanded.extend(_expand_caret_tilde(token))
    return all(_match_single(parsed_version, token) for token in expanded)


def _expand_caret_tilde(token: str) -> List[str]:
    raw = (token or "").strip()
    if not raw:
        return []
    if raw.startswith("^"):
        base = raw[1:].strip()
        lower = _parse_version(base)
        if lower is None:
            return [raw]
        upper = _caret_upper_bound(lower)
        return [f">={base}", f"<{_format_version(upper)}"]
    if raw.startswith("~"):
        base = raw[1:].strip()
        lower = _parse_version(base)
        if lower is None:
            return [raw]
        upper = _tilde_upper_bound(lower)
        return [f">={base}", f"<{_format_version(upper)}"]
    return [raw]


def _format_version(value: Tuple[int, ...]) -> str:
    parts = list(value) + [0] * (3 - len(value))
    return ".".join(str(x) for x in parts[:3])


def _caret_upper_bound(version: Tuple[int, ...]) -> Tuple[int, ...]:
    parts = list(version) + [0] * (3 - len(version))
    major, minor, patch = parts[:3]
    if major != 0:
        return (major + 1, 0, 0)
    if minor != 0:
        return (0, minor + 1, 0)
    return (0, 0, patch + 1)


def _tilde_upper_bound(version: Tuple[int, ...]) -> Tuple[int, ...]:
    parts = list(version) + [0] * (3 - len(version))
    major, minor, _patch = parts[:3]
    return (major, minor + 1, 0)


def _match_single(parsed_version: Tuple[int, ...], token: str) -> bool:
    raw = (token or "").strip()
    if not raw:
        return True
    if raw in {"*", "x", "X"}:
        return True
    wildcard = re.match(r"^(?P<a>\d+)(?:\.(?P<b>\d+))?(?:\.(?P<c>x|X|\*))?$", raw)
    if wildcard and wildcard.group("c") is not None:
        major = int(wildcard.group("a"))
        minor = int(wildcard.group("b") or 0)
        current = parsed_version + (0,) * (3 - len(parsed_version))
        return current[0] == major and current[1] == minor
    wildcard2 = re.match(r"^(?P<a>\d+)\.(?P<b>x|X|\*)$", raw)
    if wildcard2:
        major = int(wildcard2.group("a"))
        current = parsed_version + (0,) * (3 - len(parsed_version))
        return current[0] == major

    for operator in ("<=", ">=", "<", ">", "="):
        if raw.startswith(operator):
            parsed_constraint = _parse_version(raw[len(operator) :].strip())
            if parsed_constraint is None:
                return False
            cmp_value = _cmp_versions(parsed_version, parsed_constraint)
            return {
                "<": cmp_value < 0,
                "<=": cmp_value <= 0,
                ">": cmp_value > 0,
                ">=": cmp_value >= 0,
                "=": cmp_value == 0,
            }[operator]
    parsed_constraint = _parse_version(raw)
    if parsed_constraint is None:
        return False
    return _cmp_versions(parsed_version, parsed_constraint) == 0


def _affected(version: str, constraints: Iterable[str]) -> bool:
    return any(_match_constraint(version, constraint) for constraint in constraints)


def _normalize_custom_advisory(item: Dict[str, Any]) -> Dict[str, Any] | None:
    package_name = str(item.get("package_name") or "").strip()
    if not package_name:
        return None
    affected_versions = [str(v).strip() for v in item.get("affected_versions") or [] if str(v).strip()]
    return {
        "advisory_id": str(item.get("advisory_id") or item.get("id") or "").strip() or "unknown",
        "package_name": package_name,
        "affected_versions": affected_versions,
        "severity": str(item.get("severity") or "unknown"),
        "summary": str(item.get("summary") or item.get("details") or ""),
        "conditions": str(item.get("conditions") or ""),
        "source": str(item.get("source") or "local"),
    }


def _normalize_ghsa_advisory(item: Dict[str, Any]) -> Dict[str, Any] | None:
    package = item.get("package") or {}
    package_name = str(package.get("name") or item.get("package_name") or "").strip()
    if not package_name:
        return None
    advisory_id = str(item.get("ghsaId") or item.get("advisory_id") or item.get("id") or "").strip() or "unknown"
    severity = str(item.get("severity") or "unknown").lower()
    summary = str(item.get("summary") or item.get("description") or item.get("details") or "")
    vulnerable_range = str(item.get("vulnerableVersionRange") or item.get("affected_versions") or "").strip()
    affected_versions = [vulnerable_range] if vulnerable_range else []
    conditions = str(item.get("conditions") or "")
    return {
        "advisory_id": advisory_id,
        "package_name": package_name,
        "affected_versions": affected_versions,
        "severity": severity,
        "summary": summary,
        "conditions": conditions,
        "source": str(item.get("source") or "ghsa_local"),
    }


def _normalize_osv_advisory(item: Dict[str, Any]) -> List[Dict[str, Any]]:
    advisories: List[Dict[str, Any]] = []
    advisory_id = str(item.get("id") or "unknown")
    severity = "unknown"
    database_specific = item.get("database_specific") or {}
    if isinstance(database_specific, dict):
        severity = str(database_specific.get("severity") or severity)
    summary = str(item.get("summary") or item.get("details") or "")
    for affected in item.get("affected") or []:
        if not isinstance(affected, dict):
            continue
        package = affected.get("package") or {}
        package_name = str((package or {}).get("name") or "").strip()
        if not package_name:
            continue
        constraints: List[str] = []
        for ranges in affected.get("ranges") or []:
            if not isinstance(ranges, dict):
                continue
            for event in ranges.get("events") or []:
                if not isinstance(event, dict):
                    continue
                if "introduced" in event:
                    constraints.append(f">={event['introduced']}")
                if "fixed" in event:
                    constraints.append(f"<{event['fixed']}")
                if "last_affected" in event:
                    constraints.append(f"<={event['last_affected']}")
        advisories.append(
            {
                "advisory_id": advisory_id,
                "package_name": package_name,
                "affected_versions": constraints,
                "severity": severity,
                "summary": summary,
                "source": "osv_local",
            }
        )
    return advisories


def load_advisories(advisory_file: Path | None = None) -> Dict[str, Any]:
    path = advisory_file or DEFAULT_ADVISORY_FILE
    if not path.is_file():
        return {"loaded": False, "path": str(path), "advisories": [], "reason": "advisory_file_not_found"}
    stat = path.stat()
    cache_key = (str(path.resolve()), int(stat.st_mtime_ns), int(stat.st_size))
    cached = _ADVISORY_BUNDLE_CACHE.get(cache_key)
    if cached is not None:
        return cached
    try:
        payload = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
    except Exception as exc:
        return {"loaded": False, "path": str(path), "advisories": [], "reason": f"invalid_json:{exc}"}

    normalized: List[Dict[str, Any]] = []
    advisories_by_package: Dict[str, List[Dict[str, Any]]] = {}
    unsupported_entries = 0
    if isinstance(payload, dict) and isinstance(payload.get("advisories_by_package"), dict):
        for package_name, items in (payload.get("advisories_by_package") or {}).items():
            if not isinstance(items, list):
                unsupported_entries += 1
                continue
            bucket: List[Dict[str, Any]] = []
            for item in items:
                if not isinstance(item, dict):
                    unsupported_entries += 1
                    continue
                entry = _normalize_custom_advisory(item)
                if entry:
                    bucket.append(entry)
                    normalized.append(entry)
                else:
                    unsupported_entries += 1
            if bucket:
                advisories_by_package[str(package_name)] = bucket
    elif isinstance(payload, dict) and isinstance(payload.get("advisories"), list):
        for item in payload["advisories"]:
            if not isinstance(item, dict):
                continue
            entry = _normalize_custom_advisory(item)
            if entry:
                normalized.append(entry)
            else:
                unsupported_entries += 1
    elif isinstance(payload, dict) and isinstance(payload.get("securityAdvisories"), dict):
        nodes = (payload.get("securityAdvisories") or {}).get("nodes") or []
        if isinstance(nodes, list):
            for item in nodes:
                if not isinstance(item, dict):
                    continue
                entry = _normalize_ghsa_advisory(item)
                if entry:
                    normalized.append(entry)
                else:
                    unsupported_entries += 1
    elif isinstance(payload, list):
        for item in payload:
            if not isinstance(item, dict):
                continue
            if "affected" in item:
                normalized.extend(_normalize_osv_advisory(item))
            else:
                entry = _normalize_custom_advisory(item) or _normalize_ghsa_advisory(item)
                if entry:
                    normalized.append(entry)
                else:
                    unsupported_entries += 1
    elif isinstance(payload, dict) and "affected" in payload:
        normalized.extend(_normalize_osv_advisory(payload))
    elif isinstance(payload, dict) and isinstance(payload.get("vulnerabilities"), list):
        for item in payload.get("vulnerabilities") or []:
            if not isinstance(item, dict):
                continue
            if "affected" in item:
                normalized.extend(_normalize_osv_advisory(item))
            else:
                unsupported_entries += 1

    if not advisories_by_package:
        for entry in normalized:
            package_name = str(entry.get("package_name") or "").strip()
            if not package_name:
                unsupported_entries += 1
                continue
            advisories_by_package.setdefault(package_name, []).append(entry)

    reason = ""
    if unsupported_entries and not normalized:
        reason = "unsupported_advisory_format_or_unmapped"
    bundle = {
        "loaded": True,
        "path": str(path),
        "advisories": normalized,
        "advisories_by_package": advisories_by_package,
        "package_count": len(advisories_by_package),
        "unsupported_entries": unsupported_entries,
        "reason": reason,
    }
    _ADVISORY_BUNDLE_CACHE.clear()
    _ADVISORY_BUNDLE_CACHE[cache_key] = bundle
    return bundle


def _osv_post_json(url: str, payload: Dict[str, Any], *, timeout: float = 12.0) -> Dict[str, Any]:
    data = json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(
        url=url,
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=timeout) as resp:
        content = resp.read().decode("utf-8", errors="ignore")
    return json.loads(content or "{}")


def match_osv_advisories(
    dependency_inventory: Dict[str, Any],
    *,
    ecosystem: str = "npm",
) -> Dict[str, Any]:
    deps = dependency_inventory.get("entries") or []
    queries = []
    index: List[tuple[str, str]] = []
    for dep in deps:
        name = str(dep.get("package_name") or "").strip()
        version = str(dep.get("package_version") or "").strip()
        if not name or not version:
            continue
        queries.append({"package": {"name": name, "ecosystem": ecosystem}, "version": version})
        index.append((name, version))
        if len(queries) >= 200:
            break
    if not queries:
        return {
            "source": "osv",
            "loaded": False,
            "reason": "no_versioned_dependencies",
            "query_count": 0,
            "match_count": 0,
            "matches": [],
        }
    try:
        response = _osv_post_json(OSV_QUERYBATCH_URL, {"queries": queries})
    except Exception as exc:
        return {
            "source": "osv",
            "loaded": False,
            "reason": f"request_failed:{exc}",
            "query_count": len(queries),
            "match_count": 0,
            "matches": [],
        }
    results = response.get("results") or []
    matches: List[Dict[str, Any]] = []
    for idx, result in enumerate(results):
        if idx >= len(index):
            break
        name, version = index[idx]
        vulns = (result or {}).get("vulns") or []
        for vuln in vulns:
            if not isinstance(vuln, dict):
                continue
            matches.append(
                {
                    "package_name": name,
                    "package_version": version,
                    "version_confidence": "high",
                    "advisory_id": str(vuln.get("id") or "unknown"),
                    "advisory_source": "osv",
                    "severity": "unknown",
                    "summary": str(vuln.get("summary") or vuln.get("details") or ""),
                    "affected_versions": [],
                    "match_confidence": "high",
                }
            )
    return {
        "source": "osv",
        "loaded": True,
        "reason": "",
        "query_count": len(queries),
        "match_count": len(matches),
        "matches": matches,
    }


def match_dependency_advisories(
    dependency_inventory: Dict[str, Any],
    advisory_file: Path | None = None,
) -> Dict[str, Any]:
    advisory_bundle = load_advisories(advisory_file)
    advisories = advisory_bundle.get("advisories") or []
    advisories_by_package = advisory_bundle.get("advisories_by_package") or {}
    matches: List[Dict[str, Any]] = []
    deps = dependency_inventory.get("entries") or []
    for dep in deps:
        package_name = str(dep.get("package_name") or "").strip()
        package_version = str(dep.get("package_version") or "").strip()
        if not package_name:
            continue
        package_advisories = advisories_by_package.get(package_name)
        if package_advisories is None:
            package_advisories = [
                advisory for advisory in advisories if package_name == str(advisory.get("package_name") or "").strip()
            ]
        for advisory in package_advisories:
            constraints = advisory.get("affected_versions") or []
            matched = False
            confidence = "low"
            if package_version and constraints:
                matched = _affected(package_version, constraints)
                confidence = "high" if matched else confidence
            elif not package_version and constraints:
                matched = True
                confidence = "low"
            else:
                matched = True
                confidence = "medium"
            if not matched:
                continue
            matches.append(
                {
                    "package_name": package_name,
                    "package_version": package_version,
                    "version_confidence": dep.get("version_confidence"),
                    "advisory_id": advisory.get("advisory_id"),
                    "advisory_source": advisory.get("source"),
                    "severity": advisory.get("severity"),
                    "summary": advisory.get("summary"),
                    "conditions": advisory.get("conditions") or "",
                    "affected_versions": advisory.get("affected_versions"),
                    "match_confidence": confidence,
                }
            )
    return {
        "advisory_source_loaded": bool(advisory_bundle.get("loaded")),
        "advisory_source_path": advisory_bundle.get("path"),
        "advisory_source_reason": advisory_bundle.get("reason"),
        "advisory_source_unsupported_entries": int(advisory_bundle.get("unsupported_entries") or 0),
        "advisory_count": len(advisories),
        "advisory_package_count": int(advisory_bundle.get("package_count") or 0),
        "match_count": len(matches),
        "matches": matches,
    }


def write_dependency_advisory_matches(output_json: Path, output_md: Path, payload: Dict[str, Any]) -> None:
    output_json.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    lines = [
        "# Dependency Advisory Matches",
        "",
        f"- advisory 数据源已加载: {payload.get('advisory_source_loaded', False)}",
        f"- advisory 数据源路径: {payload.get('advisory_source_path', '')}",
        f"- advisory 条目数: {payload.get('advisory_count', 0)}",
        f"- advisory 包数: {payload.get('advisory_package_count', 0)}",
        f"- advisory 未映射条目数: {payload.get('advisory_source_unsupported_entries', 0)}",
        f"- 匹配数: {payload.get('match_count', 0)}",
        f"- 数据源状态: {payload.get('advisory_source_reason', '') or 'ok'}",
        "- 说明: 该文档是依赖已知漏洞匹配结果，不等同于已确认目标可利用；若版本不完整，应只视为候选情报。",
        "",
    ]
    matches = payload.get("matches") or []
    if not matches:
        lines.extend(["## 结果", "", "- 当前没有匹配到 advisory，或尚未配置本地 advisory 数据源。", ""])
    else:
        lines.extend(
            [
                "## 匹配结果",
                "",
                "| Package | Version | Advisory | Severity | Match Confidence | Affected Versions | Conditions |",
                "| ------- | ------- | -------- | -------- | ---------------- | ----------------- | ---------- |",
            ]
        )
        for item in matches:
            lines.append(
                "| {package} | {version} | {advisory} | {severity} | {confidence} | {affected} | {conditions} |".format(
                    package=item.get("package_name", ""),
                    version=item.get("package_version", "") or "-",
                    advisory=item.get("advisory_id", ""),
                    severity=item.get("severity", ""),
                    confidence=item.get("match_confidence", ""),
                    affected=", ".join(item.get("affected_versions") or []) or "-",
                    conditions=(item.get("conditions") or "-").replace("\n", " ")[:120],
                )
            )
        lines.append("")
    output_md.write_text("\n".join(lines), encoding="utf-8")


def write_osv_advisory_matches(output_json: Path, output_md: Path, payload: Dict[str, Any]) -> None:
    output_json.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    lines = [
        "# Dependency Advisory Matches (OSV)",
        "",
        f"- OSV 请求数: {payload.get('query_count', 0)}",
        f"- 匹配数: {payload.get('match_count', 0)}",
        f"- 数据源状态: {payload.get('reason', '') or 'ok'}",
        "- 说明: 该文档来自 OSV 在线查询结果，不等同于已确认可利用漏洞；仍需结合真实部署与调用方式验证。",
        "",
    ]
    matches = payload.get("matches") or []
    if not matches:
        lines.extend(["## 结果", "", "- 当前没有匹配到 OSV 条目，或未启用版本化依赖输入。", ""])
    else:
        lines.extend(
            [
                "## 匹配结果",
                "",
                "| Package | Version | OSV ID | Match Confidence |",
                "| ------- | ------- | ------ | ---------------- |",
            ]
        )
        for item in matches:
            lines.append(
                "| {package} | {version} | {advisory} | {confidence} |".format(
                    package=item.get("package_name", ""),
                    version=item.get("package_version", "") or "-",
                    advisory=item.get("advisory_id", ""),
                    confidence=item.get("match_confidence", ""),
                )
            )
        lines.append("")
    output_md.write_text("\n".join(lines), encoding="utf-8")

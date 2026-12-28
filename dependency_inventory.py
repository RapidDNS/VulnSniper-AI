"""前端依赖识别。

当前实现定位为供应链情报输入，不直接等同于已确认漏洞。
优先输入源：
- package.json
- package-lock.json / yarn.lock / pnpm-lock.yaml
- node_modules / vendor / third_party 路径中的包名痕迹
"""

from __future__ import annotations

import json
import re
import time
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, Iterable, List
from urllib import error as urlerror
from urllib import parse as urlparse
from urllib import request as urlrequest

from config import INVENTORY_IGNORE_ROOT_SEGMENTS
from source_profile import classify_finding_path


PACKAGE_JSON_FILES = ("package.json",)
LOCK_FILES = ("package-lock.json", "yarn.lock", "pnpm-lock.yaml")
THIRD_PARTY_DIRS = {"node_modules", "vendor", "third_party", "external"}
JS_LIKE_SUFFIXES = {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".vue", ".svelte"}
NODE_BUILTIN_MODULES = {
    "_http_agent",
    "_http_client",
    "_http_common",
    "_http_incoming",
    "_http_outgoing",
    "_http_server",
    "_stream_duplex",
    "_stream_passthrough",
    "_stream_readable",
    "_stream_transform",
    "_stream_wrap",
    "_stream_writable",
    "assert",
    "assert/strict",
    "async_hooks",
    "buffer",
    "child_process",
    "cluster",
    "console",
    "constants",
    "diagnostics_channel",
    "crypto",
    "dgram",
    "dns",
    "dns/promises",
    "domain",
    "events",
    "fs",
    "fs/promises",
    "http",
    "https",
    "http2",
    "inspector",
    "inspector/promises",
    "module",
    "node:test",
    "node:test/reporters",
    "module",
    "net",
    "os",
    "path",
    "path/posix",
    "path/win32",
    "perf_hooks",
    "process",
    "punycode",
    "querystring",
    "readline",
    "readline/promises",
    "repl",
    "sea",
    "sqlite",
    "stream",
    "stream/consumers",
    "stream/promises",
    "stream/web",
    "string_decoder",
    "sys",
    "timers",
    "timers/promises",
    "tls",
    "trace_events",
    "tty",
    "url",
    "util",
    "util/types",
    "v8",
    "vm",
    "wasi",
    "worker_threads",
    "zlib",
}
NODE_BUILTIN_ALIASES = {
    "node:assert",
    "node:assert/strict",
    "node:async_hooks",
    "node:buffer",
    "node:child_process",
    "node:cluster",
    "node:console",
    "node:constants",
    "node:crypto",
    "node:dgram",
    "node:diagnostics_channel",
    "node:dns",
    "node:dns/promises",
    "node:domain",
    "node:events",
    "node:fs",
    "node:fs/promises",
    "node:http",
    "node:http2",
    "node:https",
    "node:inspector",
    "node:inspector/promises",
    "node:module",
    "node:net",
    "node:os",
    "node:path",
    "node:path/posix",
    "node:path/win32",
    "node:perf_hooks",
    "node:process",
    "node:punycode",
    "node:querystring",
    "node:readline",
    "node:readline/promises",
    "node:repl",
    "node:sea",
    "node:sqlite",
    "node:stream",
    "node:stream/consumers",
    "node:stream/promises",
    "node:stream/web",
    "node:string_decoder",
    "node:test",
    "node:test/reporters",
    "node:timers",
    "node:timers/promises",
    "node:tls",
    "node:trace_events",
    "node:tty",
    "node:url",
    "node:util",
    "node:util/types",
    "node:v8",
    "node:vm",
    "node:wasi",
    "node:worker_threads",
    "node:zlib",
}
POLYFILL_PACKAGES = {
    "assert",
    "babel-polyfill",
    "browserify-zlib",
    "buffer",
    "console-browserify",
    "core-js",
    "crypto-browserify",
    "domain-browser",
    "events",
    "https-browserify",
    "os-browserify",
    "path-parse",
    "path-browserify",
    "process",
    "punycode",
    "querystring-es3",
    "querystringify",
    "readable-stream",
    "regenerator-runtime",
    "stream-http",
    "stream-browserify",
    "string_decoder",
    "timers-browserify",
    "tty-browserify",
    "url",
    "url-polyfill",
    "util",
    "vm-browserify",
}
KNOWN_PUBLIC_FINGERPRINT_PACKAGES = {"axios", "angular", "jquery", "lodash", "moment", "react", "vue"}
PUBLIC_HOST_HINTS = {"github.com", "gitlab.com", "bitbucket.org", "npmjs.com", "www.npmjs.com"}
DEFAULT_NPM_REGISTRY_CACHE = Path(__file__).resolve().parent / "spec" / "npm_registry_cache.json"
GENERIC_HOST_TOKENS = {
    "api",
    "app",
    "apps",
    "assets",
    "cdn",
    "com",
    "corp",
    "dev",
    "docs",
    "http",
    "https",
    "img",
    "internal",
    "io",
    "local",
    "mail",
    "m",
    "net",
    "online",
    "org",
    "partner",
    "portal",
    "prod",
    "sso",
    "stage",
    "staging",
    "static",
    "test",
    "web",
    "www",
}

IMPORT_PACKAGE_RE = re.compile(
    r"""(?:import|export)\s+(?:[^'"]+?\s+from\s+)?['"](?P<name>[^'"]+)['"]""",
    re.MULTILINE,
)
REQUIRE_PACKAGE_RE = re.compile(r"""require\(\s*['"](?P<name>[^'"]+)['"]\s*\)""", re.MULTILINE)
DYNAMIC_IMPORT_RE = re.compile(r"""import\(\s*['"](?P<name>[^'"]+)['"]\s*\)""", re.MULTILINE)
FILENAME_VERSION_RE = re.compile(r"""(?P<name>[A-Za-z0-9_.-]{2,})[-_.]v?(?P<version>\d+\.\d+(?:\.\d+)?)""")
BANNER_VERSION_RE = re.compile(
    r"""(?P<name>jQuery|lodash|moment|react|vue|angular|axios)[^\n]{0,80}?\bv?(?P<version>\d+\.\d+(?:\.\d+)?)""",
    re.IGNORECASE,
)

_REGISTRY_CACHE_MEMO: Dict[str, Dict[str, Any]] = {}


def _should_skip_path(source_dir: Path, path: Path) -> bool:
    try:
        rel_parts = [part.lower() for part in path.relative_to(source_dir).parts]
    except Exception:
        return False
    return any(part in INVENTORY_IGNORE_ROOT_SEGMENTS for part in rel_parts)


def _iter_files(source_dir: Path, names: Iterable[str], max_files: int = 2000) -> Iterable[Path]:
    count = 0
    for path in source_dir.rglob("*"):
        if not path.is_file():
            continue
        if _should_skip_path(source_dir, path):
            continue
        if path.name not in names:
            continue
        count += 1
        if count > max_files:
            break
        yield path


def _safe_read_json(path: Path) -> Dict[str, Any] | None:
    try:
        return json.loads(path.read_text(encoding="utf-8", errors="ignore"))
    except Exception:
        return None


def _load_registry_cache(cache_path: Path) -> Dict[str, Any]:
    key = str(cache_path.resolve())
    cached = _REGISTRY_CACHE_MEMO.get(key)
    if cached is not None:
        return cached
    if cache_path.is_file():
        try:
            data = json.loads(cache_path.read_text(encoding="utf-8", errors="ignore"))
            if isinstance(data, dict):
                _REGISTRY_CACHE_MEMO[key] = data
                return data
        except Exception:
            pass
    data = {"packages": {}, "updated_at": 0}
    _REGISTRY_CACHE_MEMO[key] = data
    return data


def _save_registry_cache(cache_path: Path, payload: Dict[str, Any]) -> None:
    cache_path.parent.mkdir(parents=True, exist_ok=True)
    existing = _load_registry_cache(cache_path)
    existing_pkgs = existing.get("packages")
    if not isinstance(existing_pkgs, dict):
        existing_pkgs = {}
        existing["packages"] = existing_pkgs
    new_pkgs = payload.get("packages")
    if isinstance(new_pkgs, dict):
        existing_pkgs.update(new_pkgs)
    existing["updated_at"] = int(time.time())
    tmp_path = cache_path.with_suffix(cache_path.suffix + ".tmp")
    tmp_path.write_text(json.dumps(existing, ensure_ascii=False, indent=2), encoding="utf-8")
    tmp_path.replace(cache_path)
    _REGISTRY_CACHE_MEMO[str(cache_path.resolve())] = existing


def _normalize_registry_entry(package_name: str, payload: Dict[str, Any], *, source: str) -> Dict[str, Any]:
    repository = payload.get("repository")
    repository_url = ""
    if isinstance(repository, str):
        repository_url = repository.strip()
    elif isinstance(repository, dict):
        repository_url = str(repository.get("url") or "").strip()
    return {
        "package_name": package_name,
        "found": bool(payload.get("found")),
        "dist_tags": dict(payload.get("dist-tags") or {}),
        "homepage": str(payload.get("homepage") or "").strip(),
        "repository_url": repository_url,
        "time_modified": str((payload.get("time") or {}).get("modified") or payload.get("modified") or "").strip(),
        "registry_url": f"https://registry.npmjs.org/{urlparse.quote(package_name, safe='')}",
        "source": source,
        "checked_at": int(time.time()),
    }


def _fetch_npm_registry_metadata(package_name: str, *, timeout: float = 6.0) -> Dict[str, Any]:
    url = f"https://registry.npmjs.org/{urlparse.quote(package_name, safe='')}"
    req = urlrequest.Request(url, headers={"Accept": "application/json", "User-Agent": "VulnSniper-AI/1.0"})
    try:
        with urlrequest.urlopen(req, timeout=timeout) as resp:
            if getattr(resp, "status", 200) >= 400:
                return {
                    "package_name": package_name,
                    "found": False,
                    "registry_url": url,
                    "source": "public_registry_network",
                    "checked_at": int(time.time()),
                }
            doc = json.loads(resp.read().decode("utf-8", errors="ignore") or "{}")
            if not isinstance(doc, dict):
                doc = {}
            doc["found"] = True
            normalized = _normalize_registry_entry(package_name, doc, source="public_registry_network")
            normalized["latest_version"] = str(normalized.get("dist_tags", {}).get("latest") or "")
            return normalized
    except urlerror.HTTPError as exc:
        if exc.code == 404:
            return {
                "package_name": package_name,
                "found": False,
                "registry_url": url,
                "source": "public_registry_network",
                "checked_at": int(time.time()),
            }
        raise


def _lookup_npm_registry(
    package_name: str,
    *,
    cache_path: Path,
    allow_network: bool,
    timeout: float,
) -> Dict[str, Any] | None:
    cache = _load_registry_cache(cache_path)
    packages = cache.setdefault("packages", {})
    cached = packages.get(package_name)
    if isinstance(cached, dict):
        return cached
    if not allow_network:
        return None
    try:
        entry = _fetch_npm_registry_metadata(package_name, timeout=timeout)
    except Exception:
        return None
    packages[package_name] = entry
    _save_registry_cache(cache_path, cache)
    return entry


def _strip_node_prefix(name: str) -> str:
    text = (name or "").strip()
    return text.split("node:", 1)[1] if text.startswith("node:") else text


def _merge_list(record: Dict[str, Any], field: str, values: Iterable[str], *, limit: int = 20) -> None:
    current = list(record.get(field) or [])
    seen = set(current)
    for value in values:
        text = str(value or "").strip()
        if not text or text in seen:
            continue
        current.append(text)
        seen.add(text)
        if len(current) >= limit:
            break
    if current:
        record[field] = current


def _add_dep(
    table: Dict[tuple[str, str], Dict[str, Any]],
    *,
    name: str,
    version: str = "",
    source: str,
    evidence: str,
    confidence: str,
    runtime: bool | None = None,
) -> None:
    dep_name = (name or "").strip()
    if not dep_name:
        return
    key = (dep_name, version.strip())
    record = table.get(key)
    if record is None:
        table[key] = {
            "package_name": dep_name,
            "package_version": version.strip(),
            "version_confidence": confidence,
            "detection_sources": [source],
            "evidence": [evidence],
            "confidence_notes": [],
            "is_runtime_dependency": runtime,
            "usage_count": 0,
            "usage_evidence": [],
            "metadata_paths": [],
            "metadata_repository_urls": [],
            "metadata_homepage_urls": [],
            "metadata_registry_urls": [],
        }
        return
    if source not in record["detection_sources"]:
        record["detection_sources"].append(source)
    if evidence not in record["evidence"]:
        record["evidence"].append(evidence)
    if runtime is True:
        record["is_runtime_dependency"] = True
    if confidence == "high":
        record["version_confidence"] = "high"
    elif confidence == "medium" and record["version_confidence"] == "low":
        record["version_confidence"] = "medium"


def _annotate_dep(
    table: Dict[tuple[str, str], Dict[str, Any]],
    *,
    name: str,
    version: str,
    metadata_path: str = "",
    repository_url: str = "",
    homepage_url: str = "",
    registry_url: str = "",
    private_flag: bool | None = None,
) -> None:
    record = table.get(((name or "").strip(), (version or "").strip()))
    if record is None:
        return
    _merge_list(record, "metadata_paths", [metadata_path])
    _merge_list(record, "metadata_repository_urls", [repository_url])
    _merge_list(record, "metadata_homepage_urls", [homepage_url])
    _merge_list(record, "metadata_registry_urls", [registry_url])
    if private_flag is True:
        record["package_private"] = True
    elif private_flag is False and "package_private" not in record:
        record["package_private"] = False


def _annotate_registry_entry(record: Dict[str, Any], entry: Dict[str, Any]) -> None:
    record["public_registry_checked"] = True
    record["public_registry_found"] = bool(entry.get("found"))
    if entry.get("registry_url"):
        record["public_registry_url"] = str(entry.get("registry_url"))
    if entry.get("homepage"):
        record["public_registry_homepage"] = str(entry.get("homepage"))
    if entry.get("repository_url"):
        record["public_registry_repository_url"] = str(entry.get("repository_url"))
    latest_version = str(entry.get("latest_version") or "")
    if latest_version:
        record["public_registry_latest_version"] = latest_version
    source = str(entry.get("source") or "")
    if source:
        record["public_registry_source"] = source


def _is_security_placeholder_registry_entry(entry: Dict[str, Any]) -> bool:
    latest_version = str(entry.get("latest_version") or "").strip().lower()
    repository_url = str(entry.get("repository_url") or "").strip().lower()
    return latest_version.endswith("-security") or "security-holder" in repository_url


def _package_root(name: str) -> str:
    text = (name or "").strip()
    if not text or text.startswith(".") or text.startswith("/"):
        return ""
    if text.startswith("@"):
        parts = text.split("/")
        return "/".join(parts[:2]) if len(parts) >= 2 else text
    return text.split("/")[0]


def _record_usage(
    table: Dict[tuple[str, str], Dict[str, Any]],
    package_name: str,
    *,
    evidence: str,
) -> None:
    if not package_name:
        return
    updated = False
    for (name, _version), record in table.items():
        if name != package_name:
            continue
        record["usage_count"] = int(record.get("usage_count") or 0) + 1
        usage_evidence = record.get("usage_evidence") or []
        if evidence and len(usage_evidence) < 20 and evidence not in usage_evidence:
            usage_evidence.append(evidence)
            record["usage_evidence"] = usage_evidence
        if record.get("is_runtime_dependency") is None:
            record["is_runtime_dependency"] = True
        updated = True
        break
    if updated:
        return
    _add_dep(
        table,
        name=package_name,
        version="",
        source="usage_signal",
        evidence=evidence,
        confidence="low",
        runtime=True,
    )


def _scan_dependency_usage(
    source_dir: Path,
    table: Dict[tuple[str, str], Dict[str, Any]],
    *,
    max_files: int = 1500,
    max_seconds: float = 10.0,
) -> Dict[str, Any]:
    scanned_files = 0
    hits = 0
    start_ts = time.monotonic()
    for path in source_dir.rglob("*"):
        if time.monotonic() - start_ts > max_seconds:
            break
        if not path.is_file():
            continue
        if scanned_files >= max_files:
            break
        if path.suffix.lower() not in JS_LIKE_SUFFIXES:
            continue
        if _should_skip_path(source_dir, path):
            continue
        rel = path.relative_to(source_dir).as_posix()
        boundary = classify_finding_path(rel)
        if boundary.get("path_category") != "source":
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            continue
        scanned_files += 1
        for pattern in (IMPORT_PACKAGE_RE, REQUIRE_PACKAGE_RE, DYNAMIC_IMPORT_RE):
            for match in pattern.finditer(text):
                raw = match.group("name") or ""
                package_name = _package_root(raw)
                if not package_name:
                    continue
                line_no = text.count("\n", 0, match.start()) + 1
                _record_usage(table, package_name, evidence=f"{rel}:{line_no}")
                hits += 1
                if hits >= 5000:
                    break
            if hits >= 5000:
                break
        if hits >= 5000:
            break
    return {"scanned_files": scanned_files, "usage_hits": hits, "truncated": scanned_files >= max_files}


def _scan_third_party_fingerprints(
    source_dir: Path,
    table: Dict[tuple[str, str], Dict[str, Any]],
    *,
    max_files: int = 600,
    max_seconds: float = 8.0,
) -> Dict[str, Any]:
    scanned = 0
    hits = 0
    start_ts = time.monotonic()
    for path in source_dir.rglob("*"):
        if time.monotonic() - start_ts > max_seconds:
            break
        if not path.is_file():
            continue
        if scanned >= max_files:
            break
        rel = path.relative_to(source_dir).as_posix()
        boundary = classify_finding_path(rel)
        if str(boundary.get("path_category") or "") not in {"third_party", "third_party_minified", "third_party_bundle"}:
            continue
        if path.suffix.lower() not in {".js", ".mjs", ".cjs"}:
            continue
        scanned += 1
        name_guess = ""
        version_guess = ""
        match = FILENAME_VERSION_RE.search(path.name)
        if match:
            name_guess = match.group("name").replace("_", "-")
            version_guess = match.group("version")
        banner = ""
        try:
            banner = path.read_text(encoding="utf-8", errors="ignore")[:2000]
        except Exception:
            banner = ""
        if banner:
            bmatch = BANNER_VERSION_RE.search(banner)
            if bmatch:
                name_guess = bmatch.group("name").lower()
                version_guess = bmatch.group("version")
        if not name_guess:
            continue
        hits += 1
        _add_dep(
            table,
            name=name_guess,
            version=version_guess,
            source="third_party_fingerprint",
            evidence=rel,
            confidence="high" if version_guess else "medium",
            runtime=None,
        )
    return {"scanned_files": scanned, "fingerprint_hits": hits, "truncated": scanned >= max_files}


def _extract_repository_url(doc: Dict[str, Any]) -> str:
    repository = doc.get("repository")
    if isinstance(repository, str):
        return repository.strip()
    if isinstance(repository, dict):
        return str(repository.get("url") or "").strip()
    return ""


def _scan_node_modules_package_metadata(source_dir: Path, table: Dict[tuple[str, str], Dict[str, Any]], max_files: int = 1200) -> int:
    count = 0
    for path in _iter_files(source_dir, PACKAGE_JSON_FILES, max_files=max_files):
        lowered = [part.lower() for part in path.relative_to(source_dir).parts]
        if "node_modules" not in lowered:
            continue
        count += 1
        doc = _safe_read_json(path)
        if not isinstance(doc, dict):
            continue
        rel = path.relative_to(source_dir).as_posix()
        name = str(doc.get("name") or "")
        version = str(doc.get("version") or "")
        if not name:
            idx = lowered.index("node_modules")
            parts = path.relative_to(source_dir).parts
            pkg_parts = list(parts[idx + 1 : idx + 3])
            if pkg_parts:
                name = "/".join(pkg_parts[:2]) if pkg_parts[0].startswith("@") and len(pkg_parts) >= 2 else pkg_parts[0]
        if not name:
            continue
        _add_dep(
            table,
            name=name,
            version=version,
            source="package_metadata:node_modules",
            evidence=rel,
            confidence="high" if version else "medium",
            runtime=None,
        )
        _annotate_dep(
            table,
            name=name,
            version=version,
            metadata_path=rel,
            repository_url=_extract_repository_url(doc),
            homepage_url=str(doc.get("homepage") or ""),
            registry_url=str(doc.get("publishConfig", {}).get("registry") or "") if isinstance(doc.get("publishConfig"), dict) else "",
            private_flag=doc.get("private") if isinstance(doc.get("private"), bool) else None,
        )
    return count


def _collect_local_package_metadata(source_dir: Path, max_files: int = 400) -> Dict[str, Dict[str, Any]]:
    local_packages: Dict[str, Dict[str, Any]] = {}
    count = 0
    for path in _iter_files(source_dir, PACKAGE_JSON_FILES, max_files=max_files):
        rel = path.relative_to(source_dir).as_posix()
        lowered = [part.lower() for part in path.relative_to(source_dir).parts]
        if "node_modules" in lowered:
            continue
        count += 1
        doc = _safe_read_json(path)
        if not isinstance(doc, dict):
            continue
        package_name = str(doc.get("name") or "").strip()
        if not package_name:
            continue
        local_packages[package_name] = {
            "path": rel,
            "private": bool(doc.get("private")) if isinstance(doc.get("private"), bool) else None,
        }
    return local_packages

def _scan_package_jsons(source_dir: Path, table: Dict[tuple[str, str], Dict[str, Any]]) -> int:
    count = 0
    for path in _iter_files(source_dir, PACKAGE_JSON_FILES):
        count += 1
        doc = _safe_read_json(path)
        if not isinstance(doc, dict):
            continue
        rel = path.relative_to(source_dir).as_posix()
        for field in ("dependencies", "peerDependencies", "optionalDependencies"):
            deps = doc.get(field) or {}
            if isinstance(deps, dict):
                for name, version in deps.items():
                    _add_dep(
                        table,
                        name=str(name),
                        version=str(version or ""),
                        source=f"package_json:{field}",
                        evidence=rel,
                        confidence="high" if version else "medium",
                        runtime=True,
                    )
        dev_deps = doc.get("devDependencies") or {}
        if isinstance(dev_deps, dict):
            for name, version in dev_deps.items():
                _add_dep(
                    table,
                    name=str(name),
                    version=str(version or ""),
                    source="package_json:devDependencies",
                    evidence=rel,
                    confidence="high" if version else "medium",
                    runtime=False,
                )
    return count


def _infer_org_tokens(source_dir: Path) -> List[str]:
    host = source_dir.name.lower()
    host = re.sub(r"^(https?|wss?)__", "", host)
    tokens: List[str] = []
    for raw in re.split(r"[^a-z0-9]+", host):
        token = raw.strip()
        if not token or token in GENERIC_HOST_TOKENS or len(token) < 3:
            continue
        tokens.append(token)
        for suffix in ("app", "apps", "corp", "group", "cloud"):
            if token.endswith(suffix) and len(token) - len(suffix) >= 4:
                tokens.append(token[: -len(suffix)])
    deduped: List[str] = []
    for token in tokens:
        if token and token not in GENERIC_HOST_TOKENS and token not in deduped:
            deduped.append(token)
    return deduped[:12]


def _looks_like_org_scoped_package(package_name: str, org_tokens: List[str]) -> List[str]:
    lowered = package_name.lower()
    bare = _strip_node_prefix(lowered)
    reasons: List[str] = []
    for token in org_tokens:
        if bare == token or bare.startswith(f"{token}-") or bare.startswith(f"@{token}/") or bare.startswith(f"@{token}-"):
            reasons.append(f"package_name_matches_org_token:{token}")
    return reasons


def _is_browser_polyfill(package_name: str, record: Dict[str, Any]) -> List[str]:
    bare = _strip_node_prefix(package_name.lower())
    reasons: List[str] = []
    name_is_polyfill = bare in POLYFILL_PACKAGES or bare.endswith("-browserify") or bare.endswith("-polyfill")
    if name_is_polyfill:
        reasons.append("polyfill_package_name_match")
    joined = " ".join(str(item) for item in (record.get("evidence") or []) + (record.get("usage_evidence") or []))
    lowered = joined.lower()
    if name_is_polyfill and ("/browser.js" in lowered or "/browser/" in lowered or "browserify" in lowered or "polyfill" in lowered):
        reasons.append("polyfill_path_hint")
    return reasons


def _is_public_metadata_url(url: str) -> bool:
    text = str(url or "").strip().lower()
    if not text:
        return False
    return any(host in text for host in PUBLIC_HOST_HINTS)


def _should_lookup_registry(package_name: str, records: List[Dict[str, Any]]) -> bool:
    lower_name = package_name.lower()
    bare_name = _strip_node_prefix(lower_name)
    if not package_name or lower_name in NODE_BUILTIN_ALIASES or bare_name in NODE_BUILTIN_MODULES:
        return False
    if bare_name in POLYFILL_PACKAGES or bare_name.endswith("-browserify") or bare_name.endswith("-polyfill"):
        return True
    usage_hit = any(int(record.get("usage_count") or 0) > 0 for record in records)
    versioned = any(bool(str(record.get("package_version") or "").strip()) for record in records)
    scoped = package_name.startswith("@")
    fingerprinted = any("third_party_fingerprint" in (record.get("detection_sources") or []) for record in records)
    low_conf_node_modules = any(
        any(str(src).startswith(("path_indicator:node_modules", "package_metadata:node_modules")) for src in (record.get("detection_sources") or []))
        and str(record.get("version_confidence") or "low") == "low"
        for record in records
    )
    return usage_hit or versioned or scoped or fingerprinted or low_conf_node_modules


def _classify_dependency_origins(
    source_dir: Path,
    table: Dict[tuple[str, str], Dict[str, Any]],
    *,
    allow_registry_lookup: bool = False,
    registry_cache_path: Path | None = None,
    registry_timeout: float = 6.0,
    max_registry_lookups: int = 80,
) -> Dict[str, int]:
    local_packages = _collect_local_package_metadata(source_dir)
    org_tokens = _infer_org_tokens(source_dir)
    grouped: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for record in table.values():
        grouped[str(record.get("package_name") or "")].append(record)

    origin_counts: Dict[str, int] = defaultdict(int)
    registry_lookup_count = 0
    for package_name, records in grouped.items():
        lower_name = package_name.lower()
        bare_name = _strip_node_prefix(lower_name)
        package_reasons: List[str] = []
        package_origin = "unknown"
        package_confidence = "low"

        local_meta = local_packages.get(package_name)
        public_metadata_hit = any(
            _is_public_metadata_url(url)
            for record in records
            for field in ("metadata_repository_urls", "metadata_homepage_urls", "metadata_registry_urls")
            for url in (record.get(field) or [])
        )
        private_metadata_hit = any(record.get("package_private") is True for record in records)
        known_public_fingerprint = any(
            lower_name in KNOWN_PUBLIC_FINGERPRINT_PACKAGES and "third_party_fingerprint" in (record.get("detection_sources") or [])
            for record in records
        )
        org_name_reasons = _looks_like_org_scoped_package(package_name, org_tokens)
        registry_entry = None
        if registry_cache_path and _should_lookup_registry(package_name, records):
            cached_entry = _lookup_npm_registry(
                package_name,
                cache_path=registry_cache_path,
                allow_network=False,
                timeout=registry_timeout,
            )
            allow_network_now = bool(allow_registry_lookup and registry_lookup_count < max_registry_lookups and cached_entry is None)
            registry_entry = _lookup_npm_registry(
                package_name,
                cache_path=registry_cache_path,
                allow_network=allow_network_now,
                timeout=registry_timeout,
            )
            if allow_network_now and isinstance(registry_entry, dict):
                registry_lookup_count += 1
            if isinstance(registry_entry, dict):
                for record in records:
                    _annotate_registry_entry(record, registry_entry)
        polyfill_reasons: List[str] = []
        for record in records:
            polyfill_reasons.extend(_is_browser_polyfill(package_name, record))
        polyfill_reasons = list(dict.fromkeys(polyfill_reasons))

        if local_meta:
            package_origin = "internal_private"
            package_confidence = "high" if local_meta.get("private") is True else "medium"
            package_reasons = ["local_workspace_package"]
            if local_meta.get("private") is True:
                package_reasons.append("local_workspace_private")
            if local_meta.get("path"):
                package_reasons.append(f"workspace_manifest:{local_meta['path']}")
        elif polyfill_reasons:
            package_origin = "browser_polyfill"
            package_confidence = "high"
            package_reasons = polyfill_reasons
        elif bare_name in NODE_BUILTIN_MODULES:
            package_origin = "node_builtin_like"
            package_confidence = "high"
            package_reasons = ["node_builtin_name_match"]
        elif private_metadata_hit:
            package_origin = "internal_private"
            package_confidence = "high"
            package_reasons = ["package_metadata_private_true"]
        elif isinstance(registry_entry, dict) and _is_security_placeholder_registry_entry(registry_entry) and org_name_reasons:
            package_origin = "possible_internal"
            package_confidence = "medium"
            package_reasons = org_name_reasons + ["public_registry_security_placeholder"]
        elif isinstance(registry_entry, dict) and registry_entry.get("found") is False and org_name_reasons:
            package_origin = "possible_internal"
            package_confidence = "high"
            package_reasons = org_name_reasons + ["public_registry_not_found"]
        elif isinstance(registry_entry, dict) and registry_entry.get("found") is True:
            package_origin = "public_open_source"
            package_confidence = "high"
            package_reasons = ["public_registry_found"]
        elif public_metadata_hit:
            package_origin = "public_open_source"
            package_confidence = "high"
            package_reasons = ["public_package_metadata_url"]
        elif known_public_fingerprint:
            package_origin = "public_open_source"
            package_confidence = "high"
            package_reasons = ["known_public_fingerprint"]
        elif org_name_reasons:
            package_origin = "possible_internal"
            package_confidence = "medium"
            package_reasons = org_name_reasons
        else:
            package_reasons = []
            has_node_modules = any(
                any(str(src).startswith(("path_indicator:node_modules", "package_metadata:node_modules")) for src in (record.get("detection_sources") or []))
                for record in records
            )
            if has_node_modules:
                package_origin = "public_open_source"
                package_confidence = "low"
                package_reasons = ["node_modules_package_path"]

        for record in records:
            record["origin_type"] = package_origin
            record["origin_confidence"] = package_confidence
            record["origin_reasons"] = list(package_reasons)
            origin_counts[package_origin] += 1

    return dict(sorted(origin_counts.items()))


def _scan_package_lock(source_dir: Path, table: Dict[tuple[str, str], Dict[str, Any]]) -> int:
    count = 0
    for path in _iter_files(source_dir, ("package-lock.json",)):
        count += 1
        doc = _safe_read_json(path)
        if not isinstance(doc, dict):
            continue
        rel = path.relative_to(source_dir).as_posix()
        packages = doc.get("packages") or {}
        if isinstance(packages, dict):
            for pkg_path, meta in packages.items():
                if not isinstance(meta, dict):
                    continue
                name = meta.get("name")
                if not name and pkg_path.startswith("node_modules/"):
                    name = pkg_path.split("node_modules/", 1)[1]
                version = str(meta.get("version") or "")
                if name:
                    _add_dep(
                        table,
                        name=str(name),
                        version=version,
                        source="package_lock",
                        evidence=rel,
                        confidence="high" if version else "medium",
                        runtime=not bool(meta.get("dev", False)),
                    )
    return count


def _scan_yarn_lock(source_dir: Path, table: Dict[tuple[str, str], Dict[str, Any]]) -> int:
    count = 0
    for path in _iter_files(source_dir, ("yarn.lock",)):
        count += 1
        rel = path.relative_to(source_dir).as_posix()
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            continue
        current_names: List[str] = []
        for raw_line in text.splitlines():
            if raw_line and not raw_line.startswith(" ") and raw_line.endswith(":"):
                current_names = []
                for item in raw_line[:-1].split(","):
                    token = item.strip().strip('"').strip("'")
                    name = re.split(r"@(?=[~^0-9])", token, maxsplit=1)[0]
                    if name:
                        current_names.append(name)
                continue
            match = re.match(r"""\s+version\s+["'](?P<version>[^"']+)["']""", raw_line)
            if match and current_names:
                version = match.group("version")
                for name in current_names:
                    _add_dep(
                        table,
                        name=name,
                        version=version,
                        source="yarn_lock",
                        evidence=rel,
                        confidence="high",
                        runtime=None,
                    )
                current_names = []
    return count


def _scan_pnpm_lock(source_dir: Path, table: Dict[tuple[str, str], Dict[str, Any]]) -> int:
    count = 0
    for path in _iter_files(source_dir, ("pnpm-lock.yaml",)):
        count += 1
        rel = path.relative_to(source_dir).as_posix()
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            continue
        for match in re.finditer(r"""^\s{2,}/(?P<name>[^/]+)/(?P<version>[^\s:]+):""", text, re.MULTILINE):
            _add_dep(
                table,
                name=match.group("name"),
                version=match.group("version"),
                source="pnpm_lock",
                evidence=rel,
                confidence="high",
                runtime=None,
            )
    return count


def _scan_path_indicators(source_dir: Path, table: Dict[tuple[str, str], Dict[str, Any]], max_hits: int = 3000) -> int:
    hits = 0
    for path in source_dir.rglob("*"):
        if hits >= max_hits:
            break
        if not path.is_file():
            continue
        if _should_skip_path(source_dir, path):
            continue
        parts = path.relative_to(source_dir).parts
        lowered = [part.lower() for part in parts]
        dep_name = ""
        source = ""
        if "node_modules" in lowered:
            idx = lowered.index("node_modules")
            pkg_parts = list(parts[idx + 1 : idx + 3])
            if pkg_parts:
                dep_name = "/".join(pkg_parts[:2]) if pkg_parts[0].startswith("@") and len(pkg_parts) >= 2 else pkg_parts[0]
                source = "path_indicator:node_modules"
        else:
            for marker in THIRD_PARTY_DIRS:
                if marker in lowered:
                    idx = lowered.index(marker)
                    if idx + 1 < len(parts):
                        dep_name = parts[idx + 1]
                        source = f"path_indicator:{marker}"
                        break
        if not dep_name:
            continue
        hits += 1
        _add_dep(
            table,
            name=dep_name,
            version="",
            source=source,
            evidence=path.relative_to(source_dir).as_posix(),
            confidence="low",
            runtime=None,
        )
    return hits


def scan_dependency_inventory(
    source_dir: Path,
    *,
    allow_registry_lookup: bool = False,
    registry_cache_path: Path | None = None,
    registry_timeout: float = 6.0,
    max_registry_lookups: int = 80,
) -> Dict[str, Any]:
    table: Dict[tuple[str, str], Dict[str, Any]] = {}
    package_json_count = _scan_package_jsons(source_dir, table)
    node_module_package_metadata_count = _scan_node_modules_package_metadata(source_dir, table)
    package_lock_count = _scan_package_lock(source_dir, table)
    yarn_lock_count = _scan_yarn_lock(source_dir, table)
    pnpm_lock_count = _scan_pnpm_lock(source_dir, table)
    path_indicator_hits = _scan_path_indicators(source_dir, table)
    usage_stats = _scan_dependency_usage(source_dir, table)
    fingerprint_stats = _scan_third_party_fingerprints(source_dir, table)

    for record in table.values():
        detection_sources = [str(x) for x in (record.get("detection_sources") or [])]
        usage_count = int(record.get("usage_count") or 0)
        has_lock_or_pkg = any(
            source.startswith(("package_json:", "package_lock", "yarn_lock", "pnpm_lock"))
            for source in detection_sources
        )
        has_usage = usage_count > 0
        notes: List[str] = list(record.get("confidence_notes") or [])
        if not has_lock_or_pkg and not has_usage:
            if record.get("version_confidence") in {"high", "medium"}:
                record["version_confidence"] = "low"
            if "仅基于路径/第三方指纹命中，缺少 package/lockfile 与业务引用证据" not in notes:
                notes.append("仅基于路径/第三方指纹命中，缺少 package/lockfile 与业务引用证据")
        if record.get("package_version") and str(record.get("package_version")).startswith(("^", "~")):
            if "版本为 semver 范围，非锁定版本" not in notes:
                notes.append("版本为 semver 范围，非锁定版本")
            if record.get("version_confidence") == "high":
                record["version_confidence"] = "medium"
        record["confidence_notes"] = notes

    resolved_registry_cache = registry_cache_path or DEFAULT_NPM_REGISTRY_CACHE
    origin_counts = _classify_dependency_origins(
        source_dir,
        table,
        allow_registry_lookup=allow_registry_lookup,
        registry_cache_path=resolved_registry_cache,
        registry_timeout=registry_timeout,
        max_registry_lookups=max_registry_lookups,
    )

    entries = sorted(
        table.values(),
        key=lambda item: (
            item["package_name"],
            item["package_version"],
            item["version_confidence"],
        ),
    )
    return {
        "package_json_files": package_json_count,
        "node_modules_package_json_files": node_module_package_metadata_count,
        "package_lock_files": package_lock_count,
        "yarn_lock_files": yarn_lock_count,
        "pnpm_lock_files": pnpm_lock_count,
        "path_indicator_hits": path_indicator_hits,
        "usage_scanned_files": usage_stats.get("scanned_files", 0),
        "usage_hits": usage_stats.get("usage_hits", 0),
        "fingerprint_scanned_files": fingerprint_stats.get("scanned_files", 0),
        "fingerprint_hits": fingerprint_stats.get("fingerprint_hits", 0),
        "registry_lookup_enabled": bool(allow_registry_lookup),
        "registry_cache_path": str(resolved_registry_cache),
        "registry_lookup_budget": int(max_registry_lookups),
        "origin_counts": origin_counts,
        "dependency_count": len(entries),
        "entries": entries,
    }


def write_dependency_inventory(output_json: Path, output_md: Path, inventory: Dict[str, Any]) -> None:
    output_json.write_text(json.dumps(inventory, ensure_ascii=False, indent=2), encoding="utf-8")

    lines = [
        "# Dependency Inventory",
        "",
        f"- package.json 文件数: {inventory.get('package_json_files', 0)}",
        f"- node_modules 包元数据文件数: {inventory.get('node_modules_package_json_files', 0)}",
        f"- package-lock.json 文件数: {inventory.get('package_lock_files', 0)}",
        f"- yarn.lock 文件数: {inventory.get('yarn_lock_files', 0)}",
        f"- pnpm-lock.yaml 文件数: {inventory.get('pnpm_lock_files', 0)}",
        f"- 路径指纹命中数: {inventory.get('path_indicator_hits', 0)}",
        f"- 业务引用扫描文件数: {inventory.get('usage_scanned_files', 0)}，引用命中数: {inventory.get('usage_hits', 0)}",
        f"- 第三方指纹扫描文件数: {inventory.get('fingerprint_scanned_files', 0)}，指纹命中数: {inventory.get('fingerprint_hits', 0)}",
        f"- 去重后依赖数: {inventory.get('dependency_count', 0)}",
        "- 说明: 该文档是前端依赖情报，不等同于已确认漏洞；若版本不明确，仅可作为后续核实线索。",
        "",
    ]
    origin_counts = inventory.get("origin_counts") or {}
    if origin_counts:
        lines.extend(
            [
                "## 来源分类统计",
                "",
                f"- public_open_source: {origin_counts.get('public_open_source', 0)}",
                f"- internal_private: {origin_counts.get('internal_private', 0)}",
                f"- possible_internal: {origin_counts.get('possible_internal', 0)}",
                f"- node_builtin_like: {origin_counts.get('node_builtin_like', 0)}",
                f"- browser_polyfill: {origin_counts.get('browser_polyfill', 0)}",
                f"- unknown: {origin_counts.get('unknown', 0)}",
                "",
            ]
        )
    entries = inventory.get("entries") or []
    if not entries:
        lines.extend(["## 结果", "", "- 未识别到可用的依赖信息。", ""])
    else:
        lines.extend(
            [
                "## 依赖清单",
                "",
                "| Package | Version | Version Confidence | Origin | Origin Confidence | Runtime | Sources | Evidence |",
                "| ------- | ------- | ------------------ | ------ | ----------------- | ------- | ------- | -------- |",
            ]
        )
        for entry in entries:
            runtime = entry.get("is_runtime_dependency")
            runtime_text = "true" if runtime is True else "false" if runtime is False else "unknown"
            lines.append(
                "| {package} | {version} | {confidence} | {origin} | {origin_confidence} | {runtime} | {sources} | {evidence} |".format(
                    package=entry.get("package_name", ""),
                    version=entry.get("package_version", "") or "-",
                    confidence=entry.get("version_confidence", ""),
                    origin=entry.get("origin_type", "unknown"),
                    origin_confidence=entry.get("origin_confidence", "low"),
                    runtime=runtime_text,
                    sources=", ".join(entry.get("detection_sources") or []) or "-",
                    evidence="<br>".join((entry.get("evidence") or [])[:3] + (entry.get("usage_evidence") or [])[:2])
                    if (entry.get("evidence") or entry.get("usage_evidence"))
                    else "-",
                )
            )
        lines.append("")
    output_md.write_text("\n".join(lines), encoding="utf-8")

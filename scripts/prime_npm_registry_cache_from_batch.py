import argparse
import json
import sys
import time
from pathlib import Path
from urllib import error as urlerror
from urllib import parse as urlparse
from urllib import request as urlrequest


REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from dependency_inventory import NODE_BUILTIN_ALIASES, NODE_BUILTIN_MODULES, POLYFILL_PACKAGES, _strip_node_prefix


def _load_runs(runs_path: Path) -> list[dict]:
    rows: list[dict] = []
    for line in runs_path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rows.append(json.loads(line))
        except Exception:
            continue
    return rows


def _load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8", errors="ignore") or "{}")


def _load_cache(path: Path) -> dict:
    if path.is_file():
        try:
            data = json.loads(path.read_text(encoding="utf-8", errors="ignore") or "{}")
            if isinstance(data, dict) and isinstance(data.get("packages"), dict):
                return data
        except Exception:
            pass
    return {"packages": {}, "updated_at": 0}


def _save_cache(path: Path, cache: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    existing = _load_cache(path)
    existing_pkgs = existing.get("packages")
    if not isinstance(existing_pkgs, dict):
        existing_pkgs = {}
        existing["packages"] = existing_pkgs
    new_pkgs = cache.get("packages")
    if isinstance(new_pkgs, dict):
        existing_pkgs.update(new_pkgs)
    existing["updated_at"] = int(time.time())
    tmp_path = path.with_suffix(path.suffix + ".tmp")
    tmp_path.write_text(json.dumps(existing, ensure_ascii=False, indent=2), encoding="utf-8")
    tmp_path.replace(path)


def _should_skip_package_name(name: str) -> bool:
    text = (name or "").strip()
    if not text:
        return True
    lowered = text.lower()
    bare = _strip_node_prefix(lowered)
    if lowered in NODE_BUILTIN_ALIASES or bare in NODE_BUILTIN_MODULES:
        return True
    if bare in POLYFILL_PACKAGES or bare.endswith("-browserify") or bare.endswith("-polyfill"):
        return True
    if text.startswith(".") or text.startswith("/") or text.startswith("@types/"):
        return True
    return False


def _fetch_registry(package_name: str, *, timeout: float) -> dict:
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
            dist_tags = doc.get("dist-tags") or {}
            repository = doc.get("repository")
            repository_url = ""
            if isinstance(repository, str):
                repository_url = repository.strip()
            elif isinstance(repository, dict):
                repository_url = str(repository.get("url") or "").strip()
            return {
                "package_name": package_name,
                "found": True,
                "dist_tags": dict(dist_tags) if isinstance(dist_tags, dict) else {},
                "homepage": str(doc.get("homepage") or "").strip(),
                "repository_url": repository_url,
                "time_modified": str((doc.get("time") or {}).get("modified") or "").strip(),
                "registry_url": url,
                "source": "public_registry_network",
                "checked_at": int(time.time()),
                "latest_version": str((dist_tags or {}).get("latest") or "").strip() if isinstance(dist_tags, dict) else "",
            }
    except urlerror.HTTPError as exc:
        if exc.code == 404:
            return {
                "package_name": package_name,
                "found": False,
                "registry_url": url,
                "source": "public_registry_network",
                "checked_at": int(time.time()),
            }
        return {
            "package_name": package_name,
            "found": None,
            "registry_url": url,
            "source": "public_registry_network_error",
            "error": str(exc),
            "checked_at": int(time.time()),
        }
    except Exception as exc:
        return {
            "package_name": package_name,
            "found": None,
            "registry_url": url,
            "source": "public_registry_network_error",
            "error": str(exc),
            "checked_at": int(time.time()),
        }


def _collect_candidates(batch_dir: Path) -> set[str]:
    runs_path = batch_dir / "runs.jsonl"
    rows = _load_runs(runs_path)
    candidates: set[str] = set()
    for row in rows:
        if int(row.get("return_code", 1)) != 0:
            continue
        output_dir = Path(str(row.get("output_dir") or ""))
        inv_path = output_dir / "dependency_inventory.json"
        if not inv_path.is_file():
            continue
        inv = _load_json(inv_path)
        for entry in inv.get("entries") or []:
            if not isinstance(entry, dict):
                continue
            name = str(entry.get("package_name") or "").strip()
            if _should_skip_package_name(name):
                continue
            origin_type = str(entry.get("origin_type") or "")
            version_confidence = str(entry.get("version_confidence") or "")
            usage_count = int(entry.get("usage_count") or 0)
            if origin_type in {"node_builtin_like", "browser_polyfill"}:
                continue
            if usage_count > 0 or version_confidence in {"high", "medium"} or name.startswith("@"):
                candidates.add(name)
                continue
            if origin_type in {"unknown", "possible_internal"}:
                candidates.add(name)
                continue
    return candidates


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("batch_dir", help="batch_runs/<timestamp> directory")
    parser.add_argument(
        "--cache",
        default=str(REPO_ROOT / "spec" / "npm_registry_cache.json"),
        help="Local npm registry cache json path",
    )
    parser.add_argument("--timeout", type=float, default=4.0, help="Registry request timeout (seconds)")
    parser.add_argument("--max-requests", type=int, default=0, help="Max requests (0 means no limit)")
    args = parser.parse_args()

    batch_dir = Path(args.batch_dir).resolve()
    runs_path = batch_dir / "runs.jsonl"
    if not runs_path.is_file():
        raise FileNotFoundError(f"runs.jsonl not found under {batch_dir}")

    cache_path = Path(args.cache).resolve()
    cache = _load_cache(cache_path)
    existing = cache.get("packages")
    if not isinstance(existing, dict):
        existing = {}
        cache["packages"] = existing

    candidates = sorted(_collect_candidates(batch_dir))
    to_fetch = [name for name in candidates if name not in existing]
    max_requests = int(args.max_requests or 0)
    if max_requests > 0:
        to_fetch = to_fetch[:max_requests]

    started = time.time()
    ok = 0
    not_found = 0
    errored = 0
    for idx, name in enumerate(to_fetch, start=1):
        entry = _fetch_registry(name, timeout=float(args.timeout))
        existing[name] = entry
        found = entry.get("found")
        if found is True:
            ok += 1
        elif found is False:
            not_found += 1
        else:
            errored += 1
        if idx % 100 == 0:
            _save_cache(cache_path, cache)
            print(f"[RegistryCache] fetched {idx}/{len(to_fetch)} ok={ok} not_found={not_found} error={errored}")

    _save_cache(cache_path, cache)
    payload = {
        "batch_dir": str(batch_dir),
        "cache_path": str(cache_path),
        "candidate_packages": len(candidates),
        "fetched_packages": len(to_fetch),
        "ok": ok,
        "not_found": not_found,
        "error": errored,
        "duration_seconds": round(time.time() - started, 3),
    }
    (batch_dir / "npm_registry_cache_prime_summary.json").write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(payload, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

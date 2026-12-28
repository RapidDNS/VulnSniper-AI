import argparse
import io
import json
import shutil
import sys
import tempfile
import time
import urllib.parse
import urllib.request
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


OSV_QUERYBATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/"
OSV_GCS_BASE = "https://storage.googleapis.com/osv-vulnerabilities"


def _now_str() -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())


def _post_json(url: str, payload: dict, *, timeout: float = 20.0) -> dict:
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


def _get_json(url: str, *, timeout: float = 20.0) -> dict:
    request = urllib.request.Request(url=url, method="GET")
    with urllib.request.urlopen(request, timeout=timeout) as resp:
        content = resp.read().decode("utf-8", errors="ignore")
    return json.loads(content or "{}")


def _get_text(url: str, *, timeout: float = 30.0) -> str:
    request = urllib.request.Request(url=url, method="GET")
    with urllib.request.urlopen(request, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="ignore")


def _get_bytes(url: str, *, timeout: float = 120.0) -> bytes:
    request = urllib.request.Request(url=url, method="GET")
    with urllib.request.urlopen(request, timeout=timeout) as resp:
        return resp.read()


def _write_json(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")


def _iter_dependency_inventory_files(path: Path) -> list[Path]:
    if path.is_file() and path.name == "dependency_inventory.json":
        return [path]
    if not path.exists():
        raise FileNotFoundError(f"path not found: {path}")
    return sorted(path.rglob("dependency_inventory.json"))


def _collect_queries(paths: list[Path], *, ecosystem: str, limit: int) -> tuple[list[dict], dict]:
    seen: set[tuple[str, str]] = set()
    queries: list[dict] = []
    meta = {
        "inventory_files": 0,
        "dependency_entries": 0,
        "versioned_dependencies": 0,
        "skipped_without_version": 0,
        "deduped_queries": 0,
    }
    for inv_path in paths:
        try:
            payload = json.loads(inv_path.read_text(encoding="utf-8", errors="ignore") or "{}")
        except Exception:
            continue
        meta["inventory_files"] += 1
        for entry in payload.get("entries") or []:
            meta["dependency_entries"] += 1
            name = str(entry.get("package_name") or "").strip()
            version = str(entry.get("package_version") or "").strip()
            if not name:
                continue
            if not version:
                meta["skipped_without_version"] += 1
                continue
            meta["versioned_dependencies"] += 1
            key = (name, version)
            if key in seen:
                continue
            seen.add(key)
            queries.append({"package": {"name": name, "ecosystem": ecosystem}, "version": version})
            if limit and len(queries) >= limit:
                break
        if limit and len(queries) >= limit:
            break
    meta["deduped_queries"] = len(queries)
    return queries, meta


def _extract_severity(vuln: dict) -> str:
    database_specific = vuln.get("database_specific") or {}
    if isinstance(database_specific, dict):
        sev = str(database_specific.get("severity") or "").strip()
        if sev:
            return sev.lower()
    severities = vuln.get("severity") or []
    if isinstance(severities, list) and severities:
        item = severities[0] or {}
        if isinstance(item, dict):
            sev = str(item.get("score") or "").strip()
            if sev:
                return sev.lower()
    return "unknown"


def _normalize_vuln(vuln: dict) -> dict:
    item = dict(vuln)
    item["database_specific"] = item.get("database_specific") or {}
    severity = _extract_severity(vuln)
    if "severity" not in item["database_specific"] or not item["database_specific"].get("severity"):
        item["database_specific"]["severity"] = severity
    return item


def _query_osv(queries: list[dict], *, chunk_size: int = 200) -> tuple[list[dict], dict]:
    vuln_ids: set[str] = set()
    stats = {"query_count": len(queries), "chunks": 0, "vuln_hits": 0, "deduped_vulns": 0}
    for offset in range(0, len(queries), chunk_size):
        chunk = queries[offset : offset + chunk_size]
        stats["chunks"] += 1
        response = _post_json(OSV_QUERYBATCH_URL, {"queries": chunk})
        results = response.get("results") or []
        for result in results:
            for vuln in (result or {}).get("vulns") or []:
                if not isinstance(vuln, dict):
                    continue
                stats["vuln_hits"] += 1
                vuln_id = str(vuln.get("id") or "").strip()
                if vuln_id:
                    vuln_ids.add(vuln_id)

    vulns_by_id: dict[str, dict] = {}
    for vuln_id in sorted(vuln_ids):
        try:
            detail = _get_json(OSV_VULN_URL + vuln_id)
        except Exception:
            detail = {"id": vuln_id}
        vulns_by_id[vuln_id] = _normalize_vuln(detail)
    stats["deduped_vulns"] = len(vulns_by_id)
    return list(vulns_by_id.values()), stats


def _parse_timestamp(value: str) -> datetime:
    text = (value or "").strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    return datetime.fromisoformat(text).astimezone(timezone.utc)


def _canonical_record_name(vuln_id: str) -> str:
    return urllib.parse.quote(vuln_id, safe="") + ".json"


def _load_mirror_meta(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    try:
        return json.loads(path.read_text(encoding="utf-8", errors="ignore") or "{}")
    except Exception:
        return {}


def _record_matches_ecosystem(record: dict, ecosystem: str) -> bool:
    for affected in record.get("affected") or []:
        if not isinstance(affected, dict):
            continue
        package = affected.get("package") or {}
        if str((package or {}).get("ecosystem") or "").strip() == ecosystem:
            return True
    return False


def _extract_normalized_advisories(record: dict, ecosystem: str) -> list[dict]:
    if record.get("withdrawn"):
        return []
    severity = _extract_severity(record)
    advisory_id = str(record.get("id") or "").strip() or "unknown"
    aliases = [str(item).strip() for item in record.get("aliases") or [] if str(item).strip()]
    references = [
        str((item or {}).get("url") or "").strip()
        for item in record.get("references") or []
        if isinstance(item, dict) and str((item or {}).get("url") or "").strip()
    ]
    summary = str(record.get("summary") or record.get("details") or "").strip()
    published = str(record.get("published") or "").strip()
    modified = str(record.get("modified") or "").strip()
    advisories: list[dict] = []
    for affected in record.get("affected") or []:
        if not isinstance(affected, dict):
            continue
        package = affected.get("package") or {}
        package_name = str((package or {}).get("name") or "").strip()
        package_ecosystem = str((package or {}).get("ecosystem") or "").strip()
        if not package_name or package_ecosystem != ecosystem:
            continue
        constraints: list[str] = []
        for ranges in affected.get("ranges") or []:
            if not isinstance(ranges, dict):
                continue
            pieces: list[str] = []
            for event in ranges.get("events") or []:
                if not isinstance(event, dict):
                    continue
                if "introduced" in event:
                    introduced = str(event["introduced"]).strip()
                    if introduced and introduced not in {"0", "0.0.0"}:
                        pieces.append(f">={introduced}")
                if "fixed" in event:
                    fixed = str(event["fixed"]).strip()
                    if fixed:
                        pieces.append(f"<{fixed}")
                if "last_affected" in event:
                    last_affected = str(event["last_affected"]).strip()
                    if last_affected:
                        pieces.append(f"<={last_affected}")
            if pieces:
                constraints.append(" ".join(pieces))
        advisories.append(
            {
                "advisory_id": advisory_id,
                "package_name": package_name,
                "affected_versions": constraints,
                "severity": severity,
                "summary": summary,
                "conditions": "",
                "source": "osv_mirror",
                "aliases": aliases,
                "published": published,
                "modified": modified,
                "references": references,
            }
        )
    return advisories


def _compile_mirror_records(records_dir: Path, *, ecosystem: str, output_path: Path, meta: dict[str, Any]) -> dict:
    advisories_by_package: dict[str, list[dict]] = {}
    record_count = 0
    skipped_withdrawn = 0
    skipped_other_ecosystem = 0
    for record_path in sorted(records_dir.rglob("*.json")):
        try:
            record = json.loads(record_path.read_text(encoding="utf-8", errors="ignore") or "{}")
        except Exception:
            continue
        if not isinstance(record, dict):
            continue
        if record.get("withdrawn"):
            skipped_withdrawn += 1
            continue
        if not _record_matches_ecosystem(record, ecosystem):
            skipped_other_ecosystem += 1
            continue
        record_count += 1
        for advisory in _extract_normalized_advisories(record, ecosystem):
            advisories_by_package.setdefault(advisory["package_name"], []).append(advisory)

    advisory_count = sum(len(items) for items in advisories_by_package.values())
    payload = {
        "schema": "osv_mirror_compiled_v1",
        "generated_at": _now_str(),
        "source": "osv_mirror",
        "ecosystem": ecosystem,
        "mirror_dir": str(records_dir.parent),
        "mirror_meta": meta,
        "package_count": len(advisories_by_package),
        "advisory_count": advisory_count,
        "record_count": record_count,
        "skipped_withdrawn": skipped_withdrawn,
        "skipped_other_ecosystem": skipped_other_ecosystem,
        "advisories_by_package": advisories_by_package,
    }
    _write_json(output_path, payload)
    return payload


def _fetch_modified_entries(ecosystem: str) -> list[tuple[str, str]]:
    csv_url = f"{OSV_GCS_BASE}/{urllib.parse.quote(ecosystem)}/modified_id.csv"
    content = _get_text(csv_url, timeout=60.0)
    rows: list[tuple[str, str]] = []
    for line in content.splitlines():
        line = line.strip()
        if not line or "," not in line:
            continue
        modified_at, vuln_id = line.split(",", 1)
        modified_at = modified_at.strip()
        vuln_id = vuln_id.strip()
        if modified_at and vuln_id:
            rows.append((modified_at, vuln_id))
    return rows


def _save_record(records_dir: Path, record: dict) -> Path:
    vuln_id = str(record.get("id") or "").strip()
    if not vuln_id:
        raise ValueError("record missing id")
    target = records_dir / _canonical_record_name(vuln_id)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(record, ensure_ascii=False, indent=2), encoding="utf-8")
    return target


def _download_full_osv_zip(mirror_dir: Path, *, ecosystem: str) -> tuple[int, int]:
    records_dir = mirror_dir / "records"
    downloads_dir = mirror_dir / "downloads"
    downloads_dir.mkdir(parents=True, exist_ok=True)
    zip_url = f"{OSV_GCS_BASE}/{urllib.parse.quote(ecosystem)}/all.zip"
    zip_path = downloads_dir / f"{urllib.parse.quote(ecosystem, safe='')}_all.zip"
    zip_path.write_bytes(_get_bytes(zip_url, timeout=300.0))

    temp_extract = Path(tempfile.mkdtemp(prefix="osv_extract_", dir=str(mirror_dir)))
    extracted_count = 0
    try:
        with zipfile.ZipFile(io.BytesIO(zip_path.read_bytes())) as archive:
            archive.extractall(temp_extract)
        if records_dir.exists():
            shutil.rmtree(records_dir)
        records_dir.mkdir(parents=True, exist_ok=True)
        for json_path in sorted(temp_extract.rglob("*.json")):
            try:
                record = json.loads(json_path.read_text(encoding="utf-8", errors="ignore") or "{}")
            except Exception:
                continue
            if not isinstance(record, dict):
                continue
            vuln_id = str(record.get("id") or "").strip()
            if not vuln_id:
                continue
            _save_record(records_dir, record)
            extracted_count += 1
    finally:
        shutil.rmtree(temp_extract, ignore_errors=True)
    return extracted_count, zip_path.stat().st_size


def _incremental_sync_osv_mirror(mirror_dir: Path, *, ecosystem: str, since: str) -> tuple[int, str]:
    records_dir = mirror_dir / "records"
    records_dir.mkdir(parents=True, exist_ok=True)
    rows = _fetch_modified_entries(ecosystem)
    if not rows:
        return 0, since
    since_dt = _parse_timestamp(since) if since else None
    pending: list[tuple[str, str]] = []
    for modified_at, vuln_id in rows:
        modified_dt = _parse_timestamp(modified_at)
        if since_dt and modified_dt <= since_dt:
            break
        pending.append((modified_at, vuln_id))
    latest_seen = rows[0][0]
    for _modified_at, vuln_id in reversed(pending):
        record_url = f"{OSV_GCS_BASE}/{urllib.parse.quote(ecosystem)}/{urllib.parse.quote(vuln_id)}.json"
        record = _get_json(record_url, timeout=60.0)
        _save_record(records_dir, record)
    return len(pending), latest_seen


def _run_subset_query_mode(input_path: Path, *, output_path: Path, ecosystem: str, limit: int) -> dict:
    inventory_files = _iter_dependency_inventory_files(input_path)
    queries, collect_meta = _collect_queries(inventory_files, ecosystem=ecosystem, limit=limit)
    if not queries:
        raise RuntimeError("no versioned dependencies found from input inventories")

    advisories, query_meta = _query_osv(queries)
    payload = {
        "schema": "osv_querybatch_cache_v1",
        "generated_at": _now_str(),
        "source": "osv",
        "ecosystem": ecosystem,
        "input_path": str(input_path),
        "collect_meta": collect_meta,
        "query_meta": query_meta,
        "vulnerabilities": advisories,
    }
    _write_json(output_path, payload)
    return {
        "mode": "subset_query",
        "output": str(output_path),
        "collect_meta": collect_meta,
        "query_meta": query_meta,
    }


def _run_full_osv_mirror_mode(
    *,
    ecosystem: str,
    output_path: Path,
    mirror_dir: Path,
    force_full_download: bool,
) -> dict:
    mirror_dir.mkdir(parents=True, exist_ok=True)
    meta_path = mirror_dir / "mirror_meta.json"
    meta = _load_mirror_meta(meta_path)
    records_dir = mirror_dir / "records"
    mode = "incremental"
    extracted_count = 0
    downloaded_bytes = 0

    if force_full_download or not records_dir.exists() or not any(records_dir.rglob("*.json")):
        extracted_count, downloaded_bytes = _download_full_osv_zip(mirror_dir, ecosystem=ecosystem)
        modified_rows = _fetch_modified_entries(ecosystem)
        last_modified_seen = modified_rows[0][0] if modified_rows else meta.get("last_modified_seen", "")
        mode = "full_download"
        updated_count = extracted_count
    else:
        updated_count, last_modified_seen = _incremental_sync_osv_mirror(
            mirror_dir,
            ecosystem=ecosystem,
            since=str(meta.get("last_modified_seen") or ""),
        )

    meta = {
        "schema": "osv_mirror_meta_v1",
        "source": "osv",
        "ecosystem": ecosystem,
        "mirror_dir": str(mirror_dir),
        "records_dir": str(records_dir),
        "updated_at": _now_str(),
        "update_mode": mode,
        "last_modified_seen": last_modified_seen,
        "record_file_count": len(list(records_dir.rglob("*.json"))),
        "downloaded_zip_bytes": downloaded_bytes,
        "full_download_record_count": extracted_count,
        "incremental_updated_count": updated_count,
    }
    _write_json(meta_path, meta)
    compiled = _compile_mirror_records(records_dir, ecosystem=ecosystem, output_path=output_path, meta=meta)
    return {
        "mode": "full_osv_mirror",
        "update_mode": mode,
        "output": str(output_path),
        "mirror_dir": str(mirror_dir),
        "meta_path": str(meta_path),
        "record_file_count": meta["record_file_count"],
        "updated_record_count": updated_count,
        "package_count": compiled.get("package_count", 0),
        "advisory_count": compiled.get("advisory_count", 0),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "input_path",
        nargs="?",
        default=str(REPO_ROOT / "batch_runs"),
        help="subset_query mode下使用的 Batch 输出目录或单个 dependency_inventory.json",
    )
    parser.add_argument(
        "--mode",
        choices=["subset_query", "full_osv_mirror"],
        default="full_osv_mirror",
        help="subset_query: 按当前依赖子集查询 OSV；full_osv_mirror: 下载/更新本地全量 OSV 镜像并编译为匹配缓存",
    )
    parser.add_argument(
        "--output",
        default=str(REPO_ROOT / "spec" / "dependency_advisories.json"),
        help="输出 advisory 缓存路径",
    )
    parser.add_argument("--ecosystem", default="npm")
    parser.add_argument("--limit", type=int, default=0, help="subset_query 模式下可选的最大唯一依赖查询数")
    parser.add_argument(
        "--mirror-dir",
        default=str(REPO_ROOT / "spec" / "advisory_mirror" / "osv" / "npm"),
        help="full_osv_mirror 模式下的原始镜像目录",
    )
    parser.add_argument(
        "--force-full-download",
        action="store_true",
        help="full_osv_mirror 模式下强制重新下载完整 all.zip，而不是按 modified_id.csv 增量更新",
    )
    args = parser.parse_args()

    output_path = Path(args.output).resolve()
    if args.mode == "subset_query":
        input_path = Path(args.input_path).resolve()
        result = _run_subset_query_mode(
            input_path,
            output_path=output_path,
            ecosystem=args.ecosystem,
            limit=int(args.limit or 0),
        )
    else:
        mirror_dir = Path(args.mirror_dir).resolve()
        result = _run_full_osv_mirror_mode(
            ecosystem=args.ecosystem,
            output_path=output_path,
            mirror_dir=mirror_dir,
            force_full_download=bool(args.force_full_download),
        )

    print(f"[OK] wrote {output_path}")
    print(json.dumps(result, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())

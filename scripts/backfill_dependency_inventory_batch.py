import argparse
import json
import sys
import time
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from dependency_advisories import match_dependency_advisories, write_dependency_advisory_matches
from dependency_inventory import scan_dependency_inventory, write_dependency_inventory


def _load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8", errors="ignore") or "{}")


def _write_json(path: Path, payload: dict) -> None:
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")


def _origin_count(inventory: dict, origin_type: str) -> int:
    origin_counts = inventory.get("origin_counts") or {}
    return int(origin_counts.get(origin_type) or 0)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("batch_dir", help="batch_runs/<timestamp> directory")
    parser.add_argument(
        "--advisory-file",
        default=str(REPO_ROOT / "spec" / "dependency_advisories.json"),
        help="Local advisory cache file",
    )
    parser.add_argument("--registry-lookup", action="store_true", help="Allow public npm registry lookups for origin classification")
    parser.add_argument(
        "--registry-cache",
        default=str(REPO_ROOT / "spec" / "npm_registry_cache.json"),
        help="Local npm registry cache json path",
    )
    parser.add_argument("--registry-timeout", type=float, default=6.0, help="Timeout for public registry lookups")
    parser.add_argument("--max-registry-lookups", type=int, default=80, help="Maximum live registry lookups per target")
    args = parser.parse_args()

    batch_dir = Path(args.batch_dir).resolve()
    advisory_file = Path(args.advisory_file).resolve()
    registry_cache = Path(args.registry_cache).resolve()
    runs_path = batch_dir / "runs.jsonl"
    if not runs_path.is_file():
        raise FileNotFoundError(f"runs.jsonl not found under {batch_dir}")
    if advisory_file and not advisory_file.is_file():
        raise FileNotFoundError(f"advisory file not found: {advisory_file}")

    rows = []
    updated = 0
    skipped = 0
    failed = 0
    matched_targets = 0
    total_matches = 0
    started_at = time.time()
    lines = runs_path.read_text(encoding="utf-8", errors="ignore").splitlines()
    total = sum(1 for raw in lines if raw.strip())
    processed = 0
    for line in lines:
        line = line.strip()
        if not line:
            continue
        processed += 1
        row = json.loads(line)
        output_dir = Path(str(row.get("output_dir") or ""))
        source_dir = Path(str(row.get("source_dir") or ""))
        if int(row.get("return_code", 1)) != 0:
            rows.append(row)
            skipped += 1
            continue
        if not source_dir.is_dir() or not output_dir.is_dir():
            row["dependency_backfill_error"] = "source_dir_or_output_dir_not_found"
            rows.append(row)
            failed += 1
            continue

        try:
            dependency_inventory = scan_dependency_inventory(
                source_dir,
                allow_registry_lookup=bool(args.registry_lookup),
                registry_cache_path=registry_cache,
                registry_timeout=float(args.registry_timeout),
                max_registry_lookups=int(args.max_registry_lookups),
            )
            write_dependency_inventory(
                output_dir / "dependency_inventory.json",
                output_dir / "Dependency_Inventory.md",
                dependency_inventory,
            )

            advisory_matches = match_dependency_advisories(dependency_inventory, advisory_file=advisory_file)
            write_dependency_advisory_matches(
                output_dir / "dependency_advisory_matches.json",
                output_dir / "Dependency_Advisory_Matches.md",
                advisory_matches,
            )

            summary_path = output_dir / "new_features_summary.json"
            if summary_path.is_file():
                summary = _load_json(summary_path)
            else:
                summary = dict(row)
            summary["dependency_count"] = dependency_inventory.get("dependency_count", 0)
            summary["package_json_files"] = dependency_inventory.get("package_json_files", 0)
            summary["node_modules_package_json_files"] = dependency_inventory.get("node_modules_package_json_files", 0)
            summary["lockfile_count"] = int(dependency_inventory.get("package_lock_files", 0)) + int(
                dependency_inventory.get("yarn_lock_files", 0)
            ) + int(dependency_inventory.get("pnpm_lock_files", 0))
            summary["path_indicator_hits"] = dependency_inventory.get("path_indicator_hits", 0)
            summary["usage_hits"] = dependency_inventory.get("usage_hits", 0)
            summary["fingerprint_hits"] = dependency_inventory.get("fingerprint_hits", 0)
            summary["registry_lookup_enabled"] = dependency_inventory.get("registry_lookup_enabled", False)
            summary["registry_cache_path"] = dependency_inventory.get("registry_cache_path", "")
            summary["registry_lookup_budget"] = dependency_inventory.get("registry_lookup_budget", 0)
            summary["public_dependency_count"] = _origin_count(dependency_inventory, "public_open_source")
            summary["internal_dependency_count"] = _origin_count(dependency_inventory, "internal_private") + _origin_count(
                dependency_inventory, "possible_internal"
            )
            summary["node_builtin_dependency_count"] = _origin_count(dependency_inventory, "node_builtin_like")
            summary["browser_polyfill_dependency_count"] = _origin_count(dependency_inventory, "browser_polyfill")
            summary["unknown_origin_dependency_count"] = _origin_count(dependency_inventory, "unknown")
            summary["advisory_loaded"] = advisory_matches.get("advisory_source_loaded", False)
            summary["advisory_match_count"] = advisory_matches.get("match_count", 0)
            summary["advisory_reason"] = advisory_matches.get("advisory_source_reason", "")
            summary["advisory_source_path"] = advisory_matches.get("advisory_source_path", "")
            summary["dependency_backfill_updated_at"] = time.time()
            _write_json(summary_path, summary)

            row["dependency_count"] = summary["dependency_count"]
            row["package_json_files"] = summary["package_json_files"]
            row["node_modules_package_json_files"] = summary["node_modules_package_json_files"]
            row["lockfile_count"] = summary["lockfile_count"]
            row["path_indicator_hits"] = summary["path_indicator_hits"]
            row["usage_hits"] = summary["usage_hits"]
            row["fingerprint_hits"] = summary["fingerprint_hits"]
            row["registry_lookup_enabled"] = summary["registry_lookup_enabled"]
            row["registry_cache_path"] = summary["registry_cache_path"]
            row["registry_lookup_budget"] = summary["registry_lookup_budget"]
            row["public_dependency_count"] = summary["public_dependency_count"]
            row["internal_dependency_count"] = summary["internal_dependency_count"]
            row["node_builtin_dependency_count"] = summary["node_builtin_dependency_count"]
            row["browser_polyfill_dependency_count"] = summary["browser_polyfill_dependency_count"]
            row["unknown_origin_dependency_count"] = summary["unknown_origin_dependency_count"]
            row["advisory_loaded"] = summary["advisory_loaded"]
            row["advisory_match_count"] = summary["advisory_match_count"]
            row["advisory_reason"] = summary["advisory_reason"]
            row["advisory_source_path"] = summary["advisory_source_path"]
            row["dependency_backfill_updated_at"] = summary["dependency_backfill_updated_at"]
            row.pop("dependency_backfill_error", None)
            updated += 1

            match_count = int(advisory_matches.get("match_count") or 0)
            total_matches += match_count
            if match_count > 0:
                matched_targets += 1
        except Exception as exc:
            row["dependency_backfill_error"] = str(exc)
            failed += 1
        rows.append(row)
        if processed % 20 == 0 or processed == total:
            print(f"[DepBackfill] {processed}/{total} updated={updated} failed={failed} skipped={skipped} advisory_targets={matched_targets}")

    runs_path.write_text(
        "\n".join(json.dumps(row, ensure_ascii=False) for row in rows) + "\n",
        encoding="utf-8",
    )

    payload = {
        "batch_dir": str(batch_dir),
        "advisory_file": str(advisory_file),
        "registry_lookup": bool(args.registry_lookup),
        "registry_cache": str(registry_cache),
        "max_registry_lookups": int(args.max_registry_lookups),
        "updated_targets": updated,
        "skipped_targets": skipped,
        "failed_targets": failed,
        "matched_targets": matched_targets,
        "total_matches": total_matches,
        "duration_seconds": round(time.time() - started_at, 3),
    }
    _write_json(batch_dir / "dependency_backfill_summary.json", payload)
    print(json.dumps(payload, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())

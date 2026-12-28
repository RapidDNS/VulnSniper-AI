import argparse
import json
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from api_inventory import scan_api_inventory, write_api_inventory, write_api_request_templates, write_api_test_input
from dependency_advisories import match_dependency_advisories, write_dependency_advisory_matches
from dependency_inventory import scan_dependency_inventory, write_dependency_inventory
from source_profile import evaluate_source_tree


def _list_targets(root: Path) -> list[Path]:
    if not root.is_dir():
        raise FileNotFoundError(f"target root not found: {root}")
    return sorted([path for path in root.iterdir() if path.is_dir()], key=lambda p: p.name)


def _write_json(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")


def _origin_count(inventory: dict, origin_type: str) -> int:
    origin_counts = inventory.get("origin_counts") or {}
    return int(origin_counts.get(origin_type) or 0)


def _run_one(
    target_dir: Path,
    target_out_dir: Path,
    advisory_file: Path | None,
    *,
    registry_lookup: bool,
    registry_cache: Path,
    registry_timeout: float,
    max_registry_lookups: int,
) -> dict:
    started_at = time.time()
    target_out_dir.mkdir(parents=True, exist_ok=True)

    source_profile = evaluate_source_tree(target_dir)
    _write_json(target_out_dir / "source_profile.json", source_profile)

    api_inventory = scan_api_inventory(target_dir)
    write_api_inventory(target_out_dir / "api_inventory.json", target_out_dir / "API_Inventory.md", api_inventory)
    templates_payload = write_api_request_templates(
        target_out_dir / "api_request_templates.json",
        target_out_dir / "API_Request_Templates.md",
        api_inventory,
    )
    test_input_payload = write_api_test_input(target_out_dir / "api_test_input.json", api_inventory, templates_payload)

    dependency_inventory = scan_dependency_inventory(
        target_dir,
        allow_registry_lookup=registry_lookup,
        registry_cache_path=registry_cache,
        registry_timeout=registry_timeout,
        max_registry_lookups=max_registry_lookups,
    )
    write_dependency_inventory(
        target_out_dir / "dependency_inventory.json",
        target_out_dir / "Dependency_Inventory.md",
        dependency_inventory,
    )

    advisory_matches = match_dependency_advisories(dependency_inventory, advisory_file=advisory_file)
    write_dependency_advisory_matches(
        target_out_dir / "dependency_advisory_matches.json",
        target_out_dir / "Dependency_Advisory_Matches.md",
        advisory_matches,
    )

    summary = {
        "target_name": target_dir.name,
        "source_dir": str(target_dir),
        "output_dir": str(target_out_dir),
        "input_kind": source_profile.get("input_kind"),
        "input_tier": source_profile.get("input_tier"),
        "recovery_status": source_profile.get("recovery_status"),
        "recovery_score": source_profile.get("recovery_score"),
        "recommended_scan_mode": source_profile.get("recommended_scan_mode"),
        "recommended_query_profile": source_profile.get("recommended_query_profile"),
        "unresolved_import_count": source_profile.get("unresolved_import_count"),
        "missing_dependency_signals": source_profile.get("missing_dependency_signals") or [],
        "api_endpoint_count": api_inventory.get("endpoint_count", 0),
        "api_scanned_files": api_inventory.get("scanned_files", 0),
        "api_template_count": templates_payload.get("template_count", 0),
        "api_test_input_endpoint_count": len(test_input_payload.get("endpoints") or []),
        "dependency_count": dependency_inventory.get("dependency_count", 0),
        "public_dependency_count": _origin_count(dependency_inventory, "public_open_source"),
        "internal_dependency_count": _origin_count(dependency_inventory, "internal_private")
        + _origin_count(dependency_inventory, "possible_internal"),
        "node_builtin_dependency_count": _origin_count(dependency_inventory, "node_builtin_like"),
        "browser_polyfill_dependency_count": _origin_count(dependency_inventory, "browser_polyfill"),
        "unknown_origin_dependency_count": _origin_count(dependency_inventory, "unknown"),
        "package_json_files": dependency_inventory.get("package_json_files", 0),
        "node_modules_package_json_files": dependency_inventory.get("node_modules_package_json_files", 0),
        "lockfile_count": int(dependency_inventory.get("package_lock_files", 0))
        + int(dependency_inventory.get("yarn_lock_files", 0))
        + int(dependency_inventory.get("pnpm_lock_files", 0)),
        "path_indicator_hits": dependency_inventory.get("path_indicator_hits", 0),
        "usage_hits": dependency_inventory.get("usage_hits", 0),
        "fingerprint_hits": dependency_inventory.get("fingerprint_hits", 0),
        "registry_lookup_enabled": dependency_inventory.get("registry_lookup_enabled", False),
        "registry_cache_path": dependency_inventory.get("registry_cache_path", ""),
        "registry_lookup_budget": dependency_inventory.get("registry_lookup_budget", 0),
        "advisory_loaded": advisory_matches.get("advisory_source_loaded", False),
        "advisory_match_count": advisory_matches.get("match_count", 0),
        "advisory_reason": advisory_matches.get("advisory_source_reason", ""),
        "started_at": started_at,
        "ended_at": time.time(),
    }
    summary["duration_seconds"] = round(float(summary["ended_at"]) - float(summary["started_at"]), 3)
    _write_json(target_out_dir / "new_features_summary.json", summary)
    return summary


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "target_root",
        nargs="?",
        default=str(REPO_ROOT / "sourcemap_output"),
        help="Root directory containing one target folder per site",
    )
    parser.add_argument("--output-dir", required=True, help="Batch output directory")
    parser.add_argument("--advisory-file", default="", help="Optional local advisory json path")
    parser.add_argument("--registry-lookup", action="store_true", help="Allow public npm registry lookups for origin classification")
    parser.add_argument(
        "--registry-cache",
        default=str(REPO_ROOT / "spec" / "npm_registry_cache.json"),
        help="Local npm registry cache json path",
    )
    parser.add_argument("--registry-timeout", type=float, default=6.0, help="Timeout for public registry lookups")
    parser.add_argument("--max-registry-lookups", type=int, default=80, help="Maximum live registry lookups per target")
    args = parser.parse_args()

    target_root = Path(args.target_root).resolve()
    output_dir = Path(args.output_dir).resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    advisory_file = Path(args.advisory_file).resolve() if args.advisory_file else None
    registry_cache = Path(args.registry_cache).resolve()

    targets = _list_targets(target_root)
    meta = {
        "started_at": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime()),
        "repo_root": str(REPO_ROOT),
        "target_root": str(target_root),
        "target_count": len(targets),
        "mode": "new_features_only",
        "advisory_file": str(advisory_file) if advisory_file else "",
        "registry_lookup": bool(args.registry_lookup),
        "registry_cache": str(registry_cache),
        "max_registry_lookups": int(args.max_registry_lookups),
    }
    _write_json(output_dir / "batch_meta.json", meta)

    runs_path = output_dir / "runs.jsonl"
    with runs_path.open("a", encoding="utf-8") as fp:
        for idx, target_dir in enumerate(targets, start=1):
            print(f"[NewFeatures] {idx}/{len(targets)} running {target_dir.name}")
            target_out_dir = output_dir / target_dir.name
            try:
                summary = _run_one(
                    target_dir,
                    target_out_dir,
                    advisory_file,
                    registry_lookup=bool(args.registry_lookup),
                    registry_cache=registry_cache,
                    registry_timeout=float(args.registry_timeout),
                    max_registry_lookups=int(args.max_registry_lookups),
                )
                record = {"target_name": target_dir.name, "return_code": 0, **summary}
            except Exception as exc:
                record = {
                    "target_name": target_dir.name,
                    "source_dir": str(target_dir),
                    "output_dir": str(target_out_dir),
                    "return_code": 1,
                    "error": str(exc),
                }
                _write_json(target_out_dir / "new_features_error.json", record)
            fp.write(json.dumps(record, ensure_ascii=False) + "\n")
            fp.flush()

    print(f"[NewFeatures] completed. output_dir={output_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

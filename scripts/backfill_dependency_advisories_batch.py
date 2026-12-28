import argparse
import json
import sys
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from dependency_advisories import match_dependency_advisories, write_dependency_advisory_matches


def _load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8", errors="ignore") or "{}")


def _write_json(path: Path, payload: dict) -> None:
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("batch_dir", help="batch_runs/<timestamp> directory")
    parser.add_argument(
        "--advisory-file",
        default=str(REPO_ROOT / "spec" / "dependency_advisories.json"),
        help="Local advisory cache file",
    )
    args = parser.parse_args()

    batch_dir = Path(args.batch_dir).resolve()
    advisory_file = Path(args.advisory_file).resolve()
    runs_path = batch_dir / "runs.jsonl"
    if not runs_path.is_file():
        raise FileNotFoundError(f"runs.jsonl not found under {batch_dir}")
    if not advisory_file.is_file():
        raise FileNotFoundError(f"advisory file not found: {advisory_file}")

    rows = []
    updated = 0
    matched_targets = 0
    total_matches = 0
    for line in runs_path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.strip()
        if not line:
            continue
        row = json.loads(line)
        output_dir = Path(str(row.get("output_dir") or ""))
        dep_inventory_path = output_dir / "dependency_inventory.json"
        if int(row.get("return_code") or 0) != 0 or not dep_inventory_path.is_file():
            rows.append(row)
            continue

        dependency_inventory = _load_json(dep_inventory_path)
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
        summary["advisory_loaded"] = advisory_matches.get("advisory_source_loaded", False)
        summary["advisory_match_count"] = advisory_matches.get("match_count", 0)
        summary["advisory_reason"] = advisory_matches.get("advisory_source_reason", "")
        summary["advisory_source_path"] = advisory_matches.get("advisory_source_path", "")
        _write_json(summary_path, summary)

        row["advisory_loaded"] = advisory_matches.get("advisory_source_loaded", False)
        row["advisory_match_count"] = advisory_matches.get("match_count", 0)
        row["advisory_reason"] = advisory_matches.get("advisory_source_reason", "")
        row["advisory_source_path"] = advisory_matches.get("advisory_source_path", "")
        rows.append(row)

        updated += 1
        match_count = int(advisory_matches.get("match_count") or 0)
        total_matches += match_count
        if match_count > 0:
            matched_targets += 1

    runs_path.write_text(
        "\n".join(json.dumps(row, ensure_ascii=False) for row in rows) + "\n",
        encoding="utf-8",
    )

    payload = {
        "batch_dir": str(batch_dir),
        "advisory_file": str(advisory_file),
        "updated_targets": updated,
        "matched_targets": matched_targets,
        "total_matches": total_matches,
    }
    _write_json(batch_dir / "advisory_backfill_summary.json", payload)
    print(json.dumps(payload, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())

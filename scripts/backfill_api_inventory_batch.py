import argparse
import json
import sys
import time
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from api_inventory import scan_api_inventory, write_api_inventory, write_api_request_templates, write_api_test_input


def _load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8", errors="ignore") or "{}")


def _write_json(path: Path, payload: dict) -> None:
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("batch_dir", help="batch_runs/<timestamp> directory")
    args = parser.parse_args()

    batch_dir = Path(args.batch_dir).resolve()
    runs_path = batch_dir / "runs.jsonl"
    if not runs_path.is_file():
        raise FileNotFoundError(f"runs.jsonl not found under {batch_dir}")

    rows = []
    updated = 0
    skipped = 0
    failed = 0
    started_at = time.time()
    for line in runs_path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.strip()
        if not line:
            continue
        row = json.loads(line)
        output_dir = Path(str(row.get("output_dir") or ""))
        source_dir = Path(str(row.get("source_dir") or ""))
        if int(row.get("return_code", 1)) != 0:
            rows.append(row)
            skipped += 1
            continue
        if not source_dir.is_dir() or not output_dir.is_dir():
            row["api_backfill_error"] = "source_dir_or_output_dir_not_found"
            rows.append(row)
            failed += 1
            continue

        try:
            api_inventory = scan_api_inventory(source_dir)
            write_api_inventory(output_dir / "api_inventory.json", output_dir / "API_Inventory.md", api_inventory)
            templates_payload = write_api_request_templates(
                output_dir / "api_request_templates.json",
                output_dir / "API_Request_Templates.md",
                api_inventory,
            )
            test_input_payload = write_api_test_input(output_dir / "api_test_input.json", api_inventory, templates_payload)

            summary_path = output_dir / "new_features_summary.json"
            if summary_path.is_file():
                summary = _load_json(summary_path)
            else:
                summary = dict(row)
            summary["api_endpoint_count"] = api_inventory.get("endpoint_count", 0)
            summary["api_scanned_files"] = api_inventory.get("scanned_files", 0)
            summary["api_template_count"] = templates_payload.get("template_count", 0)
            summary["api_test_input_endpoint_count"] = len(test_input_payload.get("endpoints") or [])
            summary["api_base_url_hint_count"] = api_inventory.get("base_url_hint_count", 0)
            summary["api_backfill_updated_at"] = time.time()
            _write_json(summary_path, summary)

            row["api_endpoint_count"] = api_inventory.get("endpoint_count", 0)
            row["api_scanned_files"] = api_inventory.get("scanned_files", 0)
            row["api_template_count"] = templates_payload.get("template_count", 0)
            row["api_test_input_endpoint_count"] = len(test_input_payload.get("endpoints") or [])
            row["api_base_url_hint_count"] = api_inventory.get("base_url_hint_count", 0)
            row["api_backfill_updated_at"] = summary["api_backfill_updated_at"]
            row.pop("api_backfill_error", None)
            updated += 1
        except Exception as exc:
            row["api_backfill_error"] = str(exc)
            failed += 1
        rows.append(row)

    runs_path.write_text(
        "\n".join(json.dumps(row, ensure_ascii=False) for row in rows) + "\n",
        encoding="utf-8",
    )

    payload = {
        "batch_dir": str(batch_dir),
        "updated_targets": updated,
        "skipped_targets": skipped,
        "failed_targets": failed,
        "duration_seconds": round(time.time() - started_at, 3),
    }
    _write_json(batch_dir / "api_backfill_summary.json", payload)
    print(json.dumps(payload, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())

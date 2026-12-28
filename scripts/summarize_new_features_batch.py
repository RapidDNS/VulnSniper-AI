import argparse
import json
import sys
from pathlib import Path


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


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("batch_dir", help="batch_runs/<timestamp> directory")
    args = parser.parse_args()

    batch_dir = Path(args.batch_dir).resolve()
    runs_path = batch_dir / "runs.jsonl"
    if not runs_path.is_file():
        raise FileNotFoundError(f"runs.jsonl not found under {batch_dir}")

    rows = _load_runs(runs_path)
    rows.sort(
        key=lambda row: (
            int(row.get("return_code") or 0),
            -int(row.get("api_endpoint_count") or 0),
            -int(row.get("dependency_count") or 0),
            str(row.get("target_name") or ""),
        )
    )

    summary = {
        "batch_dir": str(batch_dir),
        "run_count": len(rows),
        "ok": sum(1 for row in rows if int(row.get("return_code") or 0) == 0),
        "failed": sum(1 for row in rows if int(row.get("return_code") or 0) != 0),
        "tier_a": sum(1 for row in rows if row.get("input_tier") == "A"),
        "tier_b": sum(1 for row in rows if row.get("input_tier") == "B"),
        "tier_c": sum(1 for row in rows if row.get("input_tier") == "C"),
        "api_targets": sum(1 for row in rows if int(row.get("api_endpoint_count") or 0) > 0),
        "dependency_targets": sum(1 for row in rows if int(row.get("dependency_count") or 0) > 0),
        "advisory_targets": sum(1 for row in rows if int(row.get("advisory_match_count") or 0) > 0),
        "rows": rows,
    }
    (batch_dir / "batch_summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")

    lines = [
        f"# New Features Batch Summary ({batch_dir.name})",
        "",
        f"- batch_dir: `{batch_dir}`",
        f"- runs: {summary['run_count']}, ok: {summary['ok']}, failed: {summary['failed']}",
        f"- tier_a: {summary['tier_a']}, tier_b: {summary['tier_b']}, tier_c: {summary['tier_c']}",
        f"- api_targets: {summary['api_targets']}, dependency_targets: {summary['dependency_targets']}, advisory_targets: {summary['advisory_targets']}",
        "",
        "| Target | RC | Tier | Recovery | API | Templates | Deps | Advisory | Output |",
        "| ------ | -- | ---- | -------- | --- | --------- | ---- | -------- | ------ |",
    ]
    for row in rows:
        lines.append(
            "| {target} | {rc} | {tier} | {recovery} | {api} | {templates} | {deps} | {advisory} | {output} |".format(
                target=row.get("target_name") or "-",
                rc=row.get("return_code"),
                tier=row.get("input_tier") or "-",
                recovery=row.get("recovery_status") or "-",
                api=row.get("api_endpoint_count") or 0,
                templates=row.get("api_template_count") or 0,
                deps=row.get("dependency_count") or 0,
                advisory=row.get("advisory_match_count") or 0,
                output=row.get("output_dir") or "-",
            )
        )
    (batch_dir / "batch_summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"[OK] wrote {batch_dir / 'batch_summary.md'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

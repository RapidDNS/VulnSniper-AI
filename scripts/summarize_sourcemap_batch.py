import argparse
import json
import sqlite3
import sys
from pathlib import Path


def _load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8", errors="ignore") or "{}")


def _read_metrics(workspace: Path) -> dict | None:
    p = workspace / "metrics.json"
    if not p.is_file():
        return None
    return _load_json(p)


def _read_db_summary(workspace: Path) -> dict | None:
    db = workspace / "vuln_results.db"
    if not db.is_file():
        return None
    con = sqlite3.connect(str(db))
    try:
        cur = con.cursor()
        cur.execute("select name from sqlite_master where type='table'")
        tables = {r[0] for r in cur.fetchall()}
        out: dict = {"tables": sorted(tables)}
        if "vulnerabilities" in tables:
            cur.execute(
                """
                select coalesce(analysis_status, 'ok'), count(*)
                from vulnerabilities
                group by analysis_status
                order by count(*) desc
                """
            )
            out["vulnerabilities_by_status"] = {k: v for k, v in cur.fetchall()}
            cur.execute(
                """
                select count(*)
                from vulnerabilities
                where coalesce(exploitable, 0) = 1
                """
            )
            out["exploitable_count"] = int(cur.fetchone()[0])
        if "api_endpoints" in tables:
            cur.execute("select count(*) from api_endpoints")
            out["api_endpoints_count"] = int(cur.fetchone()[0])
        if "dependencies" in tables:
            cur.execute("select count(*) from dependencies")
            out["dependencies_count"] = int(cur.fetchone()[0])
        if "dependency_advisories" in tables:
            cur.execute("select count(*) from dependency_advisories")
            out["dependency_advisories_count"] = int(cur.fetchone()[0])
        return out
    finally:
        con.close()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("batch_dir", help="batch_runs/<timestamp> directory")
    args = parser.parse_args()

    batch_dir = Path(args.batch_dir).resolve()
    runs_path = batch_dir / "runs.jsonl"
    if not runs_path.is_file():
        raise FileNotFoundError(f"runs.jsonl not found under {batch_dir}")

    runs = []
    for line in runs_path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            runs.append(json.loads(line))
        except Exception:
            continue

    rows = []
    for r in runs:
        workspace_path = r.get("workspace_path")
        workspace = Path(workspace_path) if workspace_path else None
        metrics = _read_metrics(workspace) if workspace else None
        db_summary = _read_db_summary(workspace) if workspace else None
        totals = (metrics or {}).get("totals") or {}
        totals_detail = (metrics or {}).get("totals_detail") or {}
        rows.append(
            {
                "target_name": r.get("target_name"),
                "return_code": r.get("return_code"),
                "duration_seconds": r.get("duration_seconds"),
                "workspace_path": workspace_path,
                "metrics_totals_all": totals.get("all"),
                "metrics_confirmed": totals_detail.get("confirmed"),
                "metrics_review_only": totals_detail.get("review_only"),
                "metrics_pre_ignored": totals_detail.get("pre_ignored"),
                "db_exploitable_count": (db_summary or {}).get("exploitable_count"),
                "db_api_endpoints_count": (db_summary or {}).get("api_endpoints_count"),
                "db_dependencies_count": (db_summary or {}).get("dependencies_count"),
                "db_advisories_count": (db_summary or {}).get("dependency_advisories_count"),
            }
        )

    def _key(row: dict) -> tuple:
        return (
            -(int(row.get("metrics_confirmed") or 0)),
            -(int(row.get("db_exploitable_count") or 0)),
            -(int(row.get("metrics_totals_all") or 0)),
            str(row.get("target_name") or ""),
        )

    rows.sort(key=_key)

    summary = {
        "batch_dir": str(batch_dir),
        "run_count": len(rows),
        "ok": sum(1 for r in rows if int(r.get("return_code") or 0) == 0),
        "failed": sum(1 for r in rows if int(r.get("return_code") or 0) != 0),
        "total_confirmed": sum(int(r.get("metrics_confirmed") or 0) for r in rows),
        "total_exploitable": sum(int(r.get("db_exploitable_count") or 0) for r in rows),
        "rows": rows,
    }
    (batch_dir / "batch_summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")

    lines = []
    lines.append(f"# Batch Summary ({batch_dir.name})")
    lines.append("")
    lines.append(f"- batch_dir: `{batch_dir}`")
    lines.append(f"- runs: {summary['run_count']}, ok: {summary['ok']}, failed: {summary['failed']}")
    lines.append(f"- total_confirmed: {summary['total_confirmed']}, total_exploitable: {summary['total_exploitable']}")
    lines.append("")
    lines.append("| Target | RC | Findings | Confirmed | Exploitable | API | Deps | Workspace |")
    lines.append("| ------ | -- | -------- | --------- | ---------- | --- | ---- | --------- |")
    for r in rows[:200]:
        ws = r.get("workspace_path") or ""
        lines.append(
            "| {target} | {rc} | {findings} | {confirmed} | {exploitable} | {api} | {deps} | {ws} |".format(
                target=r.get("target_name") or "-",
                rc=r.get("return_code"),
                findings=r.get("metrics_totals_all") or 0,
                confirmed=r.get("metrics_confirmed") or 0,
                exploitable=r.get("db_exploitable_count") or 0,
                api=r.get("db_api_endpoints_count") or 0,
                deps=r.get("db_dependencies_count") or 0,
                ws=ws,
            )
        )
    (batch_dir / "batch_summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"[OK] wrote {batch_dir / 'batch_summary.md'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Physically delete non-keep findings and historical scan workspaces."""

from __future__ import annotations

import json
import shutil
import sqlite3
import time
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

from dashboard.indexer import FindingsIndex

REPO = Path(__file__).resolve().parent.parent
OUTPUT = (REPO / "output").resolve()
DATA = REPO / "dashboard" / "data"
INDEX = DATA / "index.sqlite"
PRUNE_LOG = DATA / "prune-20261208T031528Z.json"


def _under_output(path: Path) -> bool:
    try:
        resolved = path.resolve()
        resolved.relative_to(OUTPUT)
    except (ValueError, OSError):
        return False
    return resolved != OUTPUT


def load_keep(path: Path) -> dict[Path, set[int]]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    keep: dict[Path, set[int]] = defaultdict(set)
    for item in payload.get("keep") or []:
        db = Path(item["db_path"]).resolve()
        if not _under_output(db):
            raise SystemExit(f"keep path outside output: {db}")
        keep[db].add(int(item["row_id"]))
    if not keep:
        raise SystemExit("keep set is empty")
    return keep


def export_keep_rows(keep: dict[Path, set[int]], dest: Path) -> list[dict]:
    rows: list[dict] = []
    for db, ids in keep.items():
        if not db.is_file():
            continue
        con = sqlite3.connect(str(db), timeout=30)
        con.row_factory = sqlite3.Row
        try:
            placeholders = ",".join("?" for _ in ids)
            for row in con.execute(
                f"SELECT * FROM vulnerabilities WHERE id IN ({placeholders})",
                list(ids),
            ):
                item = dict(row)
                item["_db_path"] = str(db)
                rows.append(item)
        finally:
            con.close()
    dest.write_text(json.dumps(rows, ensure_ascii=False, indent=2, default=str), encoding="utf-8")
    return rows


def prune_keep_db(db: Path, ids: set[int]) -> int:
    con = sqlite3.connect(str(db), timeout=60)
    try:
        placeholders = ",".join("?" for _ in ids)
        cur = con.execute(
            f"DELETE FROM vulnerabilities WHERE id NOT IN ({placeholders})",
            list(ids),
        )
        deleted = cur.rowcount or 0
        con.commit()
        con.execute("VACUUM")
    finally:
        con.close()
    return deleted


def main() -> None:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    keep = load_keep(PRUNE_LOG)
    keep_runs = {db.parent.resolve() for db in keep}
    exported = export_keep_rows(keep, DATA / f"kept-rows-{stamp}.json")
    print(f"exported {len(exported)} keep rows from {len(keep)} dbs")

    dbs = sorted(OUTPUT.glob("*/**/vuln_results.db"))
    remove_dirs: list[Path] = []
    for db in dbs:
        run = db.parent.resolve()
        if run in keep_runs:
            continue
        if _under_output(run):
            remove_dirs.append(run)
    print(f"scan dbs {len(dbs)} keep_runs {len(keep_runs)} remove_runs {len(remove_dirs)}")
    started = time.time()
    removed = 0
    for i, run in enumerate(remove_dirs, 1):
        if not _under_output(run) or not run.exists():
            continue
        shutil.rmtree(run)
        removed += 1
        if i % 200 == 0:
            print(f"removed {i}/{len(remove_dirs)} run dirs", flush=True)
    pruned_rows = 0
    for db, ids in keep.items():
        if db.is_file():
            pruned_rows += prune_keep_db(db, ids)
    empty_sites = 0
    for site in OUTPUT.iterdir():
        if not site.is_dir() or not _under_output(site):
            continue
        try:
            next(site.iterdir())
        except StopIteration:
            site.rmdir()
            empty_sites += 1
    print(
        f"removed_runs {removed} pruned_rows_in_keep_dbs {pruned_rows} "
        f"empty_sites {empty_sites} {round(time.time() - started, 1)}s",
        flush=True,
    )
    index = FindingsIndex(OUTPUT, INDEX)
    summary = index.refresh(force=True)
    index.close()
    print(f"reindex {summary}")
    log = {
        "at": stamp,
        "exported": len(exported),
        "removed_runs": removed,
        "pruned_rows_in_keep_dbs": pruned_rows,
        "empty_sites": empty_sites,
        "reindex": summary,
    }
    (DATA / f"purge-{stamp}.json").write_text(json.dumps(log, ensure_ascii=False, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Mark non-valuable findings as quality_rejected in source DBs, then reindex."""

from __future__ import annotations

import json
import shutil
import sqlite3
import time
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

from dashboard.indexer import FindingsIndex
from dashboard.quality_keep import decide_keep, family_of

REPO = Path(__file__).resolve().parent.parent
INDEX = REPO / "dashboard" / "data" / "index.sqlite"
OUTPUT = REPO / "output"
DATA = REPO / "dashboard" / "data"


def main() -> None:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    backup = DATA / f"index.sqlite.bak-{stamp}"
    if INDEX.is_file():
        shutil.copy2(INDEX, backup)
        print(f"backup {backup}")
    con = sqlite3.connect(str(INDEX))
    con.row_factory = sqlite3.Row
    keep_rows = []
    drop_by_db: dict[str, list[int]] = defaultdict(list)
    drop_reasons: dict[str, int] = defaultdict(int)
    for row in con.execute("SELECT * FROM findings"):
        item = dict(row)
        keep, reason = decide_keep(item)
        if keep:
            keep_rows.append(
                {
                    "uid": item["uid"],
                    "domain": item["domain"],
                    "vuln_type": item["vuln_type"],
                    "family": family_of(item),
                    "severity": item["severity"],
                    "score": item["score"],
                    "reason": reason,
                    "db_path": item["db_path"],
                    "row_id": item["row_id"],
                }
            )
        else:
            drop_by_db[str(item["db_path"])].append(int(item["row_id"]))
            drop_reasons[reason] += 1
    con.close()
    updated = 0
    for db_path, ids in drop_by_db.items():
        path = Path(db_path)
        if not path.is_file():
            print(f"missing {db_path}")
            continue
        db = sqlite3.connect(str(path), timeout=30)
        try:
            db.execute("BEGIN")
            for start in range(0, len(ids), 400):
                chunk = ids[start : start + 400]
                placeholders = ",".join("?" for _ in chunk)
                cur = db.execute(
                    f"UPDATE vulnerabilities SET analysis_status = 'quality_rejected' "
                    f"WHERE id IN ({placeholders}) AND COALESCE(analysis_status, '') != 'quality_rejected'",
                    chunk,
                )
                updated += cur.rowcount or 0
            db.commit()
        except Exception as exc:
            db.rollback()
            print(f"fail {db_path}: {exc}")
        finally:
            db.close()
    log = {
        "at": stamp,
        "kept": len(keep_rows),
        "drop_rows": sum(len(v) for v in drop_by_db.values()),
        "updated": updated,
        "drop_reasons": dict(sorted(drop_reasons.items(), key=lambda kv: -kv[1])),
        "keep": keep_rows,
        "backup": str(backup),
    }
    log_path = DATA / f"prune-{stamp}.json"
    log_path.write_text(json.dumps(log, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"kept {len(keep_rows)} updated {updated} log {log_path}")
    started = time.time()
    index = FindingsIndex(OUTPUT, INDEX)
    summary = index.refresh()
    index.close()
    print(f"reindex {summary} {round(time.time() - started, 2)}s")


if __name__ == "__main__":
    main()

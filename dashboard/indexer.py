"""Incremental SQLite index over output/*/vuln_results.db."""

from __future__ import annotations

import hashlib
import sqlite3
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Dict, List, Sequence

from dashboard.fields import build_record

_SELECT_COLUMNS = (
    "id",
    "project",
    "analysis_status",
    "vuln_type",
    "severity",
    "file_path",
    "exploitable",
    "confidence_score",
    "reasoning_chain",
    "poc",
    "verification_status",
    "verification_summary",
    "local_repro",
    "fact_pack",
    "qualification",
    "rule_id",
)
_SELECT_WHERE = "WHERE COALESCE(analysis_status, '') NOT IN ('pre_ignored', 'dedup_grouped', 'quality_rejected')"

_CREATE_SQL = """
CREATE TABLE IF NOT EXISTS sources (
    db_path TEXT PRIMARY KEY,
    mtime REAL NOT NULL,
    size INTEGER NOT NULL,
    rows INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS findings (
    uid TEXT PRIMARY KEY,
    db_path TEXT NOT NULL,
    row_id INTEGER NOT NULL,
    project TEXT,
    domain TEXT,
    site_url TEXT,
    run_id TEXT,
    scanned_at TEXT,
    vuln_type TEXT,
    severity TEXT,
    score INTEGER,
    file_path TEXT,
    analysis_status TEXT,
    verification_status TEXT,
    exploitable INTEGER,
    entry_url TEXT,
    visit_url TEXT,
    demo_url TEXT,
    demo_input TEXT,
    input_source TEXT,
    output_sink TEXT,
    root_cause TEXT,
    trigger_path TEXT,
    poc TEXT,
    reasoning TEXT,
    verification_summary TEXT,
    rule_id TEXT,
    sink TEXT,
    sink_kind TEXT,
    search_text TEXT,
    workspace TEXT,
    local_repro TEXT,
    qualification TEXT,
    fact_pack TEXT
);
CREATE INDEX IF NOT EXISTS idx_findings_score ON findings(score);
CREATE INDEX IF NOT EXISTS idx_findings_sev ON findings(severity);
CREATE INDEX IF NOT EXISTS idx_findings_domain ON findings(domain);
CREATE INDEX IF NOT EXISTS idx_findings_type ON findings(vuln_type);
CREATE INDEX IF NOT EXISTS idx_findings_status ON findings(analysis_status);
CREATE INDEX IF NOT EXISTS idx_findings_db ON findings(db_path);
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT
);
"""

_INSERT_SQL = """
INSERT INTO findings (
    uid, db_path, row_id, project, domain, site_url, run_id, scanned_at, vuln_type,
    severity, score, file_path, analysis_status, verification_status, exploitable,
    entry_url, visit_url, demo_url, demo_input, input_source, output_sink, root_cause,
    trigger_path, poc, reasoning, verification_summary, rule_id, sink, sink_kind,
    search_text, workspace, local_repro, qualification, fact_pack
) VALUES (
    :uid, :db_path, :row_id, :project, :domain, :site_url, :run_id, :scanned_at, :vuln_type,
    :severity, :score, :file_path, :analysis_status, :verification_status, :exploitable,
    :entry_url, :visit_url, :demo_url, :demo_input, :input_source, :output_sink, :root_cause,
    :trigger_path, :poc, :reasoning, :verification_summary, :rule_id, :sink, :sink_kind,
    :search_text, :workspace, :local_repro, :qualification, :fact_pack
)
"""


def _uid(db_path: Path, row_id: int) -> str:
    raw = f"{db_path}:{row_id}".encode("utf-8")
    return hashlib.sha1(raw).hexdigest()


def _connect(path: Path) -> sqlite3.Connection:
    path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(str(path), timeout=30, check_same_thread=False)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA synchronous=NORMAL")
    return con


def iter_result_dbs(output_root: Path) -> List[Path]:
    root = Path(output_root)
    if not root.is_dir():
        return []
    return sorted(root.glob("*/**/vuln_results.db"))


def _read_source(db_path: Path) -> tuple[Path, List[Dict[str, Any]] | None, float, int]:
    stat = db_path.stat()
    last_error: Exception | None = None
    for attempt in range(3):
        con: sqlite3.Connection | None = None
        try:
            con = sqlite3.connect(str(db_path), timeout=8)
            con.row_factory = sqlite3.Row
            con.execute("PRAGMA query_only=ON")
            existing = {row[1] for row in con.execute("PRAGMA table_info(vulnerabilities)")}
            if "id" not in existing:
                return db_path, [], stat.st_mtime, stat.st_size
            cols = [name for name in _SELECT_COLUMNS if name in existing]
            sql = f"SELECT {', '.join(cols)} FROM vulnerabilities {_SELECT_WHERE}"
            rows = [dict(row) for row in con.execute(sql)]
            return db_path, rows, stat.st_mtime, stat.st_size
        except sqlite3.Error as exc:
            last_error = exc
            time.sleep(0.05 * (attempt + 1))
        finally:
            if con is not None:
                try:
                    con.close()
                except sqlite3.Error:
                    pass
    return db_path, None, stat.st_mtime, stat.st_size


class FindingsIndex:
    def __init__(self, output_root: Path, index_path: Path, workers: int = 4) -> None:
        self.output_root = Path(output_root)
        self.index_path = Path(index_path)
        self.workers = workers
        self._lock = threading.Lock()
        self._con = _connect(self.index_path)
        self._con.executescript(_CREATE_SQL)
        self._con.commit()
        self.last_refresh: dict[str, Any] = {"ok": False, "indexed": 0, "sources": 0, "seconds": 0.0}

    def close(self) -> None:
        self._con.close()

    def refresh(self, force: bool = False) -> dict[str, Any]:
        started = time.time()
        dbs = iter_result_dbs(self.output_root)
        with self._lock:
            known = {
                str(row["db_path"]): (float(row["mtime"]), int(row["size"]))
                for row in self._con.execute("SELECT db_path, mtime, size FROM sources")
            }
        stale: List[Path] = []
        live = {str(path) for path in dbs}
        for path in dbs:
            key = str(path)
            try:
                stat = path.stat()
            except OSError:
                continue
            prev = known.get(key)
            if force or prev is None or prev[0] != stat.st_mtime or prev[1] != stat.st_size:
                stale.append(path)
        removed = [key for key in known if key not in live]
        indexed_rows = 0
        skipped = 0
        if stale:
            with ThreadPoolExecutor(max_workers=self.workers) as pool:
                futures = [pool.submit(_read_source, path) for path in stale]
                batch: List[Dict[str, Any]] = []
                source_rows: List[tuple] = []
                done = 0
                for future in as_completed(futures):
                    db_path, rows, mtime, size = future.result()
                    done += 1
                    if done % 1000 == 0:
                        print(f"[dashboard] indexed {done}/{len(stale)} source dbs", flush=True)
                    if rows is None:
                        skipped += 1
                        continue
                    records = []
                    for row in rows:
                        record = build_record(db_path, row)
                        record["uid"] = _uid(db_path, record["row_id"])
                        records.append(record)
                    batch.extend(records)
                    source_rows.append((str(db_path), mtime, size, len(records)))
                    indexed_rows += len(records)
                    if len(batch) >= 400:
                        self._replace_sources(source_rows, batch)
                        batch = []
                        source_rows = []
                if batch or source_rows:
                    self._replace_sources(source_rows, batch)
        if removed:
            with self._lock:
                self._con.executemany("DELETE FROM findings WHERE db_path = ?", [(item,) for item in removed])
                self._con.executemany("DELETE FROM sources WHERE db_path = ?", [(item,) for item in removed])
                self._con.commit()
        summary = {
            "ok": True,
            "sources": len(dbs),
            "stale": len(stale),
            "removed": len(removed),
            "indexed": indexed_rows,
            "skipped": skipped,
            "seconds": round(time.time() - started, 2),
            "total": self.count(),
        }
        self.last_refresh = summary
        with self._lock:
            self._con.execute(
                "INSERT OR REPLACE INTO meta(key, value) VALUES ('last_refresh', ?)",
                (str(int(time.time())),),
            )
            self._con.commit()
        return summary

    def _replace_sources(self, sources: Sequence[tuple], records: Sequence[Dict[str, Any]]) -> None:
        with self._lock:
            for db_path, _mtime, _size, _rows in sources:
                self._con.execute("DELETE FROM findings WHERE db_path = ?", (db_path,))
            if records:
                self._con.executemany(_INSERT_SQL, records)
            self._con.executemany(
                "INSERT OR REPLACE INTO sources(db_path, mtime, size, rows) VALUES (?, ?, ?, ?)",
                sources,
            )
            self._con.commit()

    def count(self) -> int:
        with self._lock:
            row = self._con.execute("SELECT COUNT(*) AS n FROM findings").fetchone()
        return int(row["n"] if row else 0)

    def _where(
        self,
        *,
        q: str = "",
        severities: Sequence[str] | None = None,
        min_score: int | None = None,
        max_score: int | None = None,
        domain: str = "",
        vuln_type: str = "",
        status: Sequence[str] | None = None,
        verification: Sequence[str] | None = None,
    ) -> tuple[str, List[Any]]:
        where: List[str] = ["1=1"]
        params: List[Any] = []
        if q.strip():
            for token in q.strip().split():
                where.append("search_text LIKE ?")
                params.append(f"%{token}%")
        if severities:
            placeholders = ",".join("?" for _ in severities)
            where.append(f"severity IN ({placeholders})")
            params.extend(severities)
        if min_score is not None:
            where.append("score >= ?")
            params.append(int(min_score))
        if max_score is not None:
            where.append("score <= ?")
            params.append(int(max_score))
        if domain.strip():
            where.append("(domain LIKE ? OR site_url LIKE ? OR project LIKE ?)")
            like = f"%{domain.strip()}%"
            params.extend([like, like, like])
        if vuln_type.strip():
            where.append("vuln_type LIKE ?")
            params.append(f"%{vuln_type.strip()}%")
        if status:
            placeholders = ",".join("?" for _ in status)
            where.append(f"analysis_status IN ({placeholders})")
            params.extend(status)
        if verification:
            placeholders = ",".join("?" for _ in verification)
            where.append(f"verification_status IN ({placeholders})")
            params.extend(verification)
        return " AND ".join(where), params

    def _group_counts(self, sql: str, params: Sequence[Any]) -> List[Dict[str, Any]]:
        return [dict(row) for row in self._con.execute(sql, params)]

    def _summarize(self, where_sql: str, params: Sequence[Any]) -> Dict[str, Any]:
        kpis = dict(
            self._con.execute(
                f"""
                SELECT COUNT(*) AS total,
                       COUNT(DISTINCT domain) AS domains,
                       COUNT(DISTINCT vuln_type) AS types,
                       ROUND(AVG(score), 1) AS avg_score,
                       SUM(CASE WHEN exploitable = 1 THEN 1 ELSE 0 END) AS exploitable,
                       SUM(CASE WHEN verification_status IN ('structurally_verified','locally_verified') THEN 1 ELSE 0 END) AS verified,
                       SUM(CASE WHEN verification_status = 'needs_manual_review' THEN 1 ELSE 0 END) AS review,
                       SUM(CASE WHEN verification_status = 'false_positive' THEN 1 ELSE 0 END) AS false_positive,
                       SUM(CASE WHEN severity IN ('High','Critical') THEN 1 ELSE 0 END) AS high,
                       SUM(CASE WHEN severity = 'Medium' THEN 1 ELSE 0 END) AS medium,
                       SUM(CASE WHEN severity = 'Low' THEN 1 ELSE 0 END) AS low,
                       SUM(CASE WHEN analysis_status = 'ok' THEN 1 ELSE 0 END) AS ok,
                       SUM(CASE WHEN analysis_status = 'timeout' THEN 1 ELSE 0 END) AS timeout,
                       SUM(CASE WHEN analysis_status = 'tool_error' THEN 1 ELSE 0 END) AS tool_error,
                       SUM(CASE WHEN analysis_status = 'evidence_insufficient' THEN 1 ELSE 0 END) AS evidence_insufficient
                FROM findings
                WHERE {where_sql}
                """,
                params,
            ).fetchone()
        )
        for key, value in list(kpis.items()):
            kpis[key] = 0 if value is None else value
        severities = self._group_counts(
            f"""
            SELECT severity AS value, COUNT(*) AS n FROM findings
            WHERE {where_sql}
            GROUP BY severity
            ORDER BY CASE severity WHEN 'Critical' THEN 4 WHEN 'High' THEN 3 WHEN 'Medium' THEN 2 WHEN 'Low' THEN 1 ELSE 0 END DESC
            """,
            params,
        )
        verification = self._group_counts(
            f"""
            SELECT COALESCE(NULLIF(verification_status, ''), 'unknown') AS value, COUNT(*) AS n
            FROM findings WHERE {where_sql}
            GROUP BY 1 ORDER BY n DESC
            """,
            params,
        )
        statuses = self._group_counts(
            f"""
            SELECT COALESCE(NULLIF(analysis_status, ''), 'unknown') AS value, COUNT(*) AS n
            FROM findings WHERE {where_sql}
            GROUP BY 1 ORDER BY n DESC
            """,
            params,
        )
        scores = self._group_counts(
            f"""
            SELECT CASE
                     WHEN COALESCE(score, 0) >= 85 THEN '85–100'
                     WHEN COALESCE(score, 0) >= 70 THEN '70–84'
                     WHEN COALESCE(score, 0) >= 50 THEN '50–69'
                     ELSE '0–49'
                   END AS value,
                   COUNT(*) AS n
            FROM findings WHERE {where_sql}
            GROUP BY 1
            ORDER BY CASE value WHEN '85–100' THEN 1 WHEN '70–84' THEN 2 WHEN '50–69' THEN 3 ELSE 4 END
            """,
            params,
        )
        types = self._group_counts(
            f"""
            SELECT COALESCE(NULLIF(vuln_type, ''), '未分类') AS value, COUNT(*) AS n
            FROM findings WHERE {where_sql}
            GROUP BY 1 ORDER BY n DESC LIMIT 10
            """,
            params,
        )
        domains = self._group_counts(
            f"""
            SELECT COALESCE(NULLIF(domain, ''), '未知站点') AS value, COUNT(*) AS n
            FROM findings WHERE {where_sql}
            GROUP BY 1 ORDER BY n DESC LIMIT 10
            """,
            params,
        )
        sinks = self._group_counts(
            f"""
            SELECT COALESCE(NULLIF(sink_kind, ''), '未标注') AS value, COUNT(*) AS n
            FROM findings WHERE {where_sql}
            GROUP BY 1 ORDER BY n DESC LIMIT 8
            """,
            params,
        )
        runs = self._group_counts(
            f"""
            SELECT COALESCE(NULLIF(scanned_at, ''), '未知批次') AS value, COUNT(*) AS n
            FROM findings WHERE {where_sql}
            GROUP BY 1 ORDER BY value DESC LIMIT 8
            """,
            params,
        )
        return {
            "kpis": kpis,
            "severities": severities,
            "verification": verification,
            "statuses": statuses,
            "scores": scores,
            "types": types,
            "domains": domains,
            "sinks": sinks,
            "runs": runs,
        }

    def analytics(
        self,
        *,
        q: str = "",
        severities: Sequence[str] | None = None,
        min_score: int | None = None,
        max_score: int | None = None,
        domain: str = "",
        vuln_type: str = "",
        status: Sequence[str] | None = None,
        verification: Sequence[str] | None = None,
    ) -> Dict[str, Any]:
        where_sql, params = self._where(
            q=q,
            severities=severities,
            min_score=min_score,
            max_score=max_score,
            domain=domain,
            vuln_type=vuln_type,
            status=status,
            verification=verification,
        )
        with self._lock:
            overview = self._summarize("1=1", [])
            current = self._summarize(where_sql, params)
        all_total = int(overview["kpis"].get("total") or 0)
        cur_total = int(current["kpis"].get("total") or 0)
        pct = round(cur_total * 100.0 / all_total, 1) if all_total else 0.0
        kpis = current["kpis"]
        insight = (
            f"当前筛选 {cur_total} 条，占全部 {all_total} 的 {pct}%。"
            f"已验证 {int(kpis.get('verified') or 0)}，待复核 {int(kpis.get('review') or 0)}，"
            f"误报 {int(kpis.get('false_positive') or 0)}，High+ {int(kpis.get('high') or 0)}，"
            f"覆盖 {int(kpis.get('domains') or 0)} 个域名。"
        )
        return {
            "overview": overview,
            "current": current,
            "filtered": where_sql != "1=1",
            "share_pct": pct,
            "insight": insight,
            "refresh": self.last_refresh,
        }

    def query(
        self,
        *,
        q: str = "",
        severities: Sequence[str] | None = None,
        min_score: int | None = None,
        max_score: int | None = None,
        domain: str = "",
        vuln_type: str = "",
        status: Sequence[str] | None = None,
        verification: Sequence[str] | None = None,
        page: int = 1,
        page_size: int = 20,
        sort: str = "score_desc",
    ) -> Dict[str, Any]:
        where_sql, params = self._where(
            q=q,
            severities=severities,
            min_score=min_score,
            max_score=max_score,
            domain=domain,
            vuln_type=vuln_type,
            status=status,
            verification=verification,
        )
        order = {
            "score_desc": "score DESC, severity DESC, domain ASC",
            "score_asc": "score ASC, domain ASC",
            "severity": "CASE severity WHEN 'Critical' THEN 4 WHEN 'High' THEN 3 WHEN 'Medium' THEN 2 WHEN 'Low' THEN 1 ELSE 0 END DESC, score DESC",
            "domain": "domain ASC, score DESC",
            "recent": "scanned_at DESC, score DESC",
        }.get(sort, "score DESC, domain ASC")
        page = max(1, int(page or 1))
        page_size = min(100, max(10, int(page_size or 20)))
        count_sql = f"SELECT COUNT(*) AS n FROM findings WHERE {where_sql}"
        list_sql = f"""
            SELECT uid, project, domain, site_url, run_id, scanned_at, vuln_type, severity, score,
                   file_path, analysis_status, verification_status, exploitable, entry_url, demo_url,
                   demo_input, input_source, output_sink, root_cause, sink_kind
            FROM findings
            WHERE {where_sql}
            ORDER BY {order}
            LIMIT ? OFFSET ?
        """
        with self._lock:
            total = int(self._con.execute(count_sql, params).fetchone()["n"])
            rows = [dict(row) for row in self._con.execute(list_sql, [*params, page_size, (page - 1) * page_size])]
        return {
            "total": total,
            "page": page,
            "page_size": page_size,
            "pages": max(1, (total + page_size - 1) // page_size),
            "items": rows,
        }

    def get(self, uid: str) -> Dict[str, Any] | None:
        with self._lock:
            row = self._con.execute("SELECT * FROM findings WHERE uid = ?", (uid,)).fetchone()
        return dict(row) if row else None

    def facets(self) -> Dict[str, Any]:
        with self._lock:
            severities = [dict(row) for row in self._con.execute(
                "SELECT severity AS value, COUNT(*) AS n FROM findings GROUP BY severity ORDER BY n DESC"
            )]
            types = [dict(row) for row in self._con.execute(
                "SELECT vuln_type AS value, COUNT(*) AS n FROM findings GROUP BY vuln_type ORDER BY n DESC LIMIT 40"
            )]
            statuses = [dict(row) for row in self._con.execute(
                "SELECT analysis_status AS value, COUNT(*) AS n FROM findings GROUP BY analysis_status ORDER BY n DESC"
            )]
            domains = [dict(row) for row in self._con.execute(
                "SELECT domain AS value, COUNT(*) AS n FROM findings GROUP BY domain ORDER BY n DESC LIMIT 80"
            )]
            stats = self._con.execute(
                """
                SELECT COUNT(*) AS total,
                       SUM(CASE WHEN severity IN ('High','Critical') THEN 1 ELSE 0 END) AS high,
                       SUM(CASE WHEN severity = 'Medium' THEN 1 ELSE 0 END) AS medium,
                       SUM(CASE WHEN severity = 'Low' THEN 1 ELSE 0 END) AS low
                FROM findings
                """
            ).fetchone()
        return {
            "severities": severities,
            "types": types,
            "statuses": statuses,
            "domains": domains,
            "stats": dict(stats) if stats else {},
            "refresh": self.last_refresh,
        }

"""Index domain / HTTP / stack / scan records for the asset viewer."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from collections import defaultdict
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from dashboard.programs import PROGRAMS, get_program, program_list
from repro_note import denormalize_dest_name

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT
);
CREATE TABLE IF NOT EXISTS hosts (
    program TEXT NOT NULL,
    host TEXT NOT NULL,
    in_scope INTEGER DEFAULT 0,
    probed INTEGER DEFAULT 0,
    dropped_reason TEXT DEFAULT '',
    live INTEGER DEFAULT 0,
    status INTEGER,
    title TEXT DEFAULT '',
    webserver TEXT DEFAULT '',
    ip TEXT DEFAULT '',
    aaaa TEXT DEFAULT '',
    url TEXT DEFAULT '',
    scheme TEXT DEFAULT '',
    port TEXT DEFAULT '',
    tech TEXT DEFAULT '',
    language TEXT DEFAULT '',
    backend TEXT DEFAULT '',
    frontend TEXT DEFAULT '',
    oss TEXT DEFAULT '',
    infra TEXT DEFAULT '',
    sourcemap INTEGER DEFAULT 0,
    jscrawl INTEGER DEFAULT 0,
    trailmark INTEGER DEFAULT 0,
    PRIMARY KEY (program, host)
);
CREATE TABLE IF NOT EXISTS urls (
    program TEXT NOT NULL,
    url TEXT NOT NULL,
    host TEXT NOT NULL,
    status INTEGER,
    title TEXT DEFAULT '',
    webserver TEXT DEFAULT '',
    path TEXT DEFAULT '',
    path_depth INTEGER DEFAULT 0,
    language TEXT DEFAULT '',
    backend TEXT DEFAULT '',
    frontend TEXT DEFAULT '',
    oss TEXT DEFAULT '',
    infra TEXT DEFAULT '',
    tech TEXT DEFAULT '',
    PRIMARY KEY (program, url)
);
CREATE INDEX IF NOT EXISTS idx_hosts_status ON hosts(program, status);
CREATE INDEX IF NOT EXISTS idx_hosts_live ON hosts(program, live);
CREATE INDEX IF NOT EXISTS idx_urls_host ON urls(program, host);
CREATE INDEX IF NOT EXISTS idx_urls_status ON urls(program, status);
"""

SCHEMA_VERSION = "3-dns-http"

MULTI_PART_SUFFIXES = {
    "ac.uk",
    "co.jp",
    "co.uk",
    "com.au",
    "com.cn",
    "com.hk",
    "com.tw",
    "edu.cn",
    "gov.cn",
    "ne.jp",
    "net.cn",
    "or.jp",
    "org.cn",
}


def root_domain(host: str) -> str:
    host = str(host or "").strip().lower().rstrip(".")
    if not host:
        return ""
    if ":" in host and host.count(":") > 1:
        return host
    parts = [part for part in host.split(".") if part]
    if len(parts) <= 2:
        return host
    last2 = ".".join(parts[-2:])
    if last2 in MULTI_PART_SUFFIXES:
        return ".".join(parts[-3:]) if len(parts) >= 3 else host
    return last2


def _min_ts(*values: Any) -> str:
    items = [str(value) for value in values if value]
    return min(items) if items else ""


def _max_ts(*values: Any) -> str:
    items = [str(value) for value in values if value]
    return max(items) if items else ""


def _addrs(value: Any) -> str:
    if isinstance(value, list):
        parts = [str(item).strip() for item in value if str(item).strip()]
    else:
        parts = [part.strip() for part in str(value or "").split(",") if part.strip()]
    seen: list[str] = []
    for part in parts:
        if part not in seen:
            seen.append(part)
    return ", ".join(seen)


def _merge_addrs(*chunks: Any) -> str:
    return _addrs([piece for chunk in chunks for piece in _addrs(chunk).split(", ") if piece])


def _csv(value: Any) -> str:
    if isinstance(value, list):
        return ", ".join(str(item) for item in value if item)
    return str(value or "").strip()


def _join(values: list[str]) -> str:
    seen: list[str] = []
    for item in values:
        text = str(item or "").strip()
        if text and text not in seen:
            seen.append(text)
    return ", ".join(seen)


def dest_folder_host(name: str) -> str:
    url = denormalize_dest_name(name)
    if url.startswith(("http://", "https://")):
        host = urlparse(url).netloc.split("@")[-1].lower()
        for suffix in ("_443", "_80", "_8080", "_8443"):
            if host.endswith(suffix):
                host = host[: -len(suffix)]
                break
        if ":" in host:
            host = host.split(":", 1)[0]
        return host
    return str(name or "").strip().lower()


def _read_hosts(path: Path) -> list[str]:
    if not path.is_file():
        return []
    out: list[str] = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        text = line.strip()
        if not text or text.startswith("#"):
            continue
        if "\t" in text:
            text = text.split("\t", 1)[-1].strip()
        host = text.split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0].lower()
        if host:
            out.append(host)
    return out


def _read_dropped(path: Path) -> dict[str, str]:
    mapping: dict[str, str] = {}
    if not path.is_file():
        return mapping
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        text = line.strip()
        if not text or text.startswith("#"):
            continue
        if "\t" in text:
            reason, host = text.split("\t", 1)
            mapping[host.strip().lower()] = reason.strip()
        else:
            mapping[text.lower()] = "dropped"
    return mapping


def _iter_jsonl(path: Path):
    if not path.is_file():
        return
    with path.open(encoding="utf-8", errors="replace") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            try:
                row = json.loads(line)
            except Exception:
                continue
            if isinstance(row, dict):
                yield row


def _status_rank(code: int | None) -> int:
    if code == 200:
        return 0
    if code in {301, 302, 303, 307, 308}:
        return 1
    if code in {401, 403}:
        return 2
    if code in {400, 404, 405, 410}:
        return 3
    if code is None:
        return 9
    return 4


def _load_json(path: Path) -> dict:
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return {}
    return data if isinstance(data, dict) else {}


def _scan_flags(root: Path, marker: str | None = None) -> dict[str, int]:
    flags: dict[str, int] = {}
    if not root.is_dir():
        return flags
    try:
        entries = list(root.iterdir())
    except OSError:
        return flags
    for entry in entries:
        if not entry.is_dir():
            continue
        host = dest_folder_host(entry.name)
        if not host:
            continue
        if marker and not (entry / marker).exists():
            flags[host] = flags.get(host, 0)
            continue
        flags[host] = 1
    return flags


def _source_stamp(paths: list[Path]) -> str:
    parts: list[str] = []
    for path in paths:
        if path.is_file() or path.is_dir():
            try:
                parts.append(f"{path}:{path.stat().st_mtime_ns}:{path.stat().st_size}")
            except OSError:
                parts.append(str(path))
    return "|".join(parts)


class AssetIndex:
    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.last_refresh = 0.0
        self._lock = threading.Lock()
        self._con = sqlite3.connect(self.db_path, check_same_thread=False)
        self._con.row_factory = sqlite3.Row
        self._con.execute("PRAGMA journal_mode=WAL")
        self._con.executescript(SCHEMA)
        self._ensure_columns()
        self._tencent = self._open_tencent()

    def _open_tencent(self) -> sqlite3.Connection | None:
        path = Path(PROGRAMS["tencent"]["db"])
        if not path.is_file():
            return None
        try:
            con = sqlite3.connect(f"file:{path}?mode=ro", uri=True, check_same_thread=False)
            con.row_factory = sqlite3.Row
            return con
        except Exception:
            return None

    def _ensure_columns(self) -> None:
        extras = {
            "aaaa": "TEXT DEFAULT ''",
            "root_domain": "TEXT DEFAULT ''",
            "first_seen": "TEXT DEFAULT ''",
            "last_seen": "TEXT DEFAULT ''",
            "resolvers": "TEXT DEFAULT ''",
            "method": "TEXT DEFAULT ''",
            "content_type": "TEXT DEFAULT ''",
            "content_length": "INTEGER",
            "rtt": "TEXT DEFAULT ''",
            "page_type": "TEXT DEFAULT ''",
            "words": "INTEGER",
            "lines": "INTEGER",
            "timestamp": "TEXT DEFAULT ''",
        }
        for table in ("hosts", "urls"):
            cols = {row[1] for row in self._con.execute(f"PRAGMA table_info({table})")}
            for name, decl in extras.items():
                if name not in cols:
                    self._con.execute(f"ALTER TABLE {table} ADD COLUMN {name} {decl}")
        url_cols = {row[1] for row in self._con.execute("PRAGMA table_info(urls)")}
        for name, decl in {"ip": "TEXT DEFAULT ''", "aaaa": "TEXT DEFAULT ''", "scheme": "TEXT DEFAULT ''", "port": "TEXT DEFAULT ''"}.items():
            if name not in url_cols:
                self._con.execute(f"ALTER TABLE urls ADD COLUMN {name} {decl}")
        self._con.commit()

    def close(self) -> None:
        self._con.close()
        if self._tencent:
            self._tencent.close()

    def refresh(self, force: bool = False) -> dict[str, Any]:
        started = time.time()
        stamp = _source_stamp(self._watch_paths())
        with self._lock:
            current = self._meta("stamp")
            schema = self._meta("schema")
            if (
                not force
                and current == stamp
                and schema == SCHEMA_VERSION
                and self._count("hosts") > 0
            ):
                return {"skipped": True, "seconds": 0, "hosts": self._count("hosts"), "urls": self._count("urls")}
            self._ingest_google()
            self._ingest_tesla()
            self._set_meta("stamp", stamp)
            self._set_meta("schema", SCHEMA_VERSION)
            self._con.commit()
            self.last_refresh = time.time()
            return {
                "skipped": False,
                "seconds": round(time.time() - started, 2),
                "hosts": self._count("hosts"),
                "urls": self._count("urls"),
            }

    def _watch_paths(self) -> list[Path]:
        google = PROGRAMS["google"]
        tesla = PROGRAMS["tesla"]
        recon = Path(google["recon"])
        paths = [
            recon / google["inscope"],
            recon / google["probe"],
            recon / google["dropped"],
            recon / google["stack_host"],
            recon / google["stack_url"],
            Path(google["sourcemap"]),
            Path(tesla["recon"]) / tesla["live"],
            Path(tesla["recon"]) / tesla["seeds"],
        ]
        for rel in google["httpx"]:
            paths.append(recon / rel)
        return paths

    def _meta(self, key: str) -> str:
        row = self._con.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        return str(row["value"]) if row else ""

    def _set_meta(self, key: str, value: str) -> None:
        self._con.execute("INSERT OR REPLACE INTO meta(key, value) VALUES (?, ?)", (key, value))

    def _count(self, table: str, program: str | None = None) -> int:
        if program:
            row = self._con.execute(f"SELECT COUNT(*) AS n FROM {table} WHERE program=?", (program,)).fetchone()
        else:
            row = self._con.execute(f"SELECT COUNT(*) AS n FROM {table}").fetchone()
        return int(row["n"] if row else 0)

    def _ingest_google(self) -> None:
        spec = PROGRAMS["google"]
        recon = Path(spec["recon"])
        inscope = set(_read_hosts(recon / spec["inscope"]))
        probed = set(_read_hosts(recon / spec["probe"]))
        dropped = _read_dropped(recon / spec["dropped"])
        hosts: dict[str, dict[str, Any]] = {}
        for host in inscope:
            hosts[host] = self._blank_host("google", host, in_scope=1)
        for host in probed:
            row = hosts.setdefault(host, self._blank_host("google", host, in_scope=1 if host in inscope else 0))
            row["probed"] = 1
        for host, reason in dropped.items():
            row = hosts.setdefault(host, self._blank_host("google", host, in_scope=1 if host in inscope else 0))
            row["dropped_reason"] = reason
        urls: dict[str, dict[str, Any]] = {}
        for rel in spec["httpx"]:
            for item in _iter_jsonl(recon / rel):
                rec = self._httpx_record("google", item)
                if not rec:
                    continue
                urls[rec["url"]] = rec
                host_row = hosts.setdefault(rec["host"], self._blank_host("google", rec["host"], in_scope=1 if rec["host"] in inscope else 0))
                host_row["probed"] = 1
                if rec["status"] and rec["status"] < 500:
                    host_row["live"] = 1
                host_row["ip"] = _merge_addrs(host_row.get("ip"), rec.get("ip"))
                host_row["aaaa"] = _merge_addrs(host_row.get("aaaa"), rec.get("aaaa"))
                if _status_rank(rec["status"]) <= _status_rank(host_row.get("status")):
                    host_row.update(
                        {
                            "status": rec["status"],
                            "title": rec["title"],
                            "webserver": rec["webserver"],
                            "url": rec["url"],
                            "scheme": rec.get("scheme") or "",
                            "port": rec.get("port") or "",
                            "tech": rec["tech"] or host_row.get("tech") or "",
                        }
                    )
        stack_host = _load_json(recon / spec["stack_host"])
        for host, info in stack_host.items():
            key = str(host).lower()
            row = hosts.setdefault(key, self._blank_host("google", key, in_scope=1 if key in inscope else 0))
            self._apply_stack(row, info)
        stack_url = _load_json(recon / spec["stack_url"])
        for url, info in stack_url.items():
            rec = urls.setdefault(
                url,
                {
                    "program": "google",
                    "url": url,
                    "host": str(info.get("host") or urlparse(url).netloc.split(":")[0]).lower(),
                    "status": None,
                    "title": "",
                    "webserver": _csv(info.get("web_server")),
                    "path": urlparse(url).path or "/",
                    "path_depth": int(info.get("path_depth") or 0),
                    "language": _csv(info.get("language")),
                    "backend": _csv(info.get("backend")),
                    "frontend": _csv(info.get("frontend")),
                    "oss": _csv(info.get("oss")),
                    "infra": _csv(info.get("infra")),
                    "tech": "",
                },
            )
            self._apply_stack(rec, info)
        sourcemap = _scan_flags(Path(spec["sourcemap"]))
        trailmark = _scan_flags(Path(spec["sourcemap"]), ".trailmark_scan_done")
        for host, flag in sourcemap.items():
            hosts.setdefault(host, self._blank_host("google", host))["sourcemap"] = flag
        for host, flag in trailmark.items():
            hosts.setdefault(host, self._blank_host("google", host))["trailmark"] = flag
        self._replace_program("google", hosts, urls)

    def _ingest_tesla(self) -> None:
        spec = PROGRAMS["tesla"]
        root = Path(spec["recon"])
        hosts: dict[str, dict[str, Any]] = {}
        for host in _read_hosts(root / spec["seeds"]):
            hosts[host] = self._blank_host("tesla", host, in_scope=1)
        for host in _read_hosts(root / spec["live"]):
            row = hosts.setdefault(host, self._blank_host("tesla", host, in_scope=1))
            row["probed"] = 1
            row["live"] = 1
            row["url"] = f"https://{host}/"
        urls: dict[str, dict[str, Any]] = {}
        db_path = Path(spec["db"])
        if db_path.is_file():
            try:
                con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
                con.row_factory = sqlite3.Row
                for row in con.execute("SELECT hostname, url, status_code, title FROM endpoints"):
                    host = str(row["hostname"] or "").lower()
                    url = str(row["url"] or f"https://{host}/")
                    rec = {
                        "program": "tesla",
                        "url": url,
                        "host": host,
                        "status": row["status_code"],
                        "title": row["title"] or "",
                        "webserver": "",
                        "path": urlparse(url).path or "/",
                        "path_depth": len([p for p in urlparse(url).path.split("/") if p]),
                        "language": "",
                        "backend": "",
                        "frontend": "",
                        "oss": "",
                        "infra": "",
                        "tech": "",
                    }
                    urls[url] = rec
                    host_row = hosts.setdefault(host, self._blank_host("tesla", host, in_scope=1))
                    host_row["probed"] = 1
                    host_row["live"] = 1
                    host_row["status"] = row["status_code"]
                    host_row["title"] = row["title"] or host_row["title"]
                    host_row["url"] = url
                con.close()
            except Exception:
                pass
        sourcemap = _scan_flags(Path(spec["sourcemap"]))
        trailmark = _scan_flags(Path(spec["sourcemap"]), ".trailmark_scan_done")
        for host, flag in sourcemap.items():
            hosts.setdefault(host, self._blank_host("tesla", host))["sourcemap"] = flag
        for host, flag in trailmark.items():
            hosts.setdefault(host, self._blank_host("tesla", host))["trailmark"] = flag
        self._replace_program("tesla", hosts, urls)

    def _blank_host(self, program: str, host: str, in_scope: int = 0) -> dict[str, Any]:
        return {
            "program": program,
            "host": host,
            "in_scope": in_scope,
            "probed": 0,
            "dropped_reason": "",
            "live": 0,
            "status": None,
            "title": "",
            "webserver": "",
            "ip": "",
            "aaaa": "",
            "url": "",
            "scheme": "",
            "port": "",
            "tech": "",
            "language": "",
            "backend": "",
            "frontend": "",
            "oss": "",
            "infra": "",
            "sourcemap": 0,
            "jscrawl": 0,
            "trailmark": 0,
        }

    def _httpx_record(self, program: str, item: dict[str, Any]) -> dict[str, Any] | None:
        url = str(item.get("url") or item.get("input") or "").strip()
        if not url:
            return None
        host = str(item.get("host") or urlparse(url).hostname or "").lower()
        if not host:
            return None
        ip = _addrs(item.get("a") or item.get("A") or [])
        aaaa = _addrs(item.get("aaaa") or item.get("AAAA") or item.get("aaaa_records") or [])
        return {
            "program": program,
            "url": url,
            "host": host,
            "status": item.get("status_code"),
            "title": str(item.get("title") or "")[:240],
            "webserver": str(item.get("webserver") or "")[:120],
            "path": str(item.get("path") or urlparse(url).path or "/"),
            "path_depth": len([p for p in str(item.get("path") or urlparse(url).path or "").split("/") if p]),
            "language": "",
            "backend": "",
            "frontend": "",
            "oss": "",
            "infra": "",
            "tech": _csv(item.get("tech")),
            "ip": ip,
            "aaaa": aaaa,
            "scheme": str(item.get("scheme") or urlparse(url).scheme),
            "port": str(item.get("port") or ""),
        }

    def _apply_stack(self, row: dict[str, Any], info: dict[str, Any]) -> None:
        row["language"] = _csv(info.get("language")) or row.get("language") or ""
        row["backend"] = _csv(info.get("backend")) or row.get("backend") or ""
        row["frontend"] = _csv(info.get("frontend")) or row.get("frontend") or ""
        row["oss"] = _csv(info.get("oss")) or row.get("oss") or ""
        row["infra"] = _csv(info.get("infra")) or row.get("infra") or ""
        web = _csv(info.get("web_server"))
        if web:
            row["webserver"] = web
        if info.get("url") and not row.get("url"):
            row["url"] = str(info.get("url"))

    def _replace_program(self, program: str, hosts: dict[str, dict[str, Any]], urls: dict[str, dict[str, Any]]) -> None:
        self._con.execute("DELETE FROM hosts WHERE program=?", (program,))
        self._con.execute("DELETE FROM urls WHERE program=?", (program,))
        host_rows = [self._host_tuple(row) for row in hosts.values()]
        url_rows = [self._url_tuple(row) for row in urls.values()]
        if host_rows:
            self._con.executemany(
                """
                INSERT INTO hosts(
                    program, host, in_scope, probed, dropped_reason, live, status, title, webserver,
                    ip, aaaa, url, scheme, port, tech, language, backend, frontend, oss, infra,
                    sourcemap, jscrawl, trailmark
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                """,
                host_rows,
            )
        if url_rows:
            self._con.executemany(
                """
                INSERT INTO urls(
                    program, url, host, status, title, webserver, path, path_depth,
                    language, backend, frontend, oss, infra, tech
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                """,
                url_rows,
            )

    def _host_tuple(self, row: dict[str, Any]) -> tuple:
        return (
            row["program"],
            row["host"],
            int(row.get("in_scope") or 0),
            int(row.get("probed") or 0),
            row.get("dropped_reason") or "",
            int(row.get("live") or 0),
            row.get("status"),
            row.get("title") or "",
            row.get("webserver") or "",
            row.get("ip") or "",
            row.get("aaaa") or "",
            row.get("url") or "",
            row.get("scheme") or "",
            row.get("port") or "",
            row.get("tech") or "",
            row.get("language") or "",
            row.get("backend") or "",
            row.get("frontend") or "",
            row.get("oss") or "",
            row.get("infra") or "",
            int(row.get("sourcemap") or 0),
            int(row.get("jscrawl") or 0),
            int(row.get("trailmark") or 0),
        )

    def _url_tuple(self, row: dict[str, Any]) -> tuple:
        return (
            row["program"],
            row["url"],
            row["host"],
            row.get("status"),
            row.get("title") or "",
            row.get("webserver") or "",
            row.get("path") or "/",
            int(row.get("path_depth") or 0),
            row.get("language") or "",
            row.get("backend") or "",
            row.get("frontend") or "",
            row.get("oss") or "",
            row.get("infra") or "",
            row.get("tech") or "",
        )

    def overview(self, program: str = "google") -> dict[str, Any]:
        with self._lock:
            if program == "tencent":
                return self._tencent_overview()
            if program == "all":
                payload = {"program": "all", "programs": program_list()}
                payload["google"] = self._sqlite_overview("google")
                payload["tesla"] = self._sqlite_overview("tesla")
                payload["tencent"] = self._tencent_overview()
                payload["totals"] = {
                    "hosts": payload["google"]["hosts"] + payload["tesla"]["hosts"] + payload["tencent"]["hosts"],
                    "http": payload["google"]["http"] + payload["tesla"]["http"] + payload["tencent"]["http"],
                    "live": payload["google"]["live"] + payload["tesla"]["live"] + payload["tencent"]["live"],
                }
                return payload
            return self._sqlite_overview(program)

    def _sqlite_overview(self, program: str) -> dict[str, Any]:
        def q(sql: str, args: tuple = ()) -> int:
            row = self._con.execute(sql, args).fetchone()
            return int(row[0] if row else 0)

        status_rows = self._con.execute(
            "SELECT status, COUNT(*) AS n FROM urls WHERE program=? AND status IS NOT NULL GROUP BY status ORDER BY n DESC LIMIT 12",
            (program,),
        ).fetchall()
        web_rows = self._con.execute(
            "SELECT webserver AS value, COUNT(*) AS n FROM hosts WHERE program=? AND webserver!='' GROUP BY webserver ORDER BY n DESC LIMIT 10",
            (program,),
        ).fetchall()
        lang_rows = self._con.execute(
            "SELECT language AS value, COUNT(*) AS n FROM hosts WHERE program=? AND language!='' GROUP BY language ORDER BY n DESC LIMIT 8",
            (program,),
        ).fetchall()
        return {
            "program": program,
            "hosts": q("SELECT COUNT(*) FROM hosts WHERE program=?", (program,)),
            "in_scope": q("SELECT COUNT(*) FROM hosts WHERE program=? AND in_scope=1", (program,)),
            "probed": q("SELECT COUNT(*) FROM hosts WHERE program=? AND probed=1", (program,)),
            "live": q("SELECT COUNT(*) FROM hosts WHERE program=? AND live=1", (program,)),
            "http": q("SELECT COUNT(*) FROM urls WHERE program=?", (program,)),
            "with_stack": q(
                "SELECT COUNT(*) FROM hosts WHERE program=? AND (language!='' OR backend!='' OR frontend!='' OR webserver!='')",
                (program,),
            ),
            "sourcemap": q("SELECT COUNT(*) FROM hosts WHERE program=? AND sourcemap=1", (program,)),
            "jscrawl": q("SELECT COUNT(*) FROM hosts WHERE program=? AND jscrawl=1", (program,)),
            "trailmark": q("SELECT COUNT(*) FROM hosts WHERE program=? AND trailmark=1", (program,)),
            "with_aaaa": q("SELECT COUNT(*) FROM hosts WHERE program=? AND aaaa!=''", (program,)),
            "status": [{"value": row["status"], "n": row["n"]} for row in status_rows],
            "webserver": [{"value": row["value"], "n": row["n"]} for row in web_rows],
            "language": [{"value": row["value"], "n": row["n"]} for row in lang_rows],
        }

    def _tencent_overview(self) -> dict[str, Any]:
        empty = {
            "program": "tencent",
            "hosts": 0,
            "in_scope": 0,
            "probed": 0,
            "live": 0,
            "http": 0,
            "with_stack": 0,
            "sourcemap": 0,
            "jscrawl": 0,
            "trailmark": 0,
            "with_aaaa": 0,
            "status": [],
            "webserver": [],
            "language": [],
        }
        if not self._tencent:
            return empty
        def q(sql: str) -> int:
            try:
                row = self._tencent.execute(sql).fetchone()
                return int(row[0] if row else 0)
            except Exception:
                return 0

        status = []
        try:
            status = [
                {"value": row["status_code"], "n": row["n"]}
                for row in self._tencent.execute(
                    "SELECT status_code, COUNT(*) AS n FROM endpoints WHERE status_code IS NOT NULL GROUP BY status_code ORDER BY n DESC LIMIT 12"
                )
            ]
        except Exception:
            pass
        empty.update(
            {
                "hosts": q("SELECT COUNT(*) FROM hosts"),
                "in_scope": q("SELECT COUNT(*) FROM hosts"),
                "probed": q("SELECT COUNT(DISTINCT hostname) FROM endpoints"),
                "live": q("SELECT COUNT(*) FROM endpoints WHERE probe_ok=1 OR (status_code IS NOT NULL AND status_code < 500)"),
                "http": q("SELECT COUNT(*) FROM endpoints"),
                "with_stack": q("SELECT COUNT(DISTINCT hostname) FROM fingerprints"),
                "status": status,
            }
        )
        return empty

    def query_hosts(self, **kwargs: Any) -> dict[str, Any]:
        program = str(kwargs.get("program") or "google")
        with self._lock:
            if program == "tencent":
                return self._tencent_hosts(**kwargs)
            return self._sqlite_page(
            "hosts",
            columns="host, in_scope, probed, dropped_reason, live, status, title, webserver, ip, aaaa, url, language, backend, frontend, oss, infra, tech, sourcemap, jscrawl, trailmark",
            search_cols=("host", "title", "webserver", "language", "backend", "frontend", "ip", "aaaa"),
            extra=self._host_filters(kwargs),
            **kwargs,
        )

    def query_http(self, **kwargs: Any) -> dict[str, Any]:
        program = str(kwargs.get("program") or "google")
        extra = []
        args: list[Any] = []
        status = kwargs.get("status")
        if status not in (None, "", "all"):
            extra.append("status=?")
            args.append(int(status))
        if kwargs.get("l2l3") in {"1", "true", True}:
            extra.append("path_depth>=2")
        with self._lock:
            if program == "tencent":
                return self._tencent_http(**kwargs)
            return self._sqlite_page(
                "urls",
                columns="url, host, status, title, webserver, path, path_depth, language, backend, frontend, oss, infra, tech",
                search_cols=("url", "host", "title", "webserver", "tech"),
                extra=(extra, args),
                **kwargs,
            )

    def query_stack(self, **kwargs: Any) -> dict[str, Any]:
        program = str(kwargs.get("program") or "google")
        extra = ["(language!='' OR backend!='' OR frontend!='' OR oss!='' OR webserver!='')"]
        args: list[Any] = []
        for key in ("language", "backend", "frontend", "webserver"):
            value = str(kwargs.get(key) or "").strip()
            if value:
                extra.append(f"{key} LIKE ?")
                args.append(f"%{value}%")
        with self._lock:
            if program == "tencent":
                return self._tencent_stack(**kwargs)
            return self._sqlite_page(
            "hosts",
            columns="host, url, status, webserver, language, backend, frontend, oss, infra, tech",
            search_cols=("host", "language", "backend", "frontend", "oss", "webserver"),
            extra=(extra, args),
            **kwargs,
        )

    def query_scans(self, **kwargs: Any) -> dict[str, Any]:
        extra = ["(sourcemap=1 OR trailmark=1)"]
        args: list[Any] = []
        for key in ("sourcemap", "trailmark"):
            if kwargs.get(key) in {"1", "true", True}:
                extra.append(f"{key}=1")
        program = str(kwargs.get("program") or "google")
        with self._lock:
            if program == "tencent":
                return {"total": 0, "page": 1, "page_size": 20, "items": [], "note": "TSRC 扫描记录在腾讯资产库 findings 表，请用检测结果台查看已确认项。"}
            return self._sqlite_page(
            "hosts",
            columns="host, url, status, sourcemap, trailmark, language, frontend, webserver",
            search_cols=("host",),
            extra=(extra, args),
            **kwargs,
        )

    def host_detail(self, program: str, host: str) -> dict[str, Any] | None:
        host = str(host or "").lower()
        with self._lock:
            if program == "tencent":
                return self._tencent_detail(host)
            row = self._con.execute("SELECT * FROM hosts WHERE program=? AND host=?", (program, host)).fetchone()
            if not row:
                return None
            urls = [
                dict(item)
                for item in self._con.execute(
                    "SELECT * FROM urls WHERE program=? AND host=? ORDER BY path_depth, url LIMIT 80",
                    (program, host),
                )
            ]
            return {"host": dict(row), "urls": urls}

    def _host_filters(self, kwargs: dict[str, Any]) -> tuple[list[str], list[Any]]:
        extra: list[str] = []
        args: list[Any] = []
        if kwargs.get("live") in {"1", "true", True}:
            extra.append("live=1")
        if kwargs.get("probed") in {"1", "true", True}:
            extra.append("probed=1")
        if kwargs.get("in_scope") in {"1", "true", True}:
            extra.append("in_scope=1")
        if kwargs.get("has_aaaa") in {"1", "true", True}:
            extra.append("aaaa!=''")
        status = kwargs.get("status")
        if status not in (None, "", "all"):
            extra.append("status=?")
            args.append(int(status))
        return extra, args

    def _sqlite_page(
        self,
        table: str,
        columns: str,
        search_cols: tuple[str, ...],
        extra: tuple[list[str], list[Any]],
        sort: str = "host",
        **kwargs: Any,
    ) -> dict[str, Any]:
        program = str(kwargs.get("program") or "google")
        q = str(kwargs.get("q") or "").strip()
        page = max(1, int(kwargs.get("page") or 1))
        page_size = min(100, max(10, int(kwargs.get("page_size") or 20)))
        where = ["program=?"]
        args: list[Any] = [program]
        clauses, extra_args = extra
        where.extend(clauses)
        args.extend(extra_args)
        if q:
            like = f"%{q}%"
            where.append("(" + " OR ".join(f"{col} LIKE ?" for col in search_cols) + ")")
            args.extend([like] * len(search_cols))
        allowed_sort = {
            "host": "host COLLATE NOCASE",
            "status": "status IS NULL, status, host",
            "title": "title COLLATE NOCASE",
        }
        order = allowed_sort.get(sort, "host COLLATE NOCASE")
        sql_where = " AND ".join(where)
        total = self._con.execute(f"SELECT COUNT(*) FROM {table} WHERE {sql_where}", args).fetchone()[0]
        items = [
            dict(row)
            for row in self._con.execute(
                f"SELECT {columns} FROM {table} WHERE {sql_where} ORDER BY {order} LIMIT ? OFFSET ?",
                [*args, page_size, (page - 1) * page_size],
            )
        ]
        return {"total": int(total), "page": page, "page_size": page_size, "items": items}

    def _tencent_hosts(self, **kwargs: Any) -> dict[str, Any]:
        if not self._tencent:
            return {"total": 0, "page": 1, "page_size": 20, "items": []}
        q = str(kwargs.get("q") or "").strip()
        page = max(1, int(kwargs.get("page") or 1))
        page_size = min(100, max(10, int(kwargs.get("page_size") or 20)))
        where = "1=1"
        args: list[Any] = []
        if q:
            where += " AND hostname LIKE ?"
            args.append(f"%{q}%")
        total = self._tencent.execute(f"SELECT COUNT(*) FROM hosts WHERE {where}", args).fetchone()[0]
        rows = self._tencent.execute(
            f"SELECT hostname AS host, root_domain, source, is_interesting FROM hosts WHERE {where} ORDER BY hostname LIMIT ? OFFSET ?",
            [*args, page_size, (page - 1) * page_size],
        ).fetchall()
        return {
            "total": int(total),
            "page": page,
            "page_size": page_size,
            "items": [
                {
                    "host": row["host"],
                    "in_scope": 1,
                    "probed": 0,
                    "live": 0,
                    "title": row["root_domain"] or "",
                    "webserver": "",
                    "dropped_reason": "",
                    "language": "",
                    "backend": "",
                    "frontend": "",
                    "url": f"https://{row['host']}/",
                    "sourcemap": 0,
                    "jscrawl": 0,
                    "trailmark": 0,
                }
                for row in rows
            ],
        }

    def _tencent_http(self, **kwargs: Any) -> dict[str, Any]:
        if not self._tencent:
            return {"total": 0, "page": 1, "page_size": 20, "items": []}
        q = str(kwargs.get("q") or "").strip()
        page = max(1, int(kwargs.get("page") or 1))
        page_size = min(100, max(10, int(kwargs.get("page_size") or 20)))
        where = "1=1"
        args: list[Any] = []
        if q:
            where += " AND (hostname LIKE ? OR url LIKE ? OR title LIKE ? OR server_header LIKE ?)"
            args.extend([f"%{q}%"] * 4)
        status = kwargs.get("status")
        if status not in (None, "", "all"):
            where += " AND status_code=?"
            args.append(int(status))
        total = self._tencent.execute(f"SELECT COUNT(*) FROM endpoints WHERE {where}", args).fetchone()[0]
        rows = self._tencent.execute(
            f"""
            SELECT url, hostname AS host, status_code AS status, title, server_header AS webserver,
                   path, tech FROM endpoints WHERE {where} ORDER BY hostname LIMIT ? OFFSET ?
            """,
            [*args, page_size, (page - 1) * page_size],
        ).fetchall()
        items = []
        for row in rows:
            items.append(
                {
                    "url": row["url"],
                    "host": row["host"],
                    "status": row["status"],
                    "title": row["title"] or "",
                    "webserver": row["webserver"] or "",
                    "path": row["path"] or "/",
                    "path_depth": len([p for p in str(row["path"] or "").split("/") if p]),
                    "tech": row["tech"] or "",
                    "language": "",
                    "backend": "",
                    "frontend": "",
                    "oss": "",
                    "infra": "",
                }
            )
        return {"total": int(total), "page": page, "page_size": page_size, "items": items}

    def _tencent_stack(self, **kwargs: Any) -> dict[str, Any]:
        if not self._tencent:
            return {"total": 0, "page": 1, "page_size": 20, "items": []}
        q = str(kwargs.get("q") or "").strip()
        page = max(1, int(kwargs.get("page") or 1))
        page_size = min(100, max(10, int(kwargs.get("page_size") or 20)))
        where = "1=1"
        args: list[Any] = []
        if q:
            where += " AND (hostname LIKE ? OR value LIKE ? OR kind LIKE ?)"
            args.extend([f"%{q}%"] * 3)
        total = self._tencent.execute(
            f"SELECT COUNT(DISTINCT hostname) FROM fingerprints WHERE {where}", args
        ).fetchone()[0]
        hosts = [
            row[0]
            for row in self._tencent.execute(
                f"SELECT DISTINCT hostname FROM fingerprints WHERE {where} ORDER BY hostname LIMIT ? OFFSET ?",
                [*args, page_size, (page - 1) * page_size],
            )
        ]
        items = []
        for host in hosts:
            kinds: dict[str, list[str]] = defaultdict(list)
            for row in self._tencent.execute(
                "SELECT kind, value FROM fingerprints WHERE hostname=? LIMIT 40", (host,)
            ):
                kinds[str(row["kind"] or "")].append(str(row["value"] or ""))
            items.append(
                {
                    "host": host,
                    "url": f"https://{host}/",
                    "status": None,
                    "webserver": _join(kinds.get("server", kinds.get("webserver", []))),
                    "language": _join(kinds.get("language", [])),
                    "backend": _join(kinds.get("framework", kinds.get("backend", []))),
                    "frontend": _join(kinds.get("frontend", [])),
                    "oss": _join(kinds.get("product", kinds.get("oss", []))),
                    "infra": _join(kinds.get("cdn", kinds.get("waf", []))),
                    "tech": _join(sum(kinds.values(), [])[:12]),
                }
            )
        return {"total": int(total), "page": page, "page_size": page_size, "items": items}

    def _tencent_detail(self, host: str) -> dict[str, Any] | None:
        if not self._tencent:
            return None
        row = self._tencent.execute("SELECT * FROM hosts WHERE hostname=?", (host,)).fetchone()
        if not row:
            return None
        urls = [
            {
                "url": item["url"],
                "host": host,
                "status": item["status_code"],
                "title": item["title"] or "",
                "webserver": item["server_header"] or "",
                "path": item["path"] or "/",
                "tech": item["tech"] or "",
            }
            for item in self._tencent.execute(
                "SELECT url, status_code, title, server_header, path, tech FROM endpoints WHERE hostname=? LIMIT 80",
                (host,),
            )
        ]
        fps = [
            {"kind": item["kind"], "value": item["value"]}
            for item in self._tencent.execute(
                "SELECT kind, value FROM fingerprints WHERE hostname=? LIMIT 40", (host,)
            )
        ]
        return {
            "host": {
                "program": "tencent",
                "host": host,
                "in_scope": 1,
                "url": f"https://{host}/",
                "title": row["root_domain"] or "",
                "language": _join([x["value"] for x in fps if x["kind"] == "language"]),
                "webserver": _join([x["value"] for x in fps if x["kind"] in {"server", "webserver"}]),
            },
            "urls": urls,
            "fingerprints": fps,
        }

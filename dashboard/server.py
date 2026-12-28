"""Password-protected findings dashboard. Local HTTP only."""

from __future__ import annotations

import json
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

from dashboard.auth import (
    LoginGate,
    SESSION_TTL_SECONDS,
    check_password,
    clear_cookie_header,
    cookie_header,
    load_or_create_password,
    parse_session,
    session_secret,
    sign_session,
    token_from_cookie,
)
from dashboard.asset_index import AssetIndex
from dashboard.finding_md import compose_finding_markdown, markdown_filename, restore_poc_text
from dashboard.indexer import FindingsIndex
from config import repo_path
from dashboard.programs import program_list

REPO_ROOT = Path(__file__).resolve().parent.parent
STATIC_DIR = Path(__file__).resolve().parent / "static"
DEFAULT_PORT = int(os.getenv("DASHBOARD_PORT", "8788"))
INDEX_PATH = repo_path(os.getenv("DASHBOARD_INDEX", "dashboard/data/index.sqlite"))
ASSETS_PATH = repo_path(os.getenv("DASHBOARD_ASSETS", "dashboard/data/assets.sqlite"))
SECRET_PATH = repo_path(os.getenv("DASHBOARD_SECRET", "dashboard/data/.secret"))
OUTPUT_ROOT = repo_path(os.getenv("DASHBOARD_OUTPUT", "output"))
REFRESH_SECONDS = int(os.getenv("DASHBOARD_REFRESH_SECONDS", "90"))
ASSET_REFRESH_SECONDS = int(os.getenv("DASHBOARD_ASSET_REFRESH_SECONDS", "300"))


class LocalServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def handle_error(self, request, client_address) -> None:
        import traceback
        traceback.print_exc()


def _json_bytes(payload: Any, status: int = 200) -> tuple[int, bytes, str]:
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    return status, body, "application/json; charset=utf-8"


class DashboardHandler(BaseHTTPRequestHandler):
    index: FindingsIndex
    assets: AssetIndex
    password: str
    secret: bytes
    gate: LoginGate
    started_at: float
    listen_port: int = DEFAULT_PORT

    def log_message(self, fmt: str, *args: Any) -> None:
        return

    def _authed(self) -> bool:
        token = token_from_cookie(self.headers.get("Cookie", ""))
        return parse_session(self.secret, token)

    def _send(self, status: int, body: bytes, content_type: str, extra: list[tuple[str, str]] | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        if extra:
            for key, value in extra:
                self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _read_json(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b""
        if not raw:
            return {}
        ctype = self.headers.get("Content-Type", "")
        if "application/json" in ctype:
            try:
                data = json.loads(raw.decode("utf-8"))
                return data if isinstance(data, dict) else {}
            except Exception:
                return {}
        parsed = parse_qs(raw.decode("utf-8", "ignore"))
        return {key: values[-1] for key, values in parsed.items()}

    def do_HEAD(self) -> None:
        self.do_GET()

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = unquote(parsed.path)
        if path == "/healthz":
            status, body, ctype = _json_bytes({"ok": True, "indexed": self.index.count()})
            self._send(status, body, ctype)
            return
        if path == "/access.json":
            status, body, ctype = _json_bytes(
                {
                    "port": self.listen_port,
                    "https": False,
                    "urls": [f"http://127.0.0.1:{self.listen_port}/"],
                }
            )
            self._send(status, body, ctype)
            return
        if path.startswith("/static/"):
            self._static(path[len("/static/") :])
            return
        if path == "/login":
            self._static_file("login.html", "text/html; charset=utf-8")
            return
        if path == "/logout":
            self._send(302, b"", "text/plain", [("Set-Cookie", clear_cookie_header()), ("Location", "/login")])
            return
        if not self._authed():
            if path.startswith("/api/"):
                status, body, ctype = _json_bytes({"error": "auth_required"}, 401)
                self._send(status, body, ctype)
                return
            self._send(302, b"", "text/plain", [("Location", "/login")])
            return
        if path in {"/", "/index.html"}:
            self._static_file("index.html", "text/html; charset=utf-8")
            return
        if path == "/api/meta":
            status, body, ctype = _json_bytes(
                {
                    "indexed": self.index.count(),
                    "refresh": self.index.last_refresh,
                    "uptime_seconds": int(time.time() - self.started_at),
                }
            )
            self._send(status, body, ctype)
            return
        if path == "/api/facets":
            status, body, ctype = _json_bytes(self.index.facets())
            self._send(status, body, ctype)
            return
        if path == "/api/analytics":
            query = parse_qs(parsed.query)
            status, body, ctype = _json_bytes(
                self.index.analytics(
                    q=query.get("q", [""])[0],
                    severities=[part for part in query.get("severity", [""])[0].split(",") if part],
                    min_score=_opt_int(query.get("min_score", [None])[0]),
                    max_score=_opt_int(query.get("max_score", [None])[0]),
                    domain=query.get("domain", [""])[0],
                    vuln_type=query.get("type", [""])[0],
                    status=[part for part in query.get("status", [""])[0].split(",") if part],
                    verification=[part for part in query.get("verification", [""])[0].split(",") if part],
                )
            )
            self._send(status, body, ctype)
            return
        if path == "/api/findings":
            query = parse_qs(parsed.query)
            result = self.index.query(
                q=query.get("q", [""])[0],
                severities=[part for part in query.get("severity", [""])[0].split(",") if part],
                min_score=_opt_int(query.get("min_score", [None])[0]),
                max_score=_opt_int(query.get("max_score", [None])[0]),
                domain=query.get("domain", [""])[0],
                vuln_type=query.get("type", [""])[0],
                status=[part for part in query.get("status", [""])[0].split(",") if part],
                verification=[part for part in query.get("verification", [""])[0].split(",") if part],
                page=int(query.get("page", ["1"])[0] or 1),
                page_size=int(query.get("page_size", ["20"])[0] or 20),
                sort=query.get("sort", ["score_desc"])[0],
            )
            status, body, ctype = _json_bytes(result)
            self._send(status, body, ctype)
            return
        if path.startswith("/api/findings/"):
            raw = path.rsplit("/", 1)[-1]
            as_md = raw.endswith(".md")
            uid = raw[:-3] if as_md else raw
            item = self.index.get(uid)
            if not item:
                status, body, ctype = _json_bytes({"error": "not_found"}, 404)
                self._send(status, body, ctype)
                return
            detail = _public_detail(item)
            if as_md:
                body = str(detail.get("markdown") or "").encode("utf-8")
                extra = [
                    ("Content-Disposition", f'attachment; filename="{markdown_filename(detail)}"'),
                    ("Cache-Control", "no-store"),
                ]
                self._send(200, body, "text/markdown; charset=utf-8", extra)
                return
            status, body, ctype = _json_bytes({"item": detail})
            self._send(status, body, ctype)
            return
        if path == "/api/programs":
            status, body, ctype = _json_bytes(
                {
                    "programs": program_list(),
                    "assets_refresh": self.assets.last_refresh,
                    "findings": self.index.count(),
                }
            )
            self._send(status, body, ctype)
            return
        if path.startswith("/api/assets/"):
            status, body, ctype = self._assets_api(path, parse_qs(parsed.query))
            self._send(status, body, ctype)
            return
        self._send(404, b"not found", "text/plain; charset=utf-8")

    def _assets_api(self, path: str, query: dict[str, list[str]]) -> tuple[int, bytes, str]:
        program = query.get("program", ["google"])[0] or "google"
        q = query.get("q", [""])[0]
        page = int(query.get("page", ["1"])[0] or 1)
        page_size = int(query.get("page_size", ["20"])[0] or 20)
        sort = query.get("sort", ["host"])[0]
        common = {
            "program": program,
            "q": q,
            "page": page,
            "page_size": page_size,
            "sort": sort,
            "status": query.get("status", [""])[0],
            "live": query.get("live", [""])[0],
            "probed": query.get("probed", [""])[0],
            "in_scope": query.get("in_scope", [""])[0],
            "l2l3": query.get("l2l3", [""])[0],
            "language": query.get("language", [""])[0],
            "backend": query.get("backend", [""])[0],
            "frontend": query.get("frontend", [""])[0],
            "webserver": query.get("webserver", [""])[0],
            "sourcemap": query.get("sourcemap", [""])[0],
            "trailmark": query.get("trailmark", [""])[0],
            "has_aaaa": query.get("has_aaaa", [""])[0],
        }
        if path == "/api/assets/overview":
            return _json_bytes(self.assets.overview(program))
        if path == "/api/assets/hosts":
            return _json_bytes(self.assets.query_hosts(**common))
        if path == "/api/assets/http":
            return _json_bytes(self.assets.query_http(**common))
        if path == "/api/assets/stack":
            return _json_bytes(self.assets.query_stack(**common))
        if path == "/api/assets/scans":
            return _json_bytes(self.assets.query_scans(**common))
        if path == "/api/assets/host":
            host = query.get("host", [""])[0]
            detail = self.assets.host_detail(program, host)
            if not detail:
                return _json_bytes({"error": "not_found"}, 404)
            return _json_bytes(detail)
        return _json_bytes({"error": "not_found"}, 404)

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path == "/api/assets/refresh":
            if not self._authed():
                status, body, ctype = _json_bytes({"error": "auth_required"}, 401)
                self._send(status, body, ctype)
                return
            summary = self.assets.refresh(force=True)
            status, body, ctype = _json_bytes({"ok": True, **summary})
            self._send(status, body, ctype)
            return
        if parsed.path != "/login":
            self._send(404, b"not found", "text/plain; charset=utf-8")
            return
        allowed, wait = self.gate.allow()
        if not allowed:
            status, body, ctype = _json_bytes({"error": "locked", "retry_in": wait}, 429)
            self._send(status, body, ctype)
            return
        payload = self._read_json()
        provided = str(payload.get("password") or "")
        if not check_password(self.password, provided):
            self.gate.fail()
            status, body, ctype = _json_bytes({"error": "bad_password"}, 401)
            self._send(status, body, ctype)
            return
        token = sign_session(self.secret, int(time.time()) + SESSION_TTL_SECONDS)
        status, body, ctype = _json_bytes({"ok": True})
        self._send(status, body, ctype, [("Set-Cookie", cookie_header(token))])

    def _static(self, rel: str) -> None:
        name = Path(rel).name
        mapping = {
            "app.css": "text/css; charset=utf-8",
            "app.js": "text/javascript; charset=utf-8",
            "assets.js": "text/javascript; charset=utf-8",
            "login.html": "text/html; charset=utf-8",
            "index.html": "text/html; charset=utf-8",
        }
        if name not in mapping:
            self._send(404, b"not found", "text/plain; charset=utf-8")
            return
        self._static_file(name, mapping[name])

    def _static_file(self, name: str, content_type: str) -> None:
        path = STATIC_DIR / name
        if not path.is_file():
            self._send(404, b"missing", "text/plain; charset=utf-8")
            return
        body = path.read_bytes()
        extra = [("Cache-Control", "no-cache")]
        self._send(200, body, content_type, extra)


def _opt_int(value: Any) -> int | None:
    if value in (None, "", "null"):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _public_detail(item: dict[str, Any]) -> dict[str, Any]:
    keep = {
        "uid",
        "project",
        "domain",
        "site_url",
        "run_id",
        "scanned_at",
        "vuln_type",
        "severity",
        "score",
        "file_path",
        "analysis_status",
        "verification_status",
        "exploitable",
        "entry_url",
        "visit_url",
        "demo_url",
        "demo_input",
        "input_source",
        "output_sink",
        "root_cause",
        "trigger_path",
        "poc",
        "reasoning",
        "verification_summary",
        "sink",
        "sink_kind",
        "workspace",
        "local_repro",
        "rule_id",
    }
    public = {key: item.get(key) for key in keep}
    public["poc_display"] = restore_poc_text(public.get("poc"))
    public["markdown"] = compose_finding_markdown(public)
    return public


def _refresh_loop(index: FindingsIndex, assets: AssetIndex, stop: threading.Event) -> None:
    last_assets = 0.0
    while not stop.wait(REFRESH_SECONDS):
        try:
            index.refresh()
        except Exception:
            pass
        if time.time() - last_assets >= ASSET_REFRESH_SECONDS:
            try:
                assets.refresh()
                last_assets = time.time()
            except Exception:
                continue


def run(host: str = "127.0.0.1", port: int = DEFAULT_PORT) -> LocalServer:
    password = load_or_create_password(SECRET_PATH)
    secret = session_secret(SECRET_PATH, password)
    index = FindingsIndex(OUTPUT_ROOT, INDEX_PATH)
    assets = AssetIndex(ASSETS_PATH)
    print("[dashboard] indexing findings…", flush=True)
    summary = index.refresh()
    print(
        f"[dashboard] index ready sources={summary.get('sources')} rows={summary.get('total')} "
        f"stale={summary.get('stale')} {summary.get('seconds')}s",
        flush=True,
    )
    print("[dashboard] indexing assets…", flush=True)
    asset_summary = assets.refresh()
    print(
        f"[dashboard] assets ready hosts={asset_summary.get('hosts')} urls={asset_summary.get('urls')} "
        f"{asset_summary.get('seconds')}s skipped={asset_summary.get('skipped')}",
        flush=True,
    )
    handler = DashboardHandler
    handler.index = index
    handler.assets = assets
    handler.password = password
    handler.secret = secret
    handler.gate = LoginGate()
    handler.started_at = time.time()
    handler.listen_port = port
    server = LocalServer((host, port), handler)
    stop = threading.Event()
    thread = threading.Thread(target=_refresh_loop, args=(index, assets, stop), daemon=True)
    thread.start()
    server.refresh_stop = stop  # type: ignore[attr-defined]
    return server


def main() -> None:
    port = DEFAULT_PORT
    server = run(port=port)
    print(f"[dashboard] http://127.0.0.1:{port}/", flush=True)
    print("[dashboard] login password is in dashboard/data/.secret (DASHBOARD_PASSWORD overrides)", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        stop = getattr(server, "refresh_stop", None)
        if stop:
            stop.set()
        server.server_close()


if __name__ == "__main__":
    main()

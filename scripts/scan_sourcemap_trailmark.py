#!/usr/bin/env python3
"""对已经还原好的站点目录跑客户端检测漏斗。

跳过 RapidDNS / httpx / SourceMap 提取，只做漏洞检测。
Trailmark 完成标记 .trailmark_scan_done；CodeQL 完成标记 .codeql_scan_done。
两者都不覆盖 .client_scan_done。
"""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SOURCEMAP_ROOT = REPO_ROOT / "sourcemap_output"
MARKERS = {
    "trailmark": ".trailmark_scan_done",
    "codeql": ".codeql_scan_done",
}
JS_SUFFIXES = {".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"}
_JS_HINTS = (
    b"function",
    b"=>",
    b"var ",
    b"let ",
    b"const ",
    b"import ",
    b"export ",
    b"webpack",
    b"document.",
    b"window.",
)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Scan restored site dirs with Trailmark or CodeQL (no enum/httpx/sourcemap steps)."
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=DEFAULT_SOURCEMAP_ROOT,
        help="site-dir root (each child dir is one site)",
    )
    parser.add_argument(
        "--engine",
        choices=("codeql", "trailmark"),
        default="codeql",
        help="Analyzer engine passed to main.py --client. Default is CodeQL.",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=0,
        help="Only process the first N unfinished sites",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Re-scan even if the engine done marker exists",
    )
    parser.add_argument(
        "--drop-codeql-db",
        action="store_true",
        help="Delete the newest output/<site>/*/codeql-db after a successful CodeQL scan",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print sites that would be scanned and exit",
    )
    return parser.parse_args()


def iter_sites(root: Path) -> list[Path]:
    if not root.is_dir():
        return []
    return sorted(path for path in root.iterdir() if path.is_dir() and not path.name.startswith("."))


def _file_looks_like_js(path: Path) -> bool:
    if path.suffix.lower() not in JS_SUFFIXES:
        return False
    try:
        size = path.stat().st_size
    except OSError:
        return False
    if size < 80:
        return False
    try:
        head = path.read_bytes()[:8000].lstrip()
    except OSError:
        return False
    if head.startswith((b"{", b"[")) and b"function" not in head and b"=>" not in head:
        return False
    if any(token in head for token in _JS_HINTS):
        return True
    return size > 2000 and (b"=" in head or b"(" in head)


def _has_js(site: Path, *, strict: bool = False) -> bool:
    js_dir = site / "js"
    candidates = []
    if js_dir.is_dir():
        candidates = [path for path in js_dir.iterdir() if path.is_file() and path.suffix.lower() in JS_SUFFIXES]
    if not candidates:
        candidates = [path for path in site.rglob("*") if path.is_file() and path.suffix.lower() in JS_SUFFIXES]
    if not candidates:
        return False
    if not strict:
        return True
    return any(_file_looks_like_js(path) for path in candidates)


def site_ready(site: Path, require_js: bool) -> bool:
    """CodeQL needs JavaScript in the restored tree. Trailmark accepts the directory as-is."""
    if require_js:
        return _has_js(site)
    return True


def drop_latest_codeql_db(site_name: str) -> None:
    project = REPO_ROOT / "output" / site_name
    if not project.is_dir():
        return
    runs = sorted((path for path in project.iterdir() if path.is_dir()), key=lambda path: path.name, reverse=True)
    for run in runs:
        db = run / "codeql-db"
        if db.is_dir():
            shutil.rmtree(db, ignore_errors=True)
            print(f"    [disk] dropped {db}", flush=True)
            return


def main() -> int:
    args = parse_args()
    root = args.root.resolve()
    marker_name = MARKERS[args.engine]
    require_js = args.engine == "codeql"
    sites = iter_sites(root)
    pending: list[Path] = []
    skipped = 0
    skipped_empty = 0
    for site in sites:
        marker = site / marker_name
        if marker.is_file() and not args.force:
            skipped += 1
            continue
        if not site_ready(site, require_js=require_js):
            skipped_empty += 1
            continue
        if require_js and not _has_js(site, strict=True):
            skipped_empty += 1
            continue
        pending.append(site)
    if args.limit > 0:
        pending = pending[: args.limit]

    print(f"[*] root: {root}")
    print(f"[*] engine={args.engine} marker={marker_name}")
    print(f"[*] sites={len(sites)} skipped_done={skipped} skipped_empty={skipped_empty} pending={len(pending)}")
    if args.dry_run:
        for site in pending[:50]:
            print(f"    {site.name}")
        if len(pending) > 50:
            print(f"    ... {len(pending) - 50} more")
        return 0

    failed: list[str] = []
    ok_n = 0
    for idx, site in enumerate(pending, start=1):
        print(f"\n[{idx}/{len(pending)}] {args.engine} scan {site.name}", flush=True)
        cmd = [
            sys.executable,
            "-u",
            str(REPO_ROOT / "main.py"),
            "--client",
            "--engine",
            args.engine,
            str(site),
        ]
        result = subprocess.run(cmd, cwd=str(REPO_ROOT))
        if result.returncode == 0:
            (site / marker_name).write_text("done\n", encoding="utf-8")
            ok_n += 1
            if args.engine == "codeql" and args.drop_codeql_db:
                drop_latest_codeql_db(site.name)
        elif result.returncode == 3:
            failed.append(site.name)
            print(f"    [-] failed {site.name} exit=3")
            print("    [-] Jev/DeepSeek/analyzer unavailable; stopping batch so remaining sites are not marked done")
            print(f"\n[Summary] pending={len(pending)} ok={ok_n} failed={len(failed)} aborted=1")
            if failed:
                print("[Failed] " + ", ".join(failed[:30]))
            return 3
        else:
            failed.append(site.name)
            print(f"    [-] failed {site.name} exit={result.returncode}")

    print(f"\n[Summary] pending={len(pending)} ok={ok_n} failed={len(failed)}")
    if failed:
        print("[Failed] " + ", ".join(failed[:30]))
        if args.engine == "trailmark":
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

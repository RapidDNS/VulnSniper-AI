#!/usr/bin/env python3
"""Batch-scan direct child directories as independent client-side sites."""

from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUTPUT_ROOT = REPO_ROOT / "output"


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Scan each direct child directory under source-root as an independent site."
    )
    parser.add_argument("source_root", type=Path, help="Directory whose direct child dirs are sites")
    parser.add_argument(
        "--output-root",
        type=Path,
        default=DEFAULT_OUTPUT_ROOT,
        help="Workspace output root used to detect already-scanned sites",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Scan sites even if an existing Vulnerability_Report.md is found",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=0,
        help="Only process the first N sites after filtering",
    )
    return parser.parse_args()


def has_report(output_root: Path, site_name: str) -> bool:
    project_dir = output_root / site_name
    if not project_dir.is_dir():
        return False
    return any((run_dir / "Vulnerability_Report.md").is_file() for run_dir in project_dir.iterdir() if run_dir.is_dir())


def iter_sites(source_root: Path) -> list[Path]:
    return sorted(path for path in source_root.iterdir() if path.is_dir())


def main() -> int:
    args = parse_args()
    source_root = args.source_root.resolve()
    output_root = args.output_root.resolve()

    if not source_root.is_dir():
        print(f"[Error] source_root does not exist: {source_root}")
        return 1

    sites = iter_sites(source_root)
    if args.limit > 0:
        sites = sites[: args.limit]

    total = len(sites)
    print(f"[Info] source_root={source_root}")
    print(f"[Info] total_directories={total}")

    processed = 0
    skipped = 0
    failed: list[str] = []

    for index, site_dir in enumerate(sites, start=1):
        site_name = site_dir.name
        if not args.force and has_report(output_root, site_name):
            skipped += 1
            print(f"[Skip] ({index}/{total}) {site_name} already has report")
            continue

        print(f"[Run] ({index}/{total}) scanning {site_dir}")
        cmd = [sys.executable, str(REPO_ROOT / "main.py"), "--client", str(site_dir)]
        result = subprocess.run(cmd, cwd=REPO_ROOT)
        if result.returncode == 0:
            processed += 1
            print(f"[Done] ({index}/{total}) {site_name}")
            continue

        failed.append(site_name)
        print(f"[Fail] ({index}/{total}) {site_name} exit_code={result.returncode}")

    print(
        f"[Summary] total={total} processed={processed} skipped={skipped} failed={len(failed)}"
    )
    if failed:
        print("[Summary] failed_sites=")
        for site_name in failed:
            print(site_name)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

import argparse
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[1]


def _now_slug() -> str:
    return time.strftime("%Y%m%d_%H%M%S", time.localtime())


def _list_targets(root: Path) -> list[Path]:
    if not root.is_dir():
        raise FileNotFoundError(f"target root not found: {root}")
    targets = [p for p in root.iterdir() if p.is_dir()]
    targets.sort(key=lambda p: p.name)
    return targets


def _safe_name(value: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9_.-]+", "_", value.strip())
    return cleaned[:180] if cleaned else "unknown"


def _parse_workspace_path(output_text: str) -> str | None:
    m = re.search(r"工作区已创建:\s*(/[^ \n\r\t]+)", output_text)
    if m:
        return m.group(1)
    m = re.search(r"Workspace created:\s*(/[^ \n\r\t]+)", output_text)
    if m:
        return m.group(1)
    return None


def _run_one(
    source_dir: Path,
    *,
    python_exe: str,
    main_py: Path,
    out_dir: Path,
    mode: str,
    respect_scan_mode: bool,
    respect_query_profile: bool,
    fetch_osv: bool,
) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)
    log_path = out_dir / f"{_safe_name(source_dir.name)}.log"
    started_at = time.time()

    args = [python_exe, "-u", str(main_py), str(source_dir), f"--{mode}"]
    if respect_scan_mode:
        args.append("--respect-scan-mode")
    if respect_query_profile:
        args.append("--respect-query-profile")
    if fetch_osv:
        args.append("--fetch-osv")

    proc = subprocess.Popen(
        args,
        cwd=str(REPO_ROOT),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        env=os.environ.copy(),
    )
    captured = []
    with log_path.open("w", encoding="utf-8", errors="ignore") as fp:
        assert proc.stdout is not None
        for line in proc.stdout:
            fp.write(line)
            captured.append(line)
    rc = proc.wait()
    ended_at = time.time()
    text_output = "".join(captured[-5000:])
    workspace = _parse_workspace_path(text_output)
    return {
        "source_dir": str(source_dir),
        "target_name": source_dir.name,
        "return_code": rc,
        "workspace_path": workspace,
        "log_path": str(log_path),
        "started_at": started_at,
        "ended_at": ended_at,
        "duration_seconds": round(ended_at - started_at, 3),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "target_root",
        nargs="?",
        default=str(REPO_ROOT / "sourcemap_output"),
        help="Root directory containing one target folder per site",
    )
    parser.add_argument("--mode", choices=["client", "server", "all"], default="client")
    parser.add_argument("--respect-scan-mode", action="store_true", default=True)
    parser.add_argument("--no-respect-scan-mode", action="store_false", dest="respect_scan_mode")
    parser.add_argument("--respect-query-profile", action="store_true", default=True)
    parser.add_argument("--no-respect-query-profile", action="store_false", dest="respect_query_profile")
    parser.add_argument("--fetch-osv", action="store_true", default=False)
    parser.add_argument("--limit", type=int, default=0)
    parser.add_argument("--include", type=str, default="")
    parser.add_argument("--exclude", type=str, default="")
    parser.add_argument("--output-dir", type=str, default="")
    args = parser.parse_args()

    root = Path(args.target_root).resolve()
    include_re = re.compile(args.include) if args.include else None
    exclude_re = re.compile(args.exclude) if args.exclude else None

    output_dir = Path(args.output_dir).resolve() if args.output_dir else (REPO_ROOT / "batch_runs" / _now_slug())
    output_dir.mkdir(parents=True, exist_ok=True)
    runs_path = output_dir / "runs.jsonl"

    targets = _list_targets(root)
    selected = []
    for p in targets:
        name = p.name
        if include_re and not include_re.search(name):
            continue
        if exclude_re and exclude_re.search(name):
            continue
        selected.append(p)
    if args.limit and args.limit > 0:
        selected = selected[: args.limit]

    python_exe = sys.executable
    main_py = REPO_ROOT / "main.py"
    if not main_py.is_file():
        raise FileNotFoundError(f"main.py not found under repo root: {REPO_ROOT}")

    meta = {
        "started_at": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime()),
        "repo_root": str(REPO_ROOT),
        "target_root": str(root),
        "mode": args.mode,
        "respect_scan_mode": bool(args.respect_scan_mode),
        "respect_query_profile": bool(args.respect_query_profile),
        "fetch_osv": bool(args.fetch_osv),
        "limit": int(args.limit or 0),
        "include": args.include,
        "exclude": args.exclude,
        "selected_count": len(selected),
    }
    (output_dir / "batch_meta.json").write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")

    completed = 0
    with runs_path.open("a", encoding="utf-8") as fp:
        for target in selected:
            completed += 1
            print(f"[Batch] {completed}/{len(selected)} running {target.name}")
            record = _run_one(
                target,
                python_exe=python_exe,
                main_py=main_py,
                out_dir=output_dir / "logs",
                mode=args.mode,
                respect_scan_mode=bool(args.respect_scan_mode),
                respect_query_profile=bool(args.respect_query_profile),
                fetch_osv=bool(args.fetch_osv),
            )
            fp.write(json.dumps(record, ensure_ascii=False) + "\n")
            fp.flush()

    print(f"[Batch] completed. output_dir={output_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

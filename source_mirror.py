from __future__ import annotations

import os
import shutil
import time
from pathlib import Path
from typing import Any, Dict, Iterable

from config import SOURCE_EVAL_LIMITS, SOURCE_ROOT_INDICATOR_FILES
from source_profile import classify_finding_path


def _ensure_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)


def _iter_files(source_dir: Path, *, max_files: int, max_seconds: float) -> Iterable[Path]:
    count = 0
    start_ts = time.monotonic()
    for root, _, files in os.walk(source_dir):
        if time.monotonic() - start_ts > max_seconds:
            break
        root_path = Path(root)
        for fname in files:
            if time.monotonic() - start_ts > max_seconds:
                return
            count += 1
            if count > max_files:
                return
            yield root_path / fname


def build_source_mirror(
    source_dir: Path,
    mirror_dir: Path,
    *,
    include_path_categories: set[str],
    include_boundary_decisions: set[str] | None = None,
) -> Dict[str, Any]:
    limits = SOURCE_EVAL_LIMITS
    max_files = int(limits.get("max_walk_files", 20000))
    max_seconds = float(limits.get("max_mirror_seconds", 12))
    include_decisions = include_boundary_decisions or {"analyze"}

    included = 0
    skipped = 0
    errors = 0
    by_category: Dict[str, int] = {}
    by_decision: Dict[str, int] = {}
    truncated = False

    if mirror_dir.exists():
        for path in mirror_dir.rglob("*"):
            try:
                if path.is_symlink() or path.is_file():
                    path.unlink(missing_ok=True)
                elif path.is_dir():
                    continue
            except Exception:
                pass

    _ensure_dir(mirror_dir)

    for path in _iter_files(source_dir, max_files=max_files, max_seconds=max_seconds):
        try:
            rel = path.relative_to(source_dir).as_posix()
        except Exception:
            skipped += 1
            continue
        boundary = classify_finding_path(rel)
        category = str(boundary.get("path_category") or "unknown")
        decision = str(boundary.get("boundary_decision") or "unknown")
        by_category[category] = by_category.get(category, 0) + 1
        by_decision[decision] = by_decision.get(decision, 0) + 1

        should_include = False
        if path.name in SOURCE_ROOT_INDICATOR_FILES:
            should_include = True
        elif category in include_path_categories and decision in include_decisions:
            should_include = True

        if not should_include:
            skipped += 1
            continue

        target = mirror_dir / rel
        try:
            _ensure_dir(target.parent)
            if target.exists() or target.is_symlink():
                target.unlink(missing_ok=True)
            shutil.copy2(str(path), str(target))
            included += 1
        except Exception:
            errors += 1

    if included + skipped >= max_files:
        truncated = True

    return {
        "source_dir": str(source_dir),
        "mirror_dir": str(mirror_dir),
        "included_files": included,
        "skipped_files": skipped,
        "errors": errors,
        "truncated": truncated,
        "include_path_categories": sorted(include_path_categories),
        "include_boundary_decisions": sorted(include_decisions),
        "seen_by_path_category": dict(sorted(by_category.items(), key=lambda kv: (-kv[1], kv[0]))),
        "seen_by_boundary_decision": dict(sorted(by_decision.items(), key=lambda kv: (-kv[1], kv[0]))),
    }

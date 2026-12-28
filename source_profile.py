from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, Iterable, List

from config import (
    GENERATED_PATH_SEGMENTS,
    MINIFIED_FILE_MARKERS,
    PRE_AI_IGNORE_FILE_MARKERS,
    PRE_AI_IGNORE_PATH_SEGMENTS,
    SOURCE_EVAL_LIMITS,
    SOURCE_ROOT_INDICATOR_FILES,
    THIRD_PARTY_PATH_SEGMENTS,
)


JS_LIKE_SUFFIXES = {
    ".js",
    ".jsx",
    ".mjs",
    ".cjs",
    ".ts",
    ".tsx",
    ".vue",
    ".svelte",
}

IMPORT_RE = re.compile(
    r"""(?:import|export)\s+(?:[^'"]+?\s+from\s+)?['"](?P<path>\.[^'"]+)['"]"""
)
REQUIRE_RE = re.compile(r"""require\(\s*['"](?P<path>\.[^'"]+)['"]\s*\)""")


def _normalized_parts(path_value: str) -> List[str]:
    normalized = path_value.replace("\\", "/").lower()
    return [part for part in normalized.split("/") if part]


def _has_marker(filename: str, markers: Iterable[str]) -> bool:
    lower = filename.lower()
    return any(marker in lower for marker in markers)


def _matches_segment(parts: Iterable[str], keywords: Iterable[str]) -> str | None:
    keyword_set = {keyword.lower() for keyword in keywords}
    for part in parts:
        if part in keyword_set:
            return part
    return None


def _is_js_like(path: Path) -> bool:
    return path.suffix.lower() in JS_LIKE_SUFFIXES


def classify_input_root(source_dir: Path) -> str:
    normalized = str(source_dir).replace("\\", "/").lower()
    parts = _normalized_parts(normalized)
    if "sourcemap_output" in parts:
        return "sourcemap_recovered"
    if source_dir.joinpath("package.json").is_file():
        return "source_repository"
    if source_dir.joinpath("src").is_dir():
        return "source_repository"
    return "bundle_directory"


def _candidate_paths(base_path: Path) -> List[Path]:
    suffix = base_path.suffix.lower()
    if suffix:
        return [base_path]
    return [
        base_path,
        base_path.with_suffix(".js"),
        base_path.with_suffix(".jsx"),
        base_path.with_suffix(".ts"),
        base_path.with_suffix(".tsx"),
        base_path.with_suffix(".mjs"),
        base_path.with_suffix(".cjs"),
        base_path / "index.js",
        base_path / "index.ts",
        base_path / "index.tsx",
        base_path / "index.jsx",
        base_path / "index.mjs",
        base_path / "index.cjs",
    ]


def _iter_relative_imports(text: str) -> Iterable[str]:
    for pattern in (IMPORT_RE, REQUIRE_RE):
        for match in pattern.finditer(text):
            rel = (match.group("path") or "").strip()
            if rel.startswith("."):
                yield rel


def _assess_relative_imports(source_dir: Path, files: List[Path]) -> Dict[str, Any]:
    limits = SOURCE_EVAL_LIMITS
    max_files = int(limits.get("max_import_scan_files", 400))
    max_imports = int(limits.get("max_relative_import_checks", 5000))
    unresolved_samples: List[str] = []
    checked_files = 0
    checked_imports = 0
    unresolved_count = 0
    truncated = False

    for file_path in files:
        if checked_files >= max_files or checked_imports >= max_imports:
            truncated = True
            break
        try:
            text = file_path.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            continue
        checked_files += 1
        for rel_import in _iter_relative_imports(text):
            if checked_imports >= max_imports:
                truncated = True
                break
            checked_imports += 1
            base_path = (file_path.parent / rel_import).resolve()
            if any(candidate.exists() for candidate in _candidate_paths(base_path)):
                continue
            unresolved_count += 1
            if len(unresolved_samples) < 10:
                rel_file = file_path.relative_to(source_dir).as_posix()
                unresolved_samples.append(f"{rel_file}:{rel_import}")
        if truncated:
            break

    return {
        "checked_files": checked_files,
        "checked_imports": checked_imports,
        "unresolved_import_count": unresolved_count,
        "unresolved_import_samples": unresolved_samples,
        "import_scan_truncated": truncated,
    }


def _missing_dependency_signals(source_dir: Path, scan_profile: Dict[str, Any]) -> List[str]:
    signals: List[str] = []
    if int(scan_profile.get("package_files") or 0) == 0:
        signals.append("missing_root_indicators")
    if int(scan_profile.get("js_like_files") or 0) > 0 and int(scan_profile.get("source_candidate_files") or 0) == 0:
        signals.append("missing_source_candidates")

    unresolved_samples = scan_profile.get("unresolved_import_samples") or []
    prefix_counts: Dict[str, int] = {}
    for sample in unresolved_samples:
        try:
            _, rel_import = sample.split(":", 1)
        except ValueError:
            continue
        rel_import = rel_import.strip()
        rel_import = rel_import.lstrip("./")
        if rel_import.startswith("../"):
            rel_import = rel_import.lstrip("../")
        prefix = rel_import.split("/", 1)[0].strip()
        if not prefix:
            continue
        prefix_counts[prefix] = prefix_counts.get(prefix, 0) + 1
    for prefix, _ in sorted(prefix_counts.items(), key=lambda item: item[1], reverse=True)[:5]:
        signals.append(f"missing_import_prefix:{prefix}")

    if not source_dir.joinpath("src").is_dir() and int(scan_profile.get("source_candidate_files") or 0) > 0:
        signals.append("missing_src_directory")
    return signals


def evaluate_source_tree(source_dir: Path) -> Dict[str, Any]:
    input_kind = classify_input_root(source_dir)
    limits = SOURCE_EVAL_LIMITS
    max_walk_files = int(limits.get("max_walk_files", 20000))
    files_total = 0
    js_like_files = 0
    minified_files = 0
    third_party_files = 0
    generated_files = 0
    source_candidate_files = 0
    package_files = 0
    scanned_js_files: List[Path] = []
    walk_truncated = False

    for path in source_dir.rglob("*"):
        if not path.is_file():
            continue
        files_total += 1
        if files_total > max_walk_files:
            walk_truncated = True
            break

        rel_path = path.relative_to(source_dir).as_posix()
        classification = classify_finding_path(rel_path)
        if path.name in SOURCE_ROOT_INDICATOR_FILES:
            package_files += 1
        if _is_js_like(path):
            js_like_files += 1
            scanned_js_files.append(path)
        if classification["is_minified"]:
            minified_files += 1
        if classification["is_third_party"]:
            third_party_files += 1
        if classification["is_generated"]:
            generated_files += 1
        if classification["path_category"] == "source":
            source_candidate_files += 1

    import_stats = _assess_relative_imports(source_dir, scanned_js_files)
    unresolved_import_count = int(import_stats["unresolved_import_count"])
    checked_imports = int(import_stats["checked_imports"])
    unresolved_ratio = (unresolved_import_count / checked_imports) if checked_imports else 0.0
    minified_ratio = (minified_files / js_like_files) if js_like_files else 0.0
    third_party_ratio = (third_party_files / files_total) if files_total else 0.0
    source_ratio = (source_candidate_files / files_total) if files_total else 0.0

    notes: List[str] = []
    score = 100
    if input_kind == "bundle_directory":
        score -= 20
    if minified_ratio >= 0.5:
        score -= 35
        notes.append("压缩/混淆文件占比较高")
    elif minified_ratio >= 0.2:
        score -= 20
        notes.append("存在较多压缩文件")
    if unresolved_ratio >= 0.3:
        score -= 35
        notes.append("相对导入缺失较多，可能存在 sourcemap 还原不完整")
    elif unresolved_ratio >= 0.1:
        score -= 20
        notes.append("存在一定比例 unresolved import")
    elif unresolved_import_count > 0:
        score -= 10
        notes.append("存在少量 unresolved import")
    if third_party_ratio >= 0.4:
        score -= 10
        notes.append("第三方依赖/构建产物占比较高")
    if source_ratio < 0.15 and files_total > 0:
        score -= 10
        notes.append("业务源码占比较低")
    if files_total == 0 or js_like_files == 0:
        score = 0
        notes.append("未发现可分析的前端源码文件")
    score = max(0, min(100, score))

    if score == 0:
        recovery_status = "failed"
    elif score >= 75:
        recovery_status = "complete"
    elif score >= 45:
        recovery_status = "partial"
    else:
        recovery_status = "fragmented"

    if input_kind == "bundle_directory" and minified_ratio >= 0.6 and recovery_status == "complete":
        recovery_status = "partial"
    if walk_truncated:
        notes.append("源码目录过大，目录评估已按预算截断")
    if import_stats["import_scan_truncated"]:
        notes.append("import 完整性检查已按预算截断")

    if recovery_status == "failed":
        recommended_scan_mode = "candidate_only"
        query_profile = "minimal"
    elif recovery_status in {"fragmented", "partial"}:
        recommended_scan_mode = "degraded"
        query_profile = "bundle_friendly"
    elif input_kind == "bundle_directory":
        recommended_scan_mode = "degraded"
        query_profile = "bundle_friendly"
    else:
        recommended_scan_mode = "full"
        query_profile = "full"

    if recovery_status == "complete" and input_kind in {"source_repository", "sourcemap_recovered"}:
        input_tier = "A"
    elif input_kind == "bundle_directory" and minified_ratio >= 0.5:
        input_tier = "C"
    elif recovery_status in {"partial", "complete"}:
        input_tier = "B"
    else:
        input_tier = "C"

    if input_tier == "C" and recovery_status != "failed":
        recommended_scan_mode = "candidate_only"
        query_profile = "minimal"
        profile_override_note = "输入等级为 C（压缩/混淆 bundle 占比高或还原不完整），推荐仅输出候选风险与资产情报"
        if profile_override_note not in notes:
            notes.append(profile_override_note)

    tier_evidence_requirements: Dict[str, List[str]] = {
        "A": [
            "命中点附近源码片段 + 关键上下文闭环（可跨文件）",
            "明确输入是否外部可控/远程可达（路由/事件/消息来源）",
            "明确关键约束（鉴权、白名单、编码/净化、签名、随机性、作用域）",
        ],
        "B": [
            "命中点语义确认（危险操作/敏感数据）",
            "尽量补充输入来源与关键约束；若链路缺失，结论默认保守",
            "对动态拼接、未还原调用链的部分明确写出不确定性",
        ],
        "C": [
            "仅作为候选风险/情报线索输出",
            "不输出高置信可利用结论；需要后续真实运行时与版本确认",
            "优先产出依赖识别、API 资产与边界统计",
        ],
    }
    tier_default_explanations: Dict[str, str] = {
        "A": "输入较完整，可进行常规源码级研判，但仍需按证据链确认可控性与约束。",
        "B": "输入为 bundle/不完整还原，检测能力下降；结论需更保守并明确缺口，避免把未命中解释为安全。",
        "C": "输入高度压缩/混淆或残缺，主要输出候选风险与资产情报，不应给出源码级高置信漏洞结论。",
    }
    path_handling_matrix: Dict[str, Any] = {
        "categories": ["source", "third_party", "third_party_bundle", "third_party_minified", "generated", "pre_ignore"],
        "stages": {
            "codeql_db": {
                "default": "include_all",
                "respect_scan_mode_degraded": {"include_categories": ["source"], "include_boundary_decisions": ["analyze"]},
            },
            "queries": {
                "default": "run_selected_queries",
                "respect_query_profile": {"profiles": ["full", "bundle_friendly", "minimal"]},
            },
            "pre_ai_filter": {
                "default": {"ignore_boundary_decision": ["pre_ignore"]},
                "respect_scan_mode_non_full": {"ignore_boundary_decision": ["pre_ignore", "review_boundary"]},
            },
            "report": {"default": "retain_stats_and_boundaries"},
        },
    }

    profile = {
        "input_kind": input_kind,
        "input_tier": input_tier,
        "recovery_status": recovery_status,
        "recovery_score": score,
        "recommended_scan_mode": recommended_scan_mode,
        "query_profile_recommendation": query_profile,
        "files_total": files_total,
        "js_like_files": js_like_files,
        "minified_files": minified_files,
        "third_party_files": third_party_files,
        "generated_files": generated_files,
        "source_candidate_files": source_candidate_files,
        "package_files": package_files,
        "walk_truncated": walk_truncated,
        "unresolved_import_count": unresolved_import_count,
        "checked_imports": checked_imports,
        "checked_import_files": int(import_stats["checked_files"]),
        "import_scan_truncated": bool(import_stats["import_scan_truncated"]),
        "unresolved_import_samples": list(import_stats["unresolved_import_samples"]),
        "notes": notes,
        "evidence_requirements": tier_evidence_requirements.get(input_tier, []),
        "default_risk_explanation": tier_default_explanations.get(input_tier, ""),
        "path_handling_matrix": path_handling_matrix,
    }
    profile["missing_dependency_signals"] = _missing_dependency_signals(source_dir, profile)
    return profile


def classify_finding_path(file_path: str) -> Dict[str, Any]:
    normalized = file_path.replace("\\", "/")
    lower = normalized.lower()
    parts = _normalized_parts(lower)
    filename = parts[-1] if parts else lower
    segment_tokens: List[str] = []
    for part in parts:
        segment_tokens.extend(token for token in re.split(r"[-_.]+", part) if token)

    strict_minified_marker = ".min.js" if ".min.js" in filename else None
    bundle_marker = ".bundle.js" if ".bundle.js" in filename else None
    minified_marker = strict_minified_marker or bundle_marker or next(
        (marker for marker in MINIFIED_FILE_MARKERS if marker in filename),
        None,
    )
    third_party_segment = _matches_segment(parts, THIRD_PARTY_PATH_SEGMENTS)
    generated_segment = _matches_segment(parts, GENERATED_PATH_SEGMENTS)
    ignore_segment = _matches_segment(parts, PRE_AI_IGNORE_PATH_SEGMENTS)
    ignore_token = _matches_segment(segment_tokens, PRE_AI_IGNORE_PATH_SEGMENTS)
    ignore_marker = next((marker for marker in PRE_AI_IGNORE_FILE_MARKERS if marker in filename), None)

    path_category = "source"
    boundary_decision = "analyze"
    boundary_reason = ""
    is_minified = minified_marker is not None
    is_third_party = third_party_segment is not None
    is_generated = generated_segment is not None or filename.endswith(".d.ts")

    if is_third_party:
        if strict_minified_marker:
            path_category = "third_party_minified"
            boundary_reason = f"third_party_minified:{third_party_segment}"
        elif bundle_marker:
            path_category = "third_party_bundle"
            boundary_reason = f"third_party_bundle:{third_party_segment}"
        else:
            path_category = "third_party"
            boundary_reason = f"third_party:{third_party_segment}"
        boundary_decision = "review_boundary"
    elif is_generated:
        if bundle_marker or strict_minified_marker:
            path_category = "business_bundle"
            boundary_reason = f"business_bundle:{generated_segment or 'file_marker'}"
        else:
            path_category = "generated"
            boundary_reason = f"generated:{generated_segment or 'file_marker'}"
        boundary_decision = "review_boundary"
    elif bundle_marker:
        path_category = "business_bundle"
        boundary_decision = "review_boundary"
        boundary_reason = "business_bundle:file_marker"
    elif is_minified:
        path_category = "minified"
        boundary_decision = "review_boundary"
        boundary_reason = f"minified:{minified_marker}"

    if ignore_segment:
        boundary_decision = "pre_ignore"
        boundary_reason = f"path_segment:{ignore_segment}"
        if path_category == "source":
            path_category = "ignored_context"
    elif ignore_token:
        boundary_decision = "pre_ignore"
        boundary_reason = f"path_token:{ignore_token}"
        if path_category == "source":
            path_category = "ignored_context"
    elif ignore_marker:
        boundary_decision = "pre_ignore"
        boundary_reason = f"file_marker:{ignore_marker}"
        if path_category == "source":
            path_category = "ignored_context"

    return {
        "path_category": path_category,
        "boundary_decision": boundary_decision,
        "boundary_reason": boundary_reason,
        "is_minified": is_minified,
        "is_third_party": is_third_party,
        "is_generated": is_generated,
    }

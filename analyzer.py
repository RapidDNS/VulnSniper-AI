# analyzer.py
"""CodeQL 自动化提流模块（Static Analyzer）
封装 CodeQL CLI 的调用，提供构建数据库和运行查询的功能。
"""

import json
import os
import signal
import subprocess
from itertools import islice
from pathlib import Path
from typing import List, Dict, Any

from config import CODEQL_ANALYZE_TIMEOUT_SECONDS, CODEQL_CLI, CODEQL_QUERIES_DIR
from tools import PACKED_LINE_CHARS, window_long_line as _window_long_line

CODEQL_SEARCH_PATH = Path(__file__).parent / "codeql_repo"
QUERY_LIST_FILES = {
    "client": Path(__file__).parent / "selected_queries_client.txt",
    "server": Path(__file__).parent / "selected_queries_server.txt",
}


def _run_codeql(
    cmd: list[str],
    error_prefix: str,
    *,
    timeout: int | None = None,
) -> subprocess.CompletedProcess[str]:
    """执行 CodeQL CLI，并在失败时抛出带 stderr 的统一异常。"""
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    try:
        stdout, stderr = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        proc.wait()
        raise RuntimeError(f"{error_prefix}: timed out after {timeout}s")
    result = subprocess.CompletedProcess(cmd, proc.returncode or 0, stdout, stderr)
    if result.returncode != 0:
        detail = result.stderr.strip() or result.stdout.strip() or "unknown error"
        raise RuntimeError(f"{error_prefix}: {detail}")
    return result


def _ensure_finalized(db_path: Path) -> None:
    """兼容 CodeQL 在不同场景下“已 finalize / 未 finalize”两种行为。"""
    finalize_cmd = [
        CODEQL_CLI,
        "database",
        "finalize",
        str(db_path),
    ]
    try:
        _run_codeql(finalize_cmd, "CodeQL finalize failed")
    except RuntimeError as exc:
        if "already finalized" not in str(exc):
            raise


def _read_code_snippet(
    file_path: Path,
    start_line: int,
    end_line: int,
    context: int = 8,
    column: int | None = None,
) -> str:
    """读取命中附近代码片段。超长压缩行按命中列裁剪，避免 Jev 只看到行首 webpack 头。"""
    try:
        if not file_path.is_file():
            return ""
        max_line_chars = 400
        max_total_chars = 12000
        start = max(start_line - context, 1)
        end = max(end_line + context, start)
        snippet_lines = []
        total_chars = 0
        truncated = False
        with file_path.open("r", encoding="utf-8", errors="ignore") as f:
            for idx, line in enumerate(islice(f, start - 1, end), start=start):
                text = line.rstrip()
                if idx == start_line and len(text) > max_line_chars:
                    text = _window_long_line(text, column, max_line_chars)
                    truncated = True
                elif idx != start_line and len(text) > PACKED_LINE_CHARS:
                    text = f"[packed line omitted, {len(text)} chars]"
                    truncated = True
                elif len(text) > max_line_chars:
                    text = _window_long_line(text, None, max_line_chars)
                    truncated = True
                formatted = f"{idx:>4}: {text}"
                if total_chars + len(formatted) > max_total_chars:
                    remaining = max_total_chars - total_chars
                    if remaining > 0:
                        snippet_lines.append(formatted[:remaining] + " ...[snippet truncated]")
                    truncated = True
                    break
                snippet_lines.append(formatted)
                total_chars += len(formatted) + 1
        if truncated:
            snippet_lines.append("[Truncated] 代码片段已按长度限制裁剪，避免超大 bundle 影响分析稳定性。")
        return "\n".join(snippet_lines)
    except Exception:
        return ""


def build_database(source_dir: Path, db_path: Path) -> None:
    """使用 CodeQL CLI 构建数据库。
    参数:
        source_dir: 源码根目录
        db_path:   生成的 CodeQL 数据库路径
    """
    cmd = [
        CODEQL_CLI,
        "database",
        "create",
        str(db_path),
        "--language=javascript",  # 假设分析 Node.js/前端 JS
        f"--source-root={str(source_dir)}",
    ]
    # 使用 subprocess.run 捕获错误，抛出异常以便上层捕获
    _run_codeql(cmd, "CodeQL build failed")

    _ensure_finalized(db_path)


def select_query_manifest(
    query_mode: str,
    scan_profile: Dict[str, Any] | None = None,
    *,
    respect_profile: bool = False,
) -> Dict[str, Any]:
    selected_file = QUERY_LIST_FILES.get(query_mode)
    if selected_file is None:
        raise ValueError(f"Unsupported query mode: {query_mode}")

    recommendation = "full"
    if scan_profile and query_mode == "client":
        recommendation = str(scan_profile.get("query_profile_recommendation") or "full")

    recommended_candidates = []
    if respect_profile and query_mode == "client":
        if recommendation == "bundle_friendly":
            recommended_candidates.append(Path(__file__).parent / "selected_queries_client_bundle.txt")
        elif recommendation == "minimal":
            recommended_candidates.append(Path(__file__).parent / "selected_queries_client_minimal.txt")

    manifest_path = selected_file
    selection_reason = "default_manifest"
    for candidate in recommended_candidates:
        if candidate.is_file():
            manifest_path = candidate
            selection_reason = f"recommended:{recommendation}"
            break
    else:
        if not respect_profile and query_mode == "client" and recommendation != "full":
            selection_reason = f"profile_available_but_disabled:{recommendation}"
        elif recommended_candidates:
            selection_reason = f"fallback_default_missing:{recommendation}"

    return {
        "query_mode": query_mode,
        "manifest_path": manifest_path,
        "recommendation": recommendation,
        "selection_reason": selection_reason,
        "respect_profile": respect_profile,
    }


def run_queries(
    db_path: Path,
    query_mode: str,
    source_dir: Path,
    *,
    scan_profile: Dict[str, Any] | None = None,
    respect_profile: bool = False,
    manifest_path: Path | None = None,
) -> List[Dict[str, Any]]:
    """运行用户指定的 CodeQL 查询清单，返回解析后的 JSON 结果列表。
    query_mode 仅支持 client 或 server。
    """
    manifest_info = select_query_manifest(
        query_mode,
        scan_profile=scan_profile,
        respect_profile=respect_profile,
    )
    if manifest_path is not None:
        manifest_info = {
            **manifest_info,
            "manifest_path": manifest_path,
            "selection_reason": "custom_manifest",
        }
    selected_file = manifest_info["manifest_path"]
    query_args: List[str] = []

    if not selected_file.is_file():
        raise FileNotFoundError(f"Selected queries list not found: {selected_file}")

    with selected_file.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#"):
                # 完整路径为 codeql-queries/<relative>
                q_path = CODEQL_QUERIES_DIR / line
                if q_path.is_file():
                    query_args.append(str(q_path))
                else:
                    print(f"[Warning] Query file not found: {q_path}")

    if not query_args:
        raise RuntimeError(f"No valid queries found in {selected_file.name}. Analysis aborted.")

    output_file = db_path / "results.sarif"
    cmd = [
        CODEQL_CLI,
        "database",
        "analyze",
        "--format=sarifv2.1.0",
        "--output",
        str(output_file),
        str(db_path),
        f"--search-path={CODEQL_SEARCH_PATH}",
        *query_args,
    ]
    print(
        f"[Info] Executing {len(query_args)} selected CodeQL queries from {selected_file.name} "
        f"(recommendation={manifest_info['recommendation']}, reason={manifest_info['selection_reason']}, "
        f"timeout={CODEQL_ANALYZE_TIMEOUT_SECONDS}s)..."
    )
    try:
        _run_codeql(cmd, "CodeQL query run failed", timeout=CODEQL_ANALYZE_TIMEOUT_SECONDS)
    except RuntimeError as exc:
        # Some partially prepared databases can still surface here during recovery runs.
        if "needs to be finalized" not in str(exc):
            raise
        _ensure_finalized(db_path)
        _run_codeql(
            cmd,
            "CodeQL query rerun failed after finalize",
            timeout=CODEQL_ANALYZE_TIMEOUT_SECONDS,
        )

    # 读取 SARIF（JSON）
    try:
        with open(output_file, "r", encoding="utf-8") as f:
            sarif = json.load(f)
    except Exception as e:
        raise RuntimeError(f"Failed to read SARIF output: {e}")
    # 提取规则元信息（name/description/security-severity 等），作为后续 AI 研判的“先验提示”
    rule_meta: Dict[str, Dict[str, Any]] = {}
    for run in sarif.get("runs", []):
        tool = run.get("tool", {}) or {}
        driver = tool.get("driver", {}) or {}
        for rule in driver.get("rules", []) or []:
            rule_id = rule.get("id")
            if not rule_id:
                continue
            props = rule.get("properties", {}) or {}
            security_severity = props.get("security-severity")
            try:
                security_severity_value = float(security_severity) if security_severity is not None else None
            except Exception:
                security_severity_value = None
            rule_meta[rule_id] = {
                "rule_name": rule.get("name") or "",
                "rule_description": (rule.get("fullDescription") or {}).get("text", "") or "",
                "rule_level": ((rule.get("defaultConfiguration") or {}).get("level")) or "",
                "rule_security_severity": security_severity_value,
                "rule_precision": props.get("precision") or "",
            }

    # 简化：提取每个 result 的 location 信息作为代码路径切片
    findings = []
    for run in sarif.get("runs", []):
        for result in run.get("results", []):
            loc = result.get("locations", [{}])[0].get("physicalLocation", {})
            artifact = loc.get("artifactLocation", {})
            region = loc.get("region", {})
            file_path = artifact.get("uri", "")
            start_line = region.get("startLine", 0)
            end_line = region.get("endLine", start_line)
            absolute_file_path = (source_dir / file_path).resolve()
            rule_id = result.get("ruleId", "")
            meta = rule_meta.get(rule_id, {})
            findings.append({
                "file_path": file_path,
                "relative_file_path": file_path,
                "absolute_file_path": str(absolute_file_path),
                "source_root": str(source_dir),
                "query_mode": query_mode,
                "start_line": start_line,
                "end_line": end_line,
                "rule_id": rule_id,
                "message": result.get("message", {}).get("text", ""),
                "code_snippet": _read_code_snippet(absolute_file_path, start_line, end_line),
                **meta,
            })
    return findings

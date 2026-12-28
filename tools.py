# tools.py
"""本地感知工具集合，供 AI Agent 调用。
每个工具都返回字符串，便于在 ReAct 循环中作为 Observation 使用。
"""
import os
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import List

_IGNORE_DIRNAMES = {
    ".git",
    "node_modules",
}

_MAX_TOOL_LINE_CHARS = 800
# Hit line with a known column needs room for ident=source a few statements earlier.
_HIT_LINE_MAX_CHARS = 4000
_MAX_TOOL_OUTPUT_CHARS = 16000
# Minified webpack one-liners are 10k–8MB. Search still runs, but clips around the hit.
_MAX_SEARCH_LINE_CHARS = 2000
PACKED_LINE_CHARS = 2000
_MAX_READ_FILE_BYTES = 8 * 1024 * 1024
# Search any file we are willing to read. 2MB skipped Tesla/Tencent webpack bundles.
_MAX_SEARCH_FILE_BYTES_TEXT = _MAX_READ_FILE_BYTES
# Per-line cap for the `regex` engine. stdlib `re.search` cannot be interrupted.
_REGEX_LINE_TIMEOUT_S = 0.02
_LONG_LINE_ANCHOR = re.compile(
    r"\beval\s*\(|new\s+Function\s*\(|innerHTML|outerHTML|insertAdjacentHTML|"
    r"postMessage\s*\(|addEventListener\s*\(\s*['\"]message|"
    r"WeixinJSBridge|webkit\.messageHandlers|\bmqq\.|JSBridge|"
    r"__proto__|defaultsDeep|lodash\.merge|setPrototypeOf|"
    r"document\.domain|location(?:\.href)?\s*=",
    re.IGNORECASE,
)


def window_long_line(text: str, column: int | None = None, max_chars: int = 400) -> str:
    """Keep the match, not the first N chars of a minified one-liner."""
    if len(text) <= max_chars:
        return text
    col = column
    if col is None:
        match = _LONG_LINE_ANCHOR.search(text)
        col = match.start() if match else 0
    col = max(0, min(int(col), len(text)))
    half = max_chars // 2
    start_c = max(0, col - half)
    end_c = min(len(text), start_c + max_chars)
    start_c = max(0, end_c - max_chars)
    piece = text[start_c:end_c]
    prefix = "…" if start_c else ""
    suffix = "…" if end_c < len(text) else ""
    return f"{prefix}{piece}{suffix} ...[line truncated col={col}]"


def _display_line(raw: str, column: int | None = None, max_chars: int = _MAX_TOOL_LINE_CHARS) -> str:
    text = raw.rstrip("\n")
    if len(text) <= max_chars:
        return text
    return window_long_line(text, column=column, max_chars=max_chars)
_REGEX_CHILD_ENV = "_VULNSNIPER_REGEX_CHILD"
_REGEX_SUBPROCESS_TIMEOUT_S = 8.0
_REPO_ROOT = str(Path(__file__).resolve().parent)
_CODE_SUFFIXES = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".html", ".htm"}
_MAX_SEARCH_FILE_BYTES = 512 * 1024


def _clip_line(line: str, max_chars: int = _MAX_TOOL_LINE_CHARS) -> str:
    text = line.rstrip("\n")
    if len(text) <= max_chars:
        return text
    return text[:max_chars] + " ...[line truncated]"


def _append_with_limit(buffer: List[str], text: str, total_chars: int, limit: int = _MAX_TOOL_OUTPUT_CHARS) -> tuple[int, bool]:
    chunk = text if text.endswith("\n") else text + "\n"
    if total_chars + len(chunk) <= limit:
        buffer.append(chunk)
        return total_chars + len(chunk), False
    remaining = limit - total_chars
    if remaining > 0:
        buffer.append(chunk[:remaining] + "\n...[output truncated]\n")
    return limit, True


def read_source_code(
    file_path: str,
    start_line: int,
    end_line: int,
    column: int | None = None,
    hit_line: int | None = None,
) -> str:
    """读取指定文件的代码片段（包含 start_line 到 end_line，1-indexed）。

    超长压缩行按 *命中行* 的 column 裁剪。邻近的 webpack 长行只留标记，
    避免 line±N 把 16KB 配额耗在运行时头上、真正的 sink 被挤掉。
    """
    try:
        p = Path(file_path)
        if not p.is_file():
            return f"[Error] 文件不存在: {file_path}"
        if start_line <= 0 or end_line <= 0:
            return "[Error] 行号必须为正整数"
        if start_line > end_line:
            return "[Error] start_line 不能大于 end_line"

        try:
            size = p.stat().st_size
        except OSError:
            size = 0
        if size > _MAX_READ_FILE_BYTES:
            return f"[Error] 文件过大 ({size} bytes)，拒绝整文件读取"

        max_lines = 400
        requested_lines = end_line - start_line + 1
        if requested_lines > max_lines:
            end_line = start_line + max_lines - 1
        target_line = start_line if hit_line is None else int(hit_line)

        output_lines: List[str] = []
        total_chars = 0
        truncated = False
        with p.open("r", encoding="utf-8", errors="ignore") as f:
            for idx, line in enumerate(f, 1):
                if idx < start_line:
                    continue
                if idx > end_line:
                    break
                raw = line.rstrip("\n")
                if idx == target_line:
                    cap = _HIT_LINE_MAX_CHARS if column is not None else _MAX_TOOL_LINE_CHARS
                    displayed = _display_line(line, column=column, max_chars=cap)
                elif len(raw) > PACKED_LINE_CHARS:
                    displayed = f"[packed line {idx} omitted, {len(raw)} chars]"
                else:
                    displayed = _display_line(line)
                total_chars, truncated = _append_with_limit(output_lines, displayed, total_chars)
                if truncated:
                    break
        snippet = "".join(output_lines)
        if not snippet:
            return "[Empty] 指定行范围内无内容"
        if requested_lines > max_lines or truncated:
            return snippet + f"\n[Truncated] 已截断到前 {max_lines} 行"
        return snippet
    except Exception as e:
        return f"[Exception] {e}"


def _regex_engine():
    """Prefer the `regex` module so a bad LLM pattern cannot pin the GIL."""
    try:
        import regex as regex_mod  # type: ignore
        return regex_mod, True
    except ImportError:
        import re as regex_mod
        return regex_mod, False


def _line_regex_hit(prog, line: str, *, has_timeout: bool) -> bool:
    try:
        if has_timeout:
            return prog.search(line, timeout=_REGEX_LINE_TIMEOUT_S) is not None
        return prog.search(line) is not None
    except TimeoutError:
        return False
    except Exception:
        return False


def _regex_too_dangerous(pat: str) -> bool:
    """Nested quantifiers like (a+)+ pin the GIL even with a per-line timeout."""
    import re

    return re.search(r"\([^()]*[+*][^()]*\)[+*?{]", pat) is not None


def search_code_regex(directory: str, regex_pattern: str) -> str:
    """在目录下递归搜索匹配正则表达式的内容，返回命中行及其前后文片段。"""
    dir_path = Path(directory)
    if not dir_path.is_dir():
        return f"[Error] 目录不存在: {directory}"
    if not isinstance(regex_pattern, str) or not regex_pattern.strip():
        return "[Error] regex_pattern 不能为空"
    if len(regex_pattern) > 300:
        return "[Error] regex_pattern 过长，可能导致性能问题"
    if _regex_too_dangerous(regex_pattern):
        return "[Error] 正则含嵌套量词，易导致灾难性回溯；请改用 search_code_text"
    if os.environ.get(_REGEX_CHILD_ENV) != "1":
        return _search_tool_isolated("regex", str(dir_path), regex_pattern)
    return _search_code_regex_body(str(dir_path), regex_pattern)


def _search_tool_isolated(kind: str, directory: str, extra: str) -> str:
    """Run directory search in a child so a GIL-holding scan can be SIGKILL'd."""
    env = os.environ.copy()
    env[_REGEX_CHILD_ENV] = "1"
    env["PYTHONPATH"] = os.pathsep.join(filter(None, [_REPO_ROOT, env.get("PYTHONPATH", "")]))
    child = (
        "from tools import search_code_regex, search_code_text; import sys; "
        "fn = search_code_regex if sys.argv[1] == 'regex' else search_code_text; "
        "sys.stdout.write(fn(sys.argv[2], sys.argv[3]))"
    )
    try:
        proc = subprocess.run(
            [sys.executable, "-c", child, kind, directory, extra],
            capture_output=True,
            text=True,
            timeout=_REGEX_SUBPROCESS_TIMEOUT_S,
            env=env,
            cwd=_REPO_ROOT,
            start_new_session=True,
        )
    except subprocess.TimeoutExpired:
        return (
            f"[Timeout] search_code_{kind} exceeded {int(_REGEX_SUBPROCESS_TIMEOUT_S)}s; "
            "改用更简单的模式或缩小目录"
        )
    if proc.returncode != 0 and not (proc.stdout or "").strip():
        err = (proc.stderr or "unknown error").strip()[:400]
        return f"[Error] search 子进程失败: {err}"
    return proc.stdout or "[NoMatch] 未发现匹配内容"


def _search_code_regex_body(directory: str, regex_pattern: str) -> str:
    re_mod, has_timeout = _regex_engine()
    try:
        dir_path = Path(directory)
        if not dir_path.is_dir():
            return f"[Error] 目录不存在: {directory}"
        if not isinstance(regex_pattern, str) or not regex_pattern.strip():
            return "[Error] regex_pattern 不能为空"
        if len(regex_pattern) > 300:
            return "[Error] regex_pattern 过长，可能导致性能问题"
        try:
            prog = re_mod.compile(regex_pattern)
        except Exception as exc:
            return f"[Error] 无效正则: {exc}"
        max_matches = 60
        context_lines = 4
        max_file_bytes = _MAX_SEARCH_FILE_BYTES_TEXT
        max_files = 8000
        max_seconds = 5.0
        start_ts = time.monotonic()
        matches: List[str] = []
        total_hits = 0
        truncated = False
        scanned_files = 0
        for root, dirs, files in os.walk(dir_path):
            dirs[:] = [d for d in dirs if d not in _IGNORE_DIRNAMES]
            for fname in files:
                if time.monotonic() - start_ts > max_seconds:
                    truncated = True
                    break
                file_path = Path(root) / fname
                if file_path.suffix.lower() not in _CODE_SUFFIXES:
                    continue
                scanned_files += 1
                if scanned_files > max_files:
                    truncated = True
                    break
                try:
                    if file_path.stat().st_size > max_file_bytes:
                        continue
                except Exception:
                    continue
                try:
                    with file_path.open("r", encoding="utf-8", errors="ignore") as f:
                        lines = f.readlines()
                    hit_lines: List[int] = []
                    hit_cols: dict[int, int] = {}
                    for i, line in enumerate(lines, 1):
                        if time.monotonic() - start_ts > max_seconds:
                            truncated = True
                            break
                        if _line_regex_hit(prog, line, has_timeout=has_timeout):
                            hit_lines.append(i)
                            try:
                                found = prog.search(line)
                                if found is not None:
                                    hit_cols[i] = int(found.start())
                            except Exception:
                                pass
                    if truncated:
                        break
                    if not hit_lines:
                        continue

                    total_hits += len(hit_lines)
                    ranges = []
                    for hit in hit_lines:
                        start = max(hit - context_lines, 1)
                        end = min(hit + context_lines, len(lines))
                        ranges.append((start, end, hit))
                    ranges.sort(key=lambda x: (x[0], x[1]))

                    merged: List[tuple[int, int, List[int]]] = []
                    for start, end, hit in ranges:
                        if not merged or start > merged[-1][1] + 1:
                            merged.append((start, end, [hit]))
                        else:
                            prev_start, prev_end, prev_hits = merged[-1]
                            merged[-1] = (prev_start, max(prev_end, end), prev_hits + [hit])

                    for start, end, hits in merged:
                        if len(matches) >= max_matches:
                            truncated = True
                            break
                        hits_set = set(hits)
                        header = f"{file_path}:{min(hits_set)} (context ±{context_lines})"
                        snippet_lines = [header]
                        for ln in range(start, end + 1):
                            prefix = ">" if ln in hits_set else " "
                            col = hit_cols.get(ln) if ln in hits_set else None
                            snippet_lines.append(
                                f"{prefix} {ln:>4} | {_display_line(lines[ln - 1], column=col)}"
                            )
                        matches.append("\n".join(snippet_lines))
                    if truncated:
                        break
                except Exception:
                    continue
            if truncated:
                break
        if not matches:
            return "[NoMatch] 未发现匹配内容"
        suffix = ""
        if truncated:
            suffix = (
                f"\n[Truncated] 输出已截断，仅展示前 {max_matches} 段；"
                f"总命中行数约 {total_hits}；扫描文件数 {scanned_files}。"
            )
        return "\n\n".join(matches) + suffix
    except Exception as e:
        return f"[Exception] {e}"


def search_code_text(directory: str, text: str, *, case_insensitive: bool = True) -> str:
    """在目录下递归搜索包含指定文本的内容（非正则），返回命中行及其前后文片段。"""
    dir_path = Path(directory)
    if not dir_path.is_dir():
        return f"[Error] 目录不存在: {directory}"
    if not isinstance(text, str) or not text.strip():
        return "[Error] text 不能为空"
    if os.environ.get(_REGEX_CHILD_ENV) != "1":
        return _search_tool_isolated("text", str(dir_path), text)
    return _search_code_text_body(str(dir_path), text, case_insensitive=case_insensitive)


def _search_code_text_body(directory: str, text: str, *, case_insensitive: bool = True) -> str:
    try:
        dir_path = Path(directory)
        needle = text if not case_insensitive else text.lower()
        max_matches = 60
        context_lines = 4
        max_file_bytes = _MAX_SEARCH_FILE_BYTES_TEXT
        max_files = 8000
        max_seconds = 5.0
        start_ts = time.monotonic()
        matches: List[str] = []
        total_hits = 0
        truncated = False
        scanned_files = 0

        for root, dirs, files in os.walk(dir_path):
            dirs[:] = [d for d in dirs if d not in _IGNORE_DIRNAMES]
            for fname in files:
                if time.monotonic() - start_ts > max_seconds:
                    truncated = True
                    break
                file_path = Path(root) / fname
                if file_path.suffix.lower() not in _CODE_SUFFIXES:
                    continue
                scanned_files += 1
                if scanned_files > max_files:
                    truncated = True
                    break
                try:
                    if file_path.stat().st_size > max_file_bytes:
                        continue
                except Exception:
                    continue
                try:
                    with file_path.open("r", encoding="utf-8", errors="ignore") as f:
                        lines = f.readlines()
                    hit_lines: List[int] = []
                    hit_cols: dict[int, int] = {}
                    for i, line in enumerate(lines, 1):
                        if time.monotonic() - start_ts > max_seconds:
                            truncated = True
                            break
                        hay = line if not case_insensitive else line.lower()
                        pos = hay.find(needle)
                        if pos >= 0:
                            hit_lines.append(i)
                            hit_cols[i] = pos
                    if truncated:
                        break
                    if not hit_lines:
                        continue

                    total_hits += len(hit_lines)
                    ranges = []
                    for hit in hit_lines:
                        start = max(hit - context_lines, 1)
                        end = min(hit + context_lines, len(lines))
                        ranges.append((start, end, hit))
                    ranges.sort(key=lambda x: (x[0], x[1]))

                    merged: List[tuple[int, int, List[int]]] = []
                    for start, end, hit in ranges:
                        if not merged or start > merged[-1][1] + 1:
                            merged.append((start, end, [hit]))
                        else:
                            prev_start, prev_end, prev_hits = merged[-1]
                            merged[-1] = (prev_start, max(prev_end, end), prev_hits + [hit])

                    for start, end, hits in merged:
                        if len(matches) >= max_matches:
                            truncated = True
                            break
                        hits_set = set(hits)
                        header = f"{file_path}:{min(hits_set)} (context ±{context_lines})"
                        snippet_lines = [header]
                        for ln in range(start, end + 1):
                            prefix = ">" if ln in hits_set else " "
                            col = hit_cols.get(ln) if ln in hits_set else None
                            snippet_lines.append(
                                f"{prefix} {ln:>4} | {_display_line(lines[ln - 1], column=col)}"
                            )
                        matches.append("\n".join(snippet_lines))
                    if truncated:
                        break
                except Exception:
                    continue
            if truncated:
                break

        if not matches:
            return "[NoMatch] 未发现匹配内容"
        suffix = ""
        if truncated:
            suffix = (
                f"\n[Truncated] 输出已截断，仅展示前 {max_matches} 段；"
                f"总命中行数约 {total_hits}；扫描文件数 {scanned_files}。"
            )
        return "\n\n".join(matches) + suffix
    except Exception as e:
        return f"[Exception] {e}"


def list_directory_files(directory: str) -> str:
    """列出目录下的所有文件（递归），返回换行分隔的相对路径列表。"""
    try:
        dir_path = Path(directory)
        if not dir_path.is_dir():
            return f"[Error] 目录不存在: {directory}"
        file_list = []
        max_files = 3000
        max_seconds = 5.0
        start_ts = time.monotonic()
        for p in dir_path.rglob("*"):
            if time.monotonic() - start_ts > max_seconds:
                file_list.append("[Truncated] 列表已截断（超时）")
                break
            if not p.is_file():
                continue
            if any(part in _IGNORE_DIRNAMES for part in p.parts):
                continue
            file_list.append(str(p.relative_to(dir_path)))
            if len(file_list) >= max_files:
                file_list.append("[Truncated] 列表已截断（数量上限）")
                break
        return "\n".join(file_list) if file_list else "[Empty] 目录中无文件"
    except Exception as e:
        return f"[Exception] {e}"

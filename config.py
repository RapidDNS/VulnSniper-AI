# config.py
"""全局配置。

可改项放在仓库根目录的 `.env`（从 `.env.example` 复制）。本文件只读取环境变量并给出默认值。
"""

import os
from pathlib import Path


def _load_dotenv(dotenv_path: Path) -> None:
    if not dotenv_path.is_file():
        return
    try:
        for raw_line in dotenv_path.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("export "):
                line = line[len("export ") :].strip()
            if "=" not in line:
                continue
            key, value = line.split("=", 1)
            key = key.strip()
            value = value.strip()
            if not key:
                continue
            if (value.startswith('"') and value.endswith('"')) or (value.startswith("'") and value.endswith("'")):
                value = value[1:-1]
            os.environ.setdefault(key, value)
    except Exception:
        return


_REPO_ROOT = Path(__file__).parent
_load_dotenv(_REPO_ROOT / ".env")


def _setting(*names: str, default: str = "") -> str:
    """First non-empty environment value. Local settings live in `.env`."""
    for name in names:
        value = os.getenv(name)
        if value is not None and str(value).strip():
            return str(value).strip()
    return default


_PROJECT_DIRS = {
    "output",
    "targets",
    "result",
    "sourcemap_output",
    "codeql",
    "codeql_repo",
    "codeql-queries",
    "tools",
    "dashboard",
    "bugbounty",
}


def _repo_file(value: str) -> str:
    """Resolve a project-relative path from `.env`. A bare command name stays on PATH."""
    text = str(value or "").strip()
    if not text or os.path.isabs(text):
        return text
    if "/" in text or "\\" in text or text in _PROJECT_DIRS:
        return str(_REPO_ROOT / text)
    return text


def repo_path(value: str) -> Path:
    """Path form of a project-relative setting."""
    return Path(_repo_file(value))


def _bundled_tool(name: str) -> str:
    """Prefer tools/bin from deploy/install.py, then the name on PATH."""
    filename = f"{name}.exe" if os.name == "nt" else name
    bundled = _REPO_ROOT / "tools" / "bin" / filename
    if bundled.is_file():
        return str(bundled)
    return name


def _default_codeql() -> str:
    base = _REPO_ROOT / "codeql" / "codeql"
    names = ("codeql.exe", "codeql.cmd", "codeql") if os.name == "nt" else ("codeql",)
    for name in names:
        candidate = base / name
        if candidate.is_file():
            return str(candidate)
    return str(base / names[-1])


# ------------------------------------------
# 项目信息
# ------------------------------------------
PROJECT_NAME: str = "VulnSniper-AI"

# ------------------------------------------
# 工作区根目录（相对项目根目录）
# ------------------------------------------
BASE_OUTPUT_DIR: Path = Path(_repo_file(_setting("BASE_OUTPUT_DIR", default="output")))

# ------------------------------------------
# CodeQL 配置
# ------------------------------------------
# 指向 setup_env.sh 下载的本地 codeql 二进制文件
CODEQL_CLI: str = _repo_file(_setting("CODEQL_CLI", default=_default_codeql()))
# CodeQL 查询库路径（放置 .ql 查询文件的目录）
CODEQL_QUERIES_DIR: Path = Path(_repo_file(_setting("CODEQL_QUERIES_DIR", default="codeql-queries")))
# One-site analyze cap. Pathological minified bundles can livelock dataflow.
CODEQL_ANALYZE_TIMEOUT_SECONDS: int = int(_setting("CODEQL_ANALYZE_TIMEOUT_SECONDS", default="3600"))

# Trailmark 不是默认引擎。只有 .env 里写了 TRAILMARK_CMD，--engine trailmark 才能用。
_TRAILMARK_CMD_RAW = _setting("TRAILMARK_CMD", default="")
TRAILMARK_CMD: list[str] = [part for part in _TRAILMARK_CMD_RAW.split() if part]

# 在线采集：rapiddns-cli -> httpx -> tools/sourcemapx。deploy/install.py 按当前系统放入 tools/bin。
RAPIDDNS_CLI: str = _repo_file(_setting("RAPIDDNS_CLI", default=_bundled_tool("rapiddns-cli")))
HTTPX_BIN: str = _repo_file(_setting("HTTPX_BIN", default=_bundled_tool("httpx")))
SOURCEMAPX_PY: str = _repo_file(
    _setting("SOURCEMAPX_PY", default="tools/sourcemapx/SourceMapX.py")
)

# ------------------------------------------
# LLM 配置（OpenAI 兼容接口；默认 DeepSeek）
# ------------------------------------------
# 只从 .env / 环境变量读取。未配置地址时使用公共 DeepSeek 接口；密钥为空则不做模型研判。
LLM_API_KEY: str = _setting("LLM_API_KEY", "DEEPSEEK_API_KEY", "OPENAI_API_KEY")
LLM_BASE_URL: str = _setting("LLM_BASE_URL", default="https://api.deepseek.com/v1")
_LLM_POOL_RAW = _setting("LLM_MODEL_POOL", "LLM_MODEL", default="deepseek-v4.1-flash")
LLM_MODEL_POOL: list[str] = [part.strip() for part in _LLM_POOL_RAW.split(",") if part.strip()]
LLM_MODEL: str = LLM_MODEL_POOL[0] if LLM_MODEL_POOL else "deepseek-v4.1-flash"
# 单次 LLM HTTP 超时。墙钟由 AGENT_ANALYZE_PROCESS_TIMEOUT_SECONDS 约束。
LLM_TIMEOUT_SECONDS: float = float(_setting("LLM_TIMEOUT_SECONDS", default="600"))

# 单条 finding 子进程墙钟。4 个独立阶段各自最多 MAX_ANALYSIS_ROUNDS 轮，必须长于单次 LLM 超时。
AGENT_ANALYZE_PROCESS_TIMEOUT_SECONDS: float = float(
    _setting("AGENT_ANALYZE_PROCESS_TIMEOUT_SECONDS", default="21600")
)
# 线程池等待上限，必须大于子进程墙钟，让 spawn 子进程自己的 terminate 先生效。
AGENT_PER_FINDING_TIMEOUT_SECONDS: float = float(
    _setting(
        "AGENT_PER_FINDING_TIMEOUT_SECONDS",
        default=str(AGENT_ANALYZE_PROCESS_TIMEOUT_SECONDS + 300),
    )
)

# ------------------------------------------
# Feishu Webhook 配置
# ------------------------------------------
FEISHU_WEBHOOK_URL: str = _setting("FEISHU_WEBHOOK_URL")

# TypeSafe Jev（快筛；密钥只放 .env）
TYPESAFE_API_KEY: str = _setting("TYPESAFE_API_KEY")
JEV_MODEL: str = _setting("JEV_MODEL", default="jev-latest")
# Jev 输出的是 vuln_exists 概率 (0~1)，不是是否像 sink。
# 0.6 是「这条链足够像真洞，值得 DeepSeek 跨文件闭合」的闸门：
# source 可控 ∧ 数据到达 sink ∧ 过滤缺失或可绕过。
# 不是为了少报某一类漏洞，也不是为了省钱砍候选。
JEV_RISK_THRESHOLD: float = float(_setting("JEV_RISK_THRESHOLD", default="0.6"))

# ------------------------------------------
# 其它常量
# ------------------------------------------
# 线程池工作线程数（Agent 并发）
AGENT_WORKER_COUNT: int = int(_setting("AGENT_WORKER_COUNT", default="4"))

# AI 研判前直接忽略的路径关键词（按目录段匹配）
PRE_AI_IGNORE_PATH_SEGMENTS: tuple[str, ...] = (
    "mock",
    "mocks",
    "__mocks__",
    "test",
    "tests",
    "testing",
    "__tests__",
    "spec",
    "specs",
    "e2e",
    "fixture",
    "fixtures",
    "example",
    "examples",
    "sample",
    "samples",
    "demo",
    "demos",
    "tutorial",
    "tutorials",
    "playground",
    "sandbox",
    "storybook",
    "stories",
    "bench",
    "benchmark",
    "benchmarks",
    "docs",
    "doc",
    "website",
    "wiki",
    "changelog",
    "release-notes",
    "dist",
    "build",
    "out",
    "coverage",
    ".next",
    ".nuxt",
    ".svelte-kit",
    ".turbo",
    "node_modules",
    "vendor",
    "third_party",
    "external",
    "__snapshots__",
    "snapshot",
    "snapshots",
    "golden",
    "generated",
    "gen",
    "codegen",
)

PRE_AI_IGNORE_FILE_MARKERS: tuple[str, ...] = (
    ".spec.",
    ".test.",
    ".mock.",
    ".stories.",
    ".generated.",
    ".gen.",
    ".min.js",
    ".d.ts",
)

MINIFIED_FILE_MARKERS: tuple[str, ...] = (
    ".min.js",
    ".bundle.js",
)

THIRD_PARTY_PATH_SEGMENTS: tuple[str, ...] = (
    "node_modules",
    "vendor",
    "third_party",
    "external",
)

GENERATED_PATH_SEGMENTS: tuple[str, ...] = (
    "dist",
    "build",
    "out",
    "coverage",
    ".next",
    ".nuxt",
    ".svelte-kit",
    ".turbo",
    "generated",
    "gen",
    "codegen",
)

SOURCE_ROOT_INDICATOR_FILES: tuple[str, ...] = (
    "package.json",
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "tsconfig.json",
    "vite.config.ts",
    "vite.config.js",
    "webpack.config.js",
    "webpack.config.ts",
)

SOURCE_EVAL_LIMITS: dict[str, int] = {
    "max_walk_files": 20000,
    "max_import_scan_files": 400,
    "max_relative_import_checks": 5000,
    "max_mirror_seconds": 12,
}

INVENTORY_IGNORE_ROOT_SEGMENTS: tuple[str, ...] = (
    ".git",
    ".trae",
    "__pycache__",
    "codeql",
    "codeql_repo",
    "output",
    "reports",
    "result",
    "targets",
    "sourcemap_output",
)

# 最高并发写入 SQLite 的锁（在 database.py 中使用）
# 这里仅提供占位，实际锁在 database 模块实现

# ------------------------------------------
# 辅助函数
# ------------------------------------------
def ensure_output_dir() -> Path:
    """确保根输出目录存在并返回 Path 对象。"""
    BASE_OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    return BASE_OUTPUT_DIR

# 读取环境变量的帮助函数（若需要在运行时覆盖）
def get_env(key: str, default: str = "") -> str:
    return os.getenv(key, default)

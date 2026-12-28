# Repository Guidelines

## Project Structure & Module Organization
`main.py` orchestrates the full pipeline: workspace creation, CodeQL analysis, AI triage, SQLite persistence, Markdown reporting, and Feishu alerts. Core modules live at the repo root: `analyzer.py`, `agent.py`, `database.py`, `reporter.py`, `workspace.py`, `metrics.py`, `alerter.py`, and `batch_scanner.py`. Custom JavaScript security queries live in `codeql-queries/`; treat `codeql/` and `codeql_repo/` as vendored upstream dependencies, not normal edit targets. Templates sit in `templates/`, rule evidence and planning notes in `spec/`, and generated artifacts land in `output/`, `reports/`, `targets/`, and `sourcemap_output/`.

## Build, Test, and Development Commands
Use `python -m pip install -r requirements.txt`, or `conda env create -f environment.yml && conda activate vulnsniper-env`. Both install the same Python 3.11 packages. Run `./setup_env.sh` on Linux or macOS, or `py -3 deploy/install.py` on Windows. It downloads the CodeQL CLI for the current OS, clones `codeql_repo/` as the query search path, and puts httpx and rapiddns-cli in `tools/bin/`. It does not overwrite `codeql-queries/`. SourceMapX is `tools/sourcemapx/SourceMapX.py`. Copy `.env.example` to `.env` for keys. Container deploy is `deploy/Dockerfile` and `deploy/docker-compose.yml`. Execute a scan with `python main.py /abs/path/to/source --client`; swap `--server` or `--all` depending on the rule set you need. Live collection is `python batch_scanner.py`, which calls `rapiddns-cli`, ProjectDiscovery `httpx`, then SourceMapX.

## Coding Style & Naming Conventions
Follow the existing Python style: 4-space indentation, snake_case for functions, UPPER_SNAKE_CASE for config constants, type hints where practical, and `pathlib.Path` over raw path strings. Keep helpers small and prefer explicit subprocess command lists over shell-heavy wrappers. There is no repo-level formatter or linter configured, so match surrounding code and keep imports tidy. Name new queries by CWE path and behavior, for example `codeql-queries/Security/CWE-201/PostMessageBroadTargetOrigin.ql`.

## Testing Guidelines
There is no in-repo test suite. For Python or query changes, run at least one end-to-end scan and inspect `metrics.json`, `vuln_results.db`, and `Vulnerability_Report.md` in the created workspace. Update the relevant manifest in `spec/` when query behavior changes.

## Commit & Pull Request Guidelines
Use short, imperative subjects with an optional scope, such as `feat: add client-side postMessage coverage` or `fix: finalize CodeQL DB before rerun`. PRs should state the affected scan mode, list modified queries or manifests, include the exact verification command, and attach a sample report or metrics diff when detection output changes.

## Security & Configuration Tips
Do not commit `.env`. Keys, webhook URLs, and local tool paths belong there. `config.py` only reads those values and supplies empty or public defaults.

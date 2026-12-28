#!/usr/bin/env python3
"""Cross-platform installer for VulnSniper-AI.

Downloads the CodeQL CLI and query library for this OS, then the live-collection
tools (httpx, rapiddns-cli) into tools/bin. SourceMapX already lives in
tools/sourcemapx. Nothing here is committed back: tools/bin, codeql, and
codeql_repo stay gitignored.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import stat
import subprocess
import sys
import tarfile
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BIN_DIR = ROOT / "tools" / "bin"
USER_AGENT = "vulnsniper-install"


def log(message: str) -> None:
    print(message, flush=True)


def normalize(system: str, machine: str) -> tuple[str, str]:
    system = system.lower()
    machine = machine.lower()
    if system.startswith("win"):
        system = "windows"
    elif system == "darwin":
        system = "darwin"
    else:
        system = "linux"
    if machine in {"x86_64", "amd64", "x64"}:
        machine = "amd64"
    elif machine in {"aarch64", "arm64"}:
        machine = "arm64"
    elif machine in {"i386", "i686", "x86"}:
        machine = "386"
    return system, machine


def codeql_asset(system: str, machine: str) -> str:
    if system == "windows":
        if machine != "amd64":
            raise SystemExit(f"CodeQL publishes win64 only, not {machine}")
        return "codeql-win64.zip"
    if system == "darwin":
        # GitHub currently ships one macOS bundle.
        return "codeql-osx64.zip"
    if machine == "arm64":
        return "codeql-linux-arm64.zip"
    if machine == "amd64":
        return "codeql-linux64.zip"
    raise SystemExit(f"No CodeQL build for linux/{machine}")


def httpx_asset(system: str, machine: str, version: str) -> str:
    os_name = {"linux": "linux", "darwin": "macOS", "windows": "windows"}[system]
    if machine not in {"amd64", "arm64", "386", "arm"}:
        raise SystemExit(f"No httpx build for {system}/{machine}")
    if system == "darwin" and machine == "386":
        raise SystemExit("No httpx build for darwin/386")
    if system == "windows" and machine == "arm64":
        raise SystemExit("No httpx build for windows/arm64")
    return f"httpx_{version}_{os_name}_{machine}.zip"


def rapiddns_asset(system: str, machine: str, tag: str) -> str:
    if machine not in {"amd64", "arm64"}:
        raise SystemExit(f"No rapiddns-cli build for {system}/{machine}")
    if system == "windows" and machine != "amd64":
        raise SystemExit("rapiddns-cli publishes windows/amd64 only")
    suffix = "zip" if system == "windows" else "tar.gz"
    return f"rapiddns_{tag}_{system}_{machine}.{suffix}"


def github_json(url: str) -> dict:
    request = urllib.request.Request(
        url,
        headers={"User-Agent": USER_AGENT, "Accept": "application/vnd.github+json"},
    )
    with urllib.request.urlopen(request, timeout=60) as response:
        return json.load(response)


def latest_release(repo: str) -> dict:
    return github_json(f"https://api.github.com/repos/{repo}/releases/latest")


def download(url: str, dest: Path) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    log(f"  GET {url}")
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=600) as response, dest.open("wb") as handle:
        shutil.copyfileobj(response, handle)


def executable(path: Path) -> None:
    if os.name != "nt":
        path.chmod(path.stat().st_mode | stat.S_IEXEC | stat.S_IXGRP | stat.S_IXOTH)


def codeql_binary() -> Path:
    base = ROOT / "codeql" / "codeql"
    names = ("codeql.exe", "codeql.cmd", "codeql") if os.name == "nt" else ("codeql",)
    for name in names:
        candidate = base / name
        if candidate.is_file():
            return candidate
    return base / names[-1]


def install_codeql(system: str, machine: str) -> None:
    binary = codeql_binary()
    if binary.is_file():
        log(f"CodeQL already present: {binary}")
        return
    asset = codeql_asset(system, machine)
    url = f"https://github.com/github/codeql-cli-binaries/releases/latest/download/{asset}"
    archive = ROOT / "codeql" / asset
    download(url, archive)
    log(f"  extracting {asset}")
    with zipfile.ZipFile(archive) as bundle:
        bundle.extractall(ROOT / "codeql")
    archive.unlink(missing_ok=True)
    binary = codeql_binary()
    if not binary.is_file():
        raise SystemExit(f"CodeQL extracted but {binary} is missing")
    executable(binary)
    log(f"CodeQL CLI: {binary}")


def install_codeql_repo() -> None:
    dest = ROOT / "codeql_repo"
    if (dest / ".git").is_dir():
        log(f"codeql_repo already present: {dest}")
        return
    if shutil.which("git") is None:
        raise SystemExit("git is required to clone the CodeQL query library")
    log("Cloning github/codeql (shallow, query search path only)")
    subprocess.run(
        ["git", "clone", "--depth", "1", "https://github.com/github/codeql.git", str(dest)],
        check=True,
    )


def _member_name(name: str) -> str:
    return name.replace("\\", "/").rstrip("/")


def install_zip_binary(archive: Path, wanted: set[str], dest_name: str) -> Path:
    BIN_DIR.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(archive) as bundle:
        match = None
        for info in bundle.infolist():
            base = Path(_member_name(info.filename)).name.lower()
            if base in wanted:
                match = info
                break
        if match is None:
            names = [Path(_member_name(item.filename)).name for item in bundle.infolist()]
            raise SystemExit(f"{archive.name} has no {'/'.join(sorted(wanted))}; saw {names}")
        target = BIN_DIR / dest_name
        with bundle.open(match) as source, target.open("wb") as handle:
            shutil.copyfileobj(source, handle)
    executable(target)
    return target


def install_tar_binary(archive: Path, wanted: set[str], dest_name: str) -> Path:
    BIN_DIR.mkdir(parents=True, exist_ok=True)
    with tarfile.open(archive, "r:gz") as bundle:
        match = None
        for member in bundle.getmembers():
            if not member.isfile():
                continue
            if Path(member.name).name.lower() in wanted:
                match = member
                break
        if match is None:
            raise SystemExit(f"{archive.name} has no {'/'.join(sorted(wanted))}")
        extracted = bundle.extractfile(match)
        if extracted is None:
            raise SystemExit(f"Could not read {match.name}")
        target = BIN_DIR / dest_name
        with extracted, target.open("wb") as handle:
            shutil.copyfileobj(extracted, handle)
    executable(target)
    return target


def install_httpx(system: str, machine: str) -> None:
    dest_name = "httpx.exe" if system == "windows" else "httpx"
    dest = BIN_DIR / dest_name
    if dest.is_file():
        log(f"httpx already present: {dest}")
        return
    release = latest_release("projectdiscovery/httpx")
    version = str(release["tag_name"]).lstrip("v")
    asset = httpx_asset(system, machine, version)
    url = f"https://github.com/projectdiscovery/httpx/releases/download/{release['tag_name']}/{asset}"
    archive = BIN_DIR / asset
    download(url, archive)
    installed = install_zip_binary(archive, {"httpx", "httpx.exe"}, dest_name)
    archive.unlink(missing_ok=True)
    log(f"httpx: {installed}")


def install_rapiddns(system: str, machine: str) -> None:
    dest_name = "rapiddns-cli.exe" if system == "windows" else "rapiddns-cli"
    dest = BIN_DIR / dest_name
    if dest.is_file():
        log(f"rapiddns-cli already present: {dest}")
        return
    release = latest_release("rapiddns/rapiddns-cli")
    tag = str(release["tag_name"])
    asset = rapiddns_asset(system, machine, tag)
    url = f"https://github.com/rapiddns/rapiddns-cli/releases/download/{tag}/{asset}"
    archive = BIN_DIR / asset
    download(url, archive)
    wanted = {"rapiddns", "rapiddns.exe", "rapiddns-cli", "rapiddns-cli.exe"}
    if asset.endswith(".zip"):
        installed = install_zip_binary(archive, wanted, dest_name)
    else:
        installed = install_tar_binary(archive, wanted, dest_name)
    archive.unlink(missing_ok=True)
    log(f"rapiddns-cli: {installed}")


def install_python_deps() -> None:
    log("Installing Python dependencies")
    subprocess.run(
        [sys.executable, "-m", "pip", "install", "-r", str(ROOT / "requirements.txt")],
        check=True,
    )


def _venv_python() -> Path:
    folder = "Scripts" if os.name == "nt" else "bin"
    name = "python.exe" if os.name == "nt" else "python"
    return ROOT / ".venv" / folder / name


def ensure_venv() -> None:
    """Create .venv and continue the install inside it, so base Python stays untouched.

    The venv interpreter is often a symlink to the base Python. Compare prefixes,
    not the resolved binary path.
    """
    if os.environ.get("VULNSNIPER_IN_VENV") == "1":
        return
    venv_root = ROOT / ".venv"
    python = _venv_python()
    if not python.is_file():
        log(f"Creating virtualenv {venv_root}")
        subprocess.run([sys.executable, "-m", "venv", str(venv_root)], check=True)
    if Path(sys.prefix).resolve() != venv_root.resolve():
        log(f"Switching installer to {python}")
        env = os.environ.copy()
        env["VULNSNIPER_IN_VENV"] = "1"
        env.pop("PYTHONPATH", None)
        env.pop("PYTHONHOME", None)
        os.execve(str(python), [str(python), str(Path(__file__).resolve()), *sys.argv[1:]], env)


def _env_lines(path: Path) -> list[str]:
    if not path.is_file():
        return []
    return path.read_text(encoding="utf-8").splitlines()


def repo_relative(path: Path) -> str:
    """Store installed tools as paths relative to the repository."""
    try:
        return path.resolve().relative_to(ROOT.resolve()).as_posix()
    except ValueError:
        return str(path)


def write_local_config(values: dict[str, str]) -> None:
    """Copy .env.example when needed, then record the installed tool paths."""
    dest = ROOT / ".env"
    if not dest.is_file():
        shutil.copyfile(ROOT / ".env.example", dest)
        log(f"Created {dest} from .env.example")
    lines = _env_lines(dest)
    seen: set[str] = set()
    updated: list[str] = []
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in line:
            updated.append(line)
            continue
        key, _raw_value = line.split("=", 1)
        key = key.strip()
        if key not in values:
            updated.append(line)
            continue
        seen.add(key)
        updated.append(f"{key}={values[key]}")
    missing = [key for key in values if key not in seen]
    if missing and updated and updated[-1].strip():
        updated.append("")
    for key in missing:
        updated.append(f"{key}={values[key]}")
    dest.write_text("\n".join(updated).rstrip() + "\n", encoding="utf-8")
    log(f"Tool paths recorded in {dest}")


def _run_check(cmd: list[str], label: str) -> None:
    log(f"Check {label}: {' '.join(cmd)}")
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "").strip()
        raise SystemExit(f"{label} failed ({result.returncode}): {detail[:500]}")
    first = (result.stdout or result.stderr or "").strip().splitlines()
    if first:
        log(f"  {first[0][:200]}")


def self_check() -> None:
    codeql = codeql_binary()
    httpx = BIN_DIR / ("httpx.exe" if os.name == "nt" else "httpx")
    rapid = BIN_DIR / ("rapiddns-cli.exe" if os.name == "nt" else "rapiddns-cli")
    sourcemap = ROOT / "tools" / "sourcemapx" / "SourceMapX.py"
    _run_check([str(codeql), "version", "--format", "terse"], "codeql")
    _run_check([str(httpx), "-version"], "httpx")
    _run_check([str(rapid), "--help"], "rapiddns-cli")
    _run_check([sys.executable, str(sourcemap), "-h"], "sourcemapx")
    _run_check(
        [sys.executable, "-c", "import main, config, batch_scanner, analyzer"],
        "python imports",
    )


def plan(system: str, machine: str) -> None:
    log(f"platform: {system}/{machine}")
    log(f"codeql: {codeql_asset(system, machine)}")
    log("httpx: projectdiscovery/httpx latest " + httpx_asset(system, machine, "<version>"))
    log("rapiddns: rapiddns/rapiddns-cli latest " + rapiddns_asset(system, machine, "<tag>"))
    log(f"sourcemapx: {ROOT / 'tools' / 'sourcemapx' / 'SourceMapX.py'}")
    log(f"bin dir: {BIN_DIR}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Install VulnSniper-AI for this platform")
    parser.add_argument("--skip-codeql", action="store_true")
    parser.add_argument("--skip-repo", action="store_true", help="Do not clone codeql_repo")
    parser.add_argument("--skip-pipeline", action="store_true", help="Do not download httpx or rapiddns-cli")
    parser.add_argument("--skip-pip", action="store_true")
    parser.add_argument("--no-venv", action="store_true", help="Install into the current Python. Used by the container image.")
    parser.add_argument("--skip-check", action="store_true")
    parser.add_argument("--plan", action="store_true", help="Print the selected downloads and exit")
    args = parser.parse_args()

    system, machine = normalize(platform.system(), platform.machine())
    plan(system, machine)
    if args.plan:
        return 0
    if not args.no_venv:
        ensure_venv()
    if not args.skip_codeql:
        install_codeql(system, machine)
    if not args.skip_repo:
        install_codeql_repo()
    if not args.skip_pipeline:
        install_httpx(system, machine)
        install_rapiddns(system, machine)
    if not args.skip_pip:
        install_python_deps()
    write_local_config(
        {
            "CODEQL_CLI": repo_relative(codeql_binary()),
            "HTTPX_BIN": repo_relative(BIN_DIR / ("httpx.exe" if os.name == "nt" else "httpx")),
            "RAPIDDNS_CLI": repo_relative(BIN_DIR / ("rapiddns-cli.exe" if os.name == "nt" else "rapiddns-cli")),
            "SOURCEMAPX_PY": repo_relative(ROOT / "tools" / "sourcemapx" / "SourceMapX.py"),
        }
    )
    if not args.skip_check:
        self_check()
    log("Install finished. Activate with: source .venv/bin/activate")
    log("Then: python main.py <source_dir> --client")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except urllib.error.URLError as exc:
        log(f"Download failed: {exc}")
        raise SystemExit(1)

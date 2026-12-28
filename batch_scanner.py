import os
import re
import subprocess
import sys
import csv
import json
import hashlib
import time
import urllib.request
from collections import defaultdict
from glob import glob
from pathlib import Path
from urllib.parse import urlparse

from config import HTTPX_BIN, RAPIDDNS_CLI, SOURCEMAPX_PY

REPO_ROOT = os.path.dirname(os.path.abspath(__file__))


def project_path(path):
    """Resolve a data path against the repository root unless it is already absolute."""
    if not path:
        return path
    if os.path.isabs(path):
        return path
    return os.path.join(REPO_ROOT, path)


TARGETS_DIR = project_path("targets")
DEFAULT_SM_OUT_DIR = project_path("sourcemap_output")
RESULT_DIR = project_path("result")
PROJECT_OUTPUT_DIR = project_path("output")
PROGRESS_FILE = os.path.join(TARGETS_DIR, ".batch_progress.json")


def get_domain_sourcemap_marker(domain):
    return os.path.join(TARGETS_DIR, f"{domain}_sourcemap.done")


def get_domain_sourcemap_timeout_marker(domain):
    return os.path.join(TARGETS_DIR, f"{domain}_sourcemap_timeout.json")


def get_client_done_marker(site_dir):
    return os.path.join(site_dir, ".client_scan_done")


def get_client_timeout_marker(site_dir):
    return os.path.join(site_dir, ".client_scan_timeout.json")


def write_progress(state):
    os.makedirs(TARGETS_DIR, exist_ok=True)
    with open(PROGRESS_FILE, "w") as f:
        json.dump(state, f, ensure_ascii=False, indent=2)


def load_progress():
    if not os.path.exists(PROGRESS_FILE):
        return None
    try:
        with open(PROGRESS_FILE, "r") as f:
            return json.load(f)
    except Exception:
        return None


def clear_progress():
    if os.path.exists(PROGRESS_FILE):
        os.remove(PROGRESS_FILE)


def load_json_file(file_path):
    if not os.path.exists(file_path):
        return None
    try:
        with open(file_path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return None


def get_output_project_dir(site_dir):
    return os.path.join(PROJECT_OUTPUT_DIR, os.path.basename(site_dir))


def get_historical_reports(site_dir):
    project_dir = get_output_project_dir(site_dir)
    return glob(os.path.join(project_dir, "*", "Vulnerability_Report.md"))


def has_completed_client_scan(site_dir):
    done_marker = get_client_done_marker(site_dir)
    if os.path.exists(done_marker):
        return True

    reports = get_historical_reports(site_dir)
    if reports:
        os.makedirs(site_dir, exist_ok=True)
        with open(done_marker, "w") as f:
            f.write("done\n")
        return True
    return False


def has_timed_out_client_scan(site_dir):
    return load_json_file(get_client_timeout_marker(site_dir)) is not None


def record_client_scan_timeout(site_dir, *, url, timeout_seconds):
    marker = get_client_timeout_marker(site_dir)
    payload = {
        "site_dir": site_dir,
        "url": url,
        "timeout_seconds": int(timeout_seconds),
        "timed_out_at": int(time.time()),
    }
    with open(marker, "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False, indent=2)


def record_domain_sourcemap_timeout(domain, *, timeout_seconds, urls):
    marker = get_domain_sourcemap_timeout_marker(domain)
    payload = {
        "domain": domain,
        "timeout_seconds": int(timeout_seconds),
        "timed_out_at": int(time.time()),
        "url_count": len(urls),
        "urls": urls,
    }
    with open(marker, "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False, indent=2)


def sourcemap_ready_for_url(url, sm_out_dir):
    site_dir = get_sm_folder_name(url, sm_out_dir)
    return os.path.isdir(site_dir) or bool(get_historical_reports(site_dir))


def has_completed_domain_sourcemap(domain, urls, sm_out_dir):
    marker = get_domain_sourcemap_marker(domain)
    if os.path.exists(marker):
        return True
    if urls and all(sourcemap_ready_for_url(url, sm_out_dir) for url in urls):
        with open(marker, "w") as f:
            f.write("done\n")
        return True
    return False


def has_timed_out_domain_sourcemap(domain):
    return load_json_file(get_domain_sourcemap_timeout_marker(domain)) is not None


def get_latest_output_project_name():
    if not os.path.isdir(PROJECT_OUTPUT_DIR):
        return None

    latest_path = None
    latest_mtime = -1.0
    for project_name in os.listdir(PROJECT_OUTPUT_DIR):
        project_dir = os.path.join(PROJECT_OUTPUT_DIR, project_name)
        if not os.path.isdir(project_dir):
            continue
        for run_name in os.listdir(project_dir):
            run_dir = os.path.join(project_dir, run_name)
            if not os.path.isdir(run_dir):
                continue
            try:
                mtime = os.path.getmtime(run_dir)
            except OSError:
                continue
            if mtime > latest_mtime:
                latest_mtime = mtime
                latest_path = run_dir

    if not latest_path:
        return None
    return os.path.basename(os.path.dirname(latest_path))


def find_resume_domain_index(domains, sm_out_dir):
    progress = load_progress()
    if progress:
        progress_domain = progress.get("current_domain")
        if progress_domain in domains:
            return domains.index(progress_domain)

    latest_project_name = get_latest_output_project_name()
    if not latest_project_name:
        return None

    for idx, domain in enumerate(domains):
        http_file = os.path.join(TARGETS_DIR, f"{domain}_http.txt")
        if not os.path.exists(http_file) or os.path.getsize(http_file) == 0:
            continue
        try:
            with open(http_file, "r") as f:
                for raw_url in f:
                    url = raw_url.strip()
                    if not url:
                        continue
                    if os.path.basename(get_sm_folder_name(url, sm_out_dir)) == latest_project_name:
                        return idx
        except OSError:
            continue
    return None

def load_domain_lines(file_path):
    domains = []
    with open(file_path, 'r') as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith('#'):
                continue
            domains.append(line)
    return domains


def load_out_scope(file_path):
    return set(load_domain_lines(file_path))

def is_out_scope(domain, out_scope_set):
    if domain in out_scope_set:
        return True
    for os_domain in out_scope_set:
        if domain.endswith('.' + os_domain):
            return True
    return False


# User-farm / instance-farm Tencent hosts: keep one representative per family.
TENCENT_FARM_PARENTS = (
    "qzone.qq.com",
    "q-zone.qq.com",
    "zhan.qq.com",
    "openwebgame.qq.com",
    "apigw.tencentcs.com",
    "idc.tencent.com",
    "photo.store.qq.com",
    "gamebbs.qq.com",
    "bookresource.qq.com",
    "z.qq.com",
)
# Personal/UIN tenants: 3384733847.docs.qq.com, 15094484.qzone.qq.com
TENCENT_NUMERIC_FARM_PARENTS = (
    "docs.qq.com",
    "qzone.qq.com",
    "q-zone.qq.com",
    "zhan.qq.com",
    "html5.qq.com",
    "gamebbs.qq.com",
)
_OUTBOUND_MAIL_LABEL = re.compile(r"^out[\d.-]+$")
_NUMERIC_LABEL = re.compile(r"^\d+$")
_TENCENT_ROOTS = (
    "qq.com",
    "tencent.com",
    "wechat.com",
    "tenpay.com",
    "tencentcs.com",
    "gtimg.com",
    "gtimg.cn",
    "idqqimg.com",
    "wetv.vip",
)


def _is_tencent_root(host: str) -> bool:
    return any(host == root or host.endswith("." + root) for root in _TENCENT_ROOTS)


def tencent_farm_key(host: str):
    h = (host or "").strip().lower().rstrip(".")
    if not h:
        return None
    for parent in TENCENT_FARM_PARENTS:
        if h == parent or h.endswith("." + parent):
            return parent
    labels = h.split(".")
    if len(labels) == 3 and labels[-2:] == ["qq", "com"] and _NUMERIC_LABEL.fullmatch(labels[0]):
        return "numeric.qq.com"
    if len(labels) >= 4 and labels[-3:] == ["mail", "qq", "com"] and _OUTBOUND_MAIL_LABEL.fullmatch(labels[0]):
        return "mail.qq.com"
    if len(labels) >= 3 and _NUMERIC_LABEL.fullmatch(labels[0]) and _is_tencent_root(h):
        parent = ".".join(labels[1:])
        if parent in TENCENT_NUMERIC_FARM_PARENTS or h.endswith(".docs.qq.com"):
            return parent
        # QQ UIN / long numeric tenant: 3384733847.docs.qq.com
        if len(labels[0]) >= 5:
            return parent
    return None


def collapse_tencent_hosts(hosts):
    groups = defaultdict(list)
    kept = []
    seen = set()
    for host in hosts:
        h = str(host).strip().lower().rstrip(".")
        if not h or h in seen:
            continue
        seen.add(h)
        key = tencent_farm_key(h)
        if key is None:
            kept.append(h)
        else:
            groups[key].append(h)
    for key, members in groups.items():
        if key in members:
            pick = key
        elif key != "numeric.qq.com":
            pick = key
        else:
            pick = sorted(members, key=lambda item: (len(item), item))[0]
        kept.append(pick)
        if len(members) > 1:
            print(f"    [~] Collapse {len(members)} hosts under {key} -> {pick}")
    return sorted(set(kept))


def collapse_tencent_urls(urls):
    groups = defaultdict(list)
    kept = []
    for raw in urls:
        url = str(raw).strip()
        if not url:
            continue
        host = (urlparse(url).hostname or "").lower()
        key = tencent_farm_key(host)
        if key is None:
            kept.append(url)
        else:
            groups[key].append(url)
    for key, members in groups.items():
        exact = [item for item in urls if (urlparse(item).hostname or "").lower() == key]
        if exact:
            pick = sorted(exact)[0]
        else:
            pick = sorted(members, key=lambda item: (len(urlparse(item).hostname or ""), item))[0]
        kept.append(pick)
        if len(members) > 1:
            print(f"    [~] Collapse {len(members)} urls under {key} -> {pick}")
    unique = []
    seen = set()
    for url in kept:
        if url not in seen:
            seen.add(url)
            unique.append(url)
    return unique

def _rapiddns_api_key():
    env_key = (os.environ.get("RAPIDDNS_API_KEY") or "").strip()
    if env_key:
        return env_key
    cfg = Path.home() / ".rapiddns.yaml"
    if not cfg.is_file():
        return ""
    match = re.search(r"api_key:\s*['\"]?(\S+)", cfg.read_text(encoding="utf-8", errors="replace"))
    if not match:
        return ""
    return match.group(1).strip().strip("'").strip('"')


def rapiddns_search_meta(domain):
    key = _rapiddns_api_key()
    if not key:
        return 0, 10000
    url = (
        "https://rapiddns.io/api/search/"
        + urllib.request.quote(domain)
        + "?page=1&pagesize=1&search_type=subdomain"
    )
    req = urllib.request.Request(url, headers={"X-API-KEY": key, "User-Agent": "rapiddns-cli"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        data = json.loads(resp.read().decode())
    msg = data.get("message") if isinstance(data.get("message"), dict) else {}
    total = int(msg.get("total") or 0)
    cap = int((msg.get("user_info") or {}).get("max_results") or 10000)
    return total, cap


def _existing_result_path(path):
    if not path:
        return None
    rooted = path if os.path.isabs(path) else project_path(path)
    if os.path.exists(rooted):
        return rooted
    if os.path.exists(path):
        return os.path.abspath(path)
    return None


def _rapiddns_result_path(domain, stdout=""):
    default_txt = os.path.join(RESULT_DIR, f"{domain}_subdomains.txt")
    if os.path.exists(default_txt):
        return default_txt
    candidates = []
    for line in (stdout or "").splitlines():
        line = line.strip()
        if line.startswith("- "):
            line = line[2:].strip()
        if not (line.endswith(".csv") or line.endswith("_subdomains.txt")):
            continue
        found = _existing_result_path(line)
        if found:
            candidates.append(found)
    named_csv = _existing_result_path(os.path.join(RESULT_DIR, f"{domain}.csv"))
    if named_csv:
        candidates.append(named_csv)
    return candidates[-1] if candidates else None


def _run_external(cmd, **kwargs):
    kwargs.setdefault("cwd", REPO_ROOT)
    try:
        return subprocess.run(cmd, **kwargs)
    except FileNotFoundError:
        print(f"[-] Command not found: {cmd[0]}. Set the path in .env.")
        return None


def run_rapiddns_search(domain, max_records):
    cmd = [
        RAPIDDNS_CLI,
        "search",
        domain,
        "--type",
        "subdomain",
        "--extract-subdomains",
        "--silent",
        "--max",
        str(max(int(max_records), 1)),
    ]
    result = _run_external(cmd, capture_output=True, text=True)
    if result is None:
        return None
    path = _rapiddns_result_path(domain, result.stdout or "")
    if not path:
        err = (result.stderr or "").strip()
        if err:
            print(err[:500])
    return path


def run_rapiddns_export(domain, total):
    print(f"[*] RapidDNS export {domain} max={total} (search cap exceeded)")
    cmd = [
        RAPIDDNS_CLI,
        "export",
        "start",
        domain,
        "--type",
        "subdomain",
        "--max",
        str(int(total)),
        "--extract-subdomains",
    ]
    result = _run_external(cmd, text=True)
    if result is None:
        return None
    path = _rapiddns_result_path(domain, result.stdout or "")
    if not path:
        print(f"[-] RapidDNS export produced no file for {domain}")
    return path


def run_rapiddns(domain):
    print(f"[*] Running rapiddns-cli for {domain}...")
    os.makedirs(RESULT_DIR, exist_ok=True)
    try:
        total, cap = rapiddns_search_meta(domain)
    except Exception as exc:
        print(f"    [!] RapidDNS total lookup failed ({exc}), falling back to search")
        total, cap = 0, 10000
    print(f"    RapidDNS {domain}: total={total} search_cap={cap}")
    if total > cap:
        path = run_rapiddns_export(domain, total)
        if path:
            return path
        print("    [!] Export failed, falling back to capped search")
    max_records = total if total and total <= cap else cap
    path = run_rapiddns_search(domain, max_records or cap)
    if not path:
        print(f"[-] Failed to get RapidDNS result for {domain}")
    return path

def extract_subdomains(list_path, out_scope_set):
    subs = set()
    with open(list_path, "r", encoding="utf-8") as f:
        reader = csv.reader(f)
        for idx, row in enumerate(reader):
            if not row:
                continue
            subdomain = row[0].strip()
            if idx == 0 and subdomain.lower() in {"domain", "subdomain", "host"}:
                continue
            if subdomain and not is_out_scope(subdomain, out_scope_set):
                subs.add(subdomain)
    return subs

def phase1_and_2(domains, out_scope_set, skip_subdomain_enum=False, force_enum=False):
    print("\n[*] Phase 1 & 2: Subdomain Enumeration & Filtering")
    os.makedirs(TARGETS_DIR, exist_ok=True)
    valid_targets = []
    
    for domain in domains:
        out_file = os.path.join(TARGETS_DIR, f"{domain}_subdomains.txt")
        if skip_subdomain_enum:
            if os.path.exists(out_file):
                valid_targets.append(domain)
            continue
            
        # Check if already enumerated
        if os.path.exists(out_file) and not force_enum:
            print(f"[+] Subdomains already enumerated for {domain}, skipping rapiddns.")
            valid_targets.append(domain)
            continue
            
        csv_path = run_rapiddns(domain)
        if csv_path:
            subs = extract_subdomains(csv_path, out_scope_set)
            before = len(subs)
            subs = set(collapse_tencent_hosts(subs))
            if before != len(subs):
                print(f"[*] {domain}: {before} subdomains -> {len(subs)} after Tencent farm collapse")
            if subs:
                with open(out_file, 'w') as f:
                    for sub in sorted(subs):
                        f.write(sub + "\n")
                valid_targets.append(domain)
                print(f"[+] Found {len(subs)} valid subdomains for {domain}")
            else:
                print(f"[-] No valid subdomains found for {domain} after filtering")
    return valid_targets

def phase3_httpx(valid_targets, force_httpx=False):
    print("\n[*] Phase 3: HTTPX Probing")
    for domain in valid_targets:
        in_file = os.path.join(TARGETS_DIR, f"{domain}_subdomains.txt")
        out_file = os.path.join(TARGETS_DIR, f"{domain}_http.txt")
        
        # Check if the subdomain file exists and its size
        if not os.path.exists(in_file):
            print(f"    [-] Missing subdomains file for {domain}, skipping.")
            continue
            
        file_size_kb = os.path.getsize(in_file) / 1024
        if file_size_kb > 32768:
            print(f"    [-] Skipping {domain}: Subdomain file size ({file_size_kb:.2f} KB) exceeds 32768KB limit.")
            if os.path.exists(out_file):
                print(f"        [!] Deleting legacy HTTPX file {out_file} to skip SourceMap phase.")
                os.remove(out_file)
            continue
            
        # Check if http probing is already done
        # Even if the file is 0 bytes, it means httpx was run but found no alive hosts.
        # We should skip running httpx again to save time.
        if os.path.exists(out_file) and not force_httpx:
            print(f"    [+] HTTPX already completed for {domain}, skipping.")
            continue
            
        cmd = [HTTPX_BIN, "-l", in_file, "-mc", "200,301,302", "-silent", "-o", out_file]
        print(f"    Running httpx for {domain}...")
        if _run_external(cmd) is None:
            continue

def get_sm_folder_name(url, sm_out_dir):
    # Logic from SourceMapX.py: target.replace("//","_").replace(":","_").replace("/","_")
    folder_name = url.replace("//", "_").replace(":", "_").replace("/", "_")
    return os.path.join(sm_out_dir, folder_name)

def get_file_sha256(file_path):
    sha256_hash = hashlib.sha256()
    with open(file_path, "rb") as f:
        for byte_block in iter(lambda: f.read(4096), b""):
            sha256_hash.update(byte_block)
    return sha256_hash.hexdigest()

def deduplicate_site_files(site_dir):
    global_hash_file = os.path.join(TARGETS_DIR, ".global_file_hashes.txt")
    known_hashes = set()
    if os.path.exists(global_hash_file):
        with open(global_hash_file, "r") as f:
            for line in f:
                known_hashes.add(line.strip())

    new_hashes = set()
    removed_count = 0
    kept_count = 0

    for root, _, files in os.walk(site_dir):
        for file in files:
            if file.startswith('.'):
                continue
            file_path = os.path.join(root, file)
            try:
                h = get_file_sha256(file_path)
                if h in known_hashes or h in new_hashes:
                    os.remove(file_path)
                    removed_count += 1
                else:
                    new_hashes.add(h)
                    kept_count += 1
            except Exception:
                pass

    if new_hashes:
        with open(global_hash_file, "a") as f:
            for h in new_hashes:
                f.write(h + "\n")

    return kept_count, removed_count

def run_command(cmd, timeout_seconds=0):
    timeout_seconds = int(timeout_seconds or 0)
    if timeout_seconds <= 0:
        return subprocess.run(cmd, cwd=REPO_ROOT), None
    try:
        return subprocess.run(cmd, cwd=REPO_ROOT, timeout=timeout_seconds), None
    except subprocess.TimeoutExpired:
        return None, timeout_seconds


def phase4_and_5(
    valid_targets,
    sm_out_dir,
    resume_project_name=None,
    client_scan_timeout_seconds=0,
    sourcemap_timeout_seconds=0,
    retry_timeouts=False,
    force_sourcemap=False,
):
    print("\n[*] Phase 4 & 5: SourceMap Extraction & Vulnerability Detection")
    os.makedirs(sm_out_dir, exist_ok=True)
    resume_matched = resume_project_name is None
    
    for domain in valid_targets:
        http_file = os.path.join(TARGETS_DIR, f"{domain}_http.txt")
        if not os.path.exists(http_file) or os.path.getsize(http_file) == 0:
            continue

        with open(http_file, 'r') as f:
            urls = [line.strip() for line in f if line.strip()]
        urls = collapse_tencent_urls(urls)

        domain_contains_resume_project = False
        if resume_project_name:
            for url in urls:
                if os.path.basename(get_sm_folder_name(url, sm_out_dir)) == resume_project_name:
                    domain_contains_resume_project = True
                    break

        domain_marker = get_domain_sourcemap_marker(domain)
        resume_site_dir = os.path.join(sm_out_dir, resume_project_name) if resume_project_name else None
        can_skip_sourcemap_for_resume = (
            domain_contains_resume_project
            and resume_site_dir
            and os.path.isdir(resume_site_dir)
        )

        if can_skip_sourcemap_for_resume:
            print(f"\n    [*] Resume project directory already exists, skipping SourceMap extraction for {domain}.")
        elif (not force_sourcemap) and has_completed_domain_sourcemap(domain, urls, sm_out_dir):
            print(f"\n    [+] SourceMap extraction already completed for {domain}, skipping.")
        elif int(sourcemap_timeout_seconds or 0) > 0 and not retry_timeouts and has_timed_out_domain_sourcemap(domain):
            print(f"\n    [*] SourceMap extraction previously timed out for {domain}, skipping. Use --retry-timeouts to retry.")
            continue
        else:
            write_progress({
                "phase": "sourcemap",
                "current_domain": domain,
                "current_url": None,
                "status": "running",
                "sourcemap_output": sm_out_dir,
            })
            print(f"\n    [>] Processing {domain} for SourceMaps...")
            if int(sourcemap_timeout_seconds or 0) <= 0:
                print("    [*] SourceMapX timeout disabled; running until the full URL list finishes.")
            if not os.path.isfile(SOURCEMAPX_PY):
                print(f"    [-] SourceMapX not found: {SOURCEMAPX_PY}. Set SOURCEMAPX_PY.")
                continue
            cmd_sm = [
                "python",
                SOURCEMAPX_PY,
                http_file,
                "-m",
                "R",
                "-d",
                "-o",
                sm_out_dir,
            ]
            result_sm, timeout_seconds = run_command(cmd_sm, sourcemap_timeout_seconds)
            if timeout_seconds is not None:
                print(
                    f"    [-] SourceMapX timed out for {domain} after "
                    f"{timeout_seconds}s, skipping domain."
                )
                record_domain_sourcemap_timeout(
                    domain,
                    timeout_seconds=timeout_seconds,
                    urls=urls,
                )
                write_progress({
                    "phase": "sourcemap",
                    "current_domain": domain,
                    "current_url": None,
                    "status": "timeout_skipped",
                    "timeout_seconds": timeout_seconds,
                    "sourcemap_output": sm_out_dir,
                })
                continue
            if result_sm.returncode == 0:
                with open(domain_marker, "w") as f:
                    f.write("done\n")
            else:
                print(f"    [-] SourceMapX failed for {domain}, will retry next run.")
                continue

        for url in urls:
            site_dir = get_sm_folder_name(url, sm_out_dir)
            current_project_name = os.path.basename(site_dir)

            if not resume_matched:
                if current_project_name == resume_project_name:
                    resume_matched = True
                    print(f"    [*] Resume project matched: {resume_project_name}")
                else:
                    continue

            if os.path.exists(site_dir) and os.path.isdir(site_dir):
                done_marker = get_client_done_marker(site_dir)
                if has_completed_client_scan(site_dir):
                    print(f"    [+] Client scan already completed for {url}, skipping.")
                    continue
                if int(client_scan_timeout_seconds or 0) > 0 and not retry_timeouts and has_timed_out_client_scan(site_dir):
                    print(f"    [*] Client scan previously timed out for {url}, skipping. Use --retry-timeouts to retry.")
                    continue

                kept_files, removed_files = deduplicate_site_files(site_dir)
                if kept_files == 0 and removed_files > 0:
                    print(f"    [*] All {removed_files} files in {url} are identical to previously scanned files. Skipping scan.")
                    with open(done_marker, "w") as f:
                        f.write("done\n")
                    continue
                elif removed_files > 0:
                    print(f"    [*] Deduplicated {removed_files} identical files in {url}. Scanning remaining {kept_files} files.")

                write_progress({
                    "phase": "client_scan",
                    "current_domain": domain,
                    "current_url": url,
                    "site_dir": site_dir,
                    "status": "running",
                    "sourcemap_output": sm_out_dir,
                })
                print(f"    [!] Running main.py --client for {site_dir}...")
                cmd_vuln = [sys.executable, os.path.join(REPO_ROOT, "main.py"), "--client", site_dir]
                result_vuln, timeout_seconds = run_command(cmd_vuln, client_scan_timeout_seconds)
                if timeout_seconds is not None:
                    print(
                        f"    [-] Client scan timed out for {url} after "
                        f"{timeout_seconds}s, skipping target."
                    )
                    record_client_scan_timeout(
                        site_dir,
                        url=url,
                        timeout_seconds=timeout_seconds,
                    )
                    write_progress({
                        "phase": "client_scan",
                        "current_domain": domain,
                        "current_url": url,
                        "site_dir": site_dir,
                        "status": "timeout_skipped",
                        "timeout_seconds": timeout_seconds,
                        "sourcemap_output": sm_out_dir,
                    })
                    continue
                if result_vuln.returncode == 0:
                    with open(done_marker, "w") as f:
                        f.write("done\n")
                    write_progress({
                        "phase": "client_scan",
                        "current_domain": domain,
                        "current_url": url,
                        "site_dir": site_dir,
                        "status": "completed",
                        "sourcemap_output": sm_out_dir,
                    })
                else:
                    print(f"    [-] Client scan failed for {url}, will retry next run.")
            else:
                # Some sites might not have sourcemaps so the folder isn't created
                historical_site_dir = get_sm_folder_name(url, sm_out_dir)
                if has_completed_client_scan(historical_site_dir):
                    print(f"    [+] Client scan already completed for {url}, skipping.")
    if resume_project_name and not resume_matched:
        print(f"[-] Resume project not found in current target set: {resume_project_name}")

def main():
    import argparse
    parser = argparse.ArgumentParser(description="Batch Subdomain Scanner")
    parser.add_argument('-i', '--in-scope', default=project_path('in_scope_domains.txt'), help='File with in-scope domains')
    parser.add_argument('-o', '--out-scope', default=project_path('out_scope_domains.txt'), help='File with out-scope domains')
    parser.add_argument('-t', '--test', type=int, help='Run only on N domains for testing')
    parser.add_argument('-s', '--skip', type=int, default=0, help='Skip the first N domains')
    parser.add_argument('--skip-enum', action='store_true', help='Skip Phase 1 & 2 (Subdomain Enumeration) completely')
    parser.add_argument('--force-enum', action='store_true', help='Re-run RapidDNS even if subdomain files already exist')
    parser.add_argument('--skip-httpx', action='store_true', help='Skip Phase 3 (HTTPX Probing) completely')
    parser.add_argument('--force-httpx', action='store_true', help='Re-run httpx even if HTTP result files already exist')
    parser.add_argument('--force-sourcemap', action='store_true', help='Re-run SourceMapX even if domain markers already exist')
    parser.add_argument('--sourcemap-output', default=DEFAULT_SM_OUT_DIR, help='Directory for SourceMapX output')
    parser.add_argument('--resume-project', help='Resume from a specific normalized SourceMap project name, e.g. https__patch-diff.githubusercontent.com')
    parser.add_argument(
        '--client-scan-timeout-seconds',
        type=int,
        default=0,
        help='Timeout for each `main.py --client` execution; 0 means no timeout and the scan runs to completion',
    )
    parser.add_argument(
        '--sourcemap-timeout-seconds',
        type=int,
        default=0,
        help='Timeout for each SourceMapX execution; 0 means no timeout and the full URL list runs to completion',
    )
    parser.add_argument(
        '--retry-timeouts',
        action='store_true',
        help='Retry targets/domains that previously timed out instead of skipping them',
    )
    args = parser.parse_args()
    args.in_scope = project_path(args.in_scope)
    args.out_scope = project_path(args.out_scope)
    args.sourcemap_output = project_path(args.sourcemap_output)

    if not os.path.exists(args.in_scope):
        print(f"[-] Missing {args.in_scope}")
        return
    if not os.path.exists(args.out_scope):
        print(f"[-] Missing {args.out_scope}")
        return
        
    out_scope_set = load_out_scope(args.out_scope)
    
    all_domains = load_domain_lines(args.in_scope)
    
    if args.skip > 0:
        print(f"[*] Skipping the first {args.skip} domains...")
        all_domains = all_domains[args.skip:]
        
    if args.test:
        all_domains = all_domains[:args.test]
        print(f"[*] Running in TEST mode. Testing {args.test} domains: {all_domains}")

    if args.skip == 0 and args.skip_enum and args.skip_httpx:
        resume_idx = find_resume_domain_index(all_domains, args.sourcemap_output)
        if resume_idx is not None and resume_idx > 0:
            print(f"[*] Auto-resume matched latest processed project, starting from domain index {resume_idx}: {all_domains[resume_idx]}")
            all_domains = all_domains[resume_idx:]

    print(f"[*] Starting Batch Scanner on {len(all_domains)} domains...")
    
    valid_targets = phase1_and_2(
        all_domains,
        out_scope_set,
        skip_subdomain_enum=args.skip_enum,
        force_enum=args.force_enum,
    )
    if not valid_targets:
        print("[-] No targets found to proceed.")
        return

    if args.skip_httpx:
        print("[*] Skipping Phase 3: HTTPX Probing")
    else:
        phase3_httpx(valid_targets, force_httpx=args.force_httpx)

    phase4_and_5(
        valid_targets,
        args.sourcemap_output,
        resume_project_name=args.resume_project,
        client_scan_timeout_seconds=args.client_scan_timeout_seconds,
        sourcemap_timeout_seconds=args.sourcemap_timeout_seconds,
        retry_timeouts=args.retry_timeouts,
        force_sourcemap=args.force_sourcemap,
    )
    clear_progress()
    
    print("\n[+] All phases completed successfully!")

if __name__ == "__main__":
    main()

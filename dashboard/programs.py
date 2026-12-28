"""Bug-bounty program locations for the asset viewer."""

from __future__ import annotations

import os
from pathlib import Path

from config import repo_path

REPO_ROOT = Path(__file__).resolve().parent.parent
BOUNTY_ROOT = repo_path(os.environ.get("VULNSNIPER_BOUNTY_ROOT", "bugbounty"))

PROGRAMS: dict[str, dict] = {
    "google": {
        "id": "google",
        "vendor": "Google",
        "name": "Google / Alphabet VRP",
        "kind": "recon",
        "recon": BOUNTY_ROOT / "google" / "recon",
        "inscope": "inscope_hosts.txt",
        "probe": "inscope_probe_hosts.txt",
        "dropped": "inscope_dropped_for_probe.txt",
        "httpx": [
            "tech/httpx.jsonl",
            "httpx/httpx.jsonl",
            "latest_probe/httpx/httpx.jsonl",
            "tld-google/httpx/httpx.jsonl",
            "portscan/httpx/httpx.jsonl",
            "portscan/httpx/http80_kept.jsonl",
        ],
        "stack_host": "tech/stack/by_host.json",
        "stack_url": "tech/stack/by_url.json",
        "sourcemap": REPO_ROOT / "sourcemap_output" / "google",
    },
    "tesla": {
        "id": "tesla",
        "vendor": "Tesla",
        "name": "Tesla Bugcrowd",
        "kind": "recon",
        "recon": BOUNTY_ROOT / "tesla",
        "seeds": "targets/seed-domains.txt",
        "live": "recon/batches/httpx_live.txt",
        "db": BOUNTY_ROOT / "tesla" / "db" / "assets.db",
        "sourcemap": REPO_ROOT / "sourcemap_output" / "tesla",
    },
    "tencent": {
        "id": "tencent",
        "vendor": "腾讯",
        "name": "TSRC",
        "kind": "db",
        "db": BOUNTY_ROOT / "tencent" / "db" / "assets.db",
        "seeds": BOUNTY_ROOT / "tencent" / "targets" / "seed-domains.txt",
        "sourcemap": REPO_ROOT / "sourcemap_output" / "tencent",
    },
}


def program_list() -> list[dict[str, str]]:
    return [
        {"id": item["id"], "vendor": item["vendor"], "name": item["name"], "kind": item["kind"]}
        for item in PROGRAMS.values()
    ]


def get_program(program_id: str) -> dict:
    return PROGRAMS.get(program_id) or PROGRAMS["google"]

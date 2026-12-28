"""Artifact identity: the unit of analysis is file content, not crawl-dest path.

Some restored trees store JS as sha256[:16].js. The same library therefore
appears as a new Medium on every site if findings are keyed by (host, path).
Identity is content hash + sink signature. Library gadgets stay in the
pipeline and are clustered; they are not skipped.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional
from urllib.parse import urljoin, urlparse

from library_js import (
    _decode_source,
    library_fingerprint,
    library_fingerprint_from_name,
)

_HTML_SUFFIXES = {".html", ".htm", ".xhtml", ".shtml", ".vue"}
_JS_SUFFIXES = {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx"}
_HASH16_NAME_RE = re.compile(r"^[0-9a-f]{16}$", re.I)
_SCRIPT_SRC_RE = re.compile(
    r"""<script\b[^>]*?\bsrc\s*=\s*(?:['"]([^'"]+)['"]|([^\s>]+))""",
    re.IGNORECASE | re.DOTALL,
)
_PRELOAD_JS_RE = re.compile(
    r"""<link\b[^>]*?\bhref\s*=\s*['"]([^'"]+\.js[^'"]*)['"]""",
    re.IGNORECASE | re.DOTALL,
)
_SINK_NORM_RE = re.compile(r"\s+")
_HASH_MEMO: Dict[tuple, str] = {}


def file_content_hash(path: Path) -> str:
    """SHA-256 of decoded source text so GBK/UTF-8 copies of the same JS match."""
    try:
        raw = path.read_bytes()
        st = path.stat()
    except OSError:
        return ""
    key = (str(path), st.st_mtime_ns, st.st_size)
    cached = _HASH_MEMO.get(key)
    if cached is not None:
        return cached
    text = _decode_source(raw)
    digest = hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()
    _HASH_MEMO[key] = digest
    return digest


def file_hash16(path: Path) -> str:
    """16-hex id: filename stem, else sha256(raw)[:16]."""
    stem = path.stem.lower()
    if _HASH16_NAME_RE.match(stem):
        return stem
    try:
        raw = path.read_bytes()
    except OSError:
        return ""
    return hashlib.sha256(raw).hexdigest()[:16]


def sink_signature(finding: Dict[str, Any]) -> str:
    """Stable id for one sink in one artifact: rule + normalized sink window."""
    rule = str(finding.get("rule_id") or "")
    snippet = str(finding.get("code_snippet") or "")
    start = int(finding.get("start_line") or 0)
    window = _SINK_NORM_RE.sub(" ", snippet)[:240].strip()
    blob = f"{rule}|{start}|{window}".encode("utf-8", errors="replace")
    return hashlib.sha256(blob).hexdigest()[:20]


def cluster_key(finding: Dict[str, Any]) -> str:
    content_hash = str(finding.get("content_hash") or "")
    if content_hash:
        return f"{content_hash}:{finding.get('sink_signature') or ''}"
    rel = str(finding.get("relative_file_path") or finding.get("file_path") or "")
    return f"path:{rel}:{finding.get('rule_id') or ''}:{int(finding.get('start_line') or 0)}"


def _iter_html_files(source_dir: Path) -> Iterable[Path]:
    if not source_dir.is_dir():
        return
    for path in source_dir.rglob("*"):
        if path.is_file() and path.suffix.lower() in _HTML_SUFFIXES:
            yield path


def _iter_js_files(source_dir: Path) -> Iterable[Path]:
    if not source_dir.is_dir():
        return
    for path in source_dir.rglob("*"):
        if path.is_file() and path.suffix.lower() in _JS_SUFFIXES:
            yield path


def page_url_from_html_path(html_path: Path, source_dir: Path) -> str:
    try:
        rel = html_path.resolve().relative_to(source_dir.resolve()).as_posix()
    except Exception:
        rel = html_path.as_posix()
    if rel.startswith("html/"):
        rest = rel[5:]
        if rest:
            return "https://" + rest
    return rel


def _script_refs_from_html(text: str) -> List[str]:
    refs: List[str] = []
    for match in _SCRIPT_SRC_RE.finditer(text):
        ref = (match.group(1) or match.group(2) or "").strip().strip("\"'")
        if ref:
            refs.append(ref)
    for match in _PRELOAD_JS_RE.finditer(text):
        ref = (match.group(1) or "").strip()
        if ref:
            refs.append(ref)
    return refs


def load_js_source_index(source_dir: Path) -> Dict[str, List[str]]:
    """hash16 → original script URLs from js/sources.jsonl, when that index exists."""
    index: Dict[str, List[str]] = {}
    for candidate in (
        source_dir / "js" / "sources.jsonl",
        source_dir / "sources.jsonl",
    ):
        if not candidate.is_file():
            continue
        try:
            lines = candidate.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for line in lines:
            line = line.strip()
            if not line:
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            raw_hash = str(row.get("hash") or "")
            url = str(row.get("url") or "")
            if not raw_hash or not url:
                continue
            key = raw_hash[:16].lower()
            bucket = index.setdefault(key, [])
            if url not in bucket:
                bucket.append(url)
    return index


def _basename(ref: str) -> str:
    path = urlparse(ref).path if "://" in ref or ref.startswith("//") else ref.split("?")[0]
    return Path(path).name.lower()


def _ref_hash16(ref: str) -> str:
    name = _basename(ref)
    stem = name[:-3] if name.endswith(".js") else Path(name).stem
    if _HASH16_NAME_RE.match(stem):
        return stem.lower()
    return ""


def _norm_script_url(ref: str) -> str:
    raw = (ref or "").strip()
    if raw.startswith("//"):
        raw = "https:" + raw
    return raw.lower().split("#", 1)[0]


def build_embed_graph(
    source_dir: Path,
    *,
    origin_dir: Path | None = None,
) -> Dict[str, Any]:
    """Map local JS artifacts to the HTML pages that include them.

    Matching, in order:
    1. sources.jsonl URL appears as a script src on a page
    2. script src basename equals the local file basename
    3. script src contains the 16-hex crawl id
    4. gadget library filename (milo.js) appears in a script src
    """
    source_dir = Path(source_dir)
    origin = Path(origin_dir) if origin_dir is not None else source_dir
    url_index = load_js_source_index(origin)
    if not url_index:
        url_index = load_js_source_index(source_dir)

    pages: List[Dict[str, Any]] = []
    for html_path in _iter_html_files(source_dir):
        try:
            text = _decode_source(html_path.read_bytes())
        except OSError:
            continue
        refs = _script_refs_from_html(text)
        if not refs:
            continue
        page_url = page_url_from_html_path(html_path, source_dir)
        abs_refs = []
        for ref in refs:
            if ref.startswith("//"):
                abs_refs.append("https:" + ref)
            elif ref.startswith("http://") or ref.startswith("https://"):
                abs_refs.append(ref)
            else:
                abs_refs.append(urljoin(page_url + ("" if page_url.endswith("/") else "/"), ref))
        pages.append(
            {
                "html_path": str(html_path),
                "page_url": page_url,
                "script_refs": refs,
                "script_urls": abs_refs,
            }
        )

    js_entries: List[Dict[str, Any]] = []
    by_hash16: Dict[str, Dict[str, Any]] = {}
    by_basename: Dict[str, List[Dict[str, Any]]] = {}
    for js_path in _iter_js_files(source_dir):
        content_hash = file_content_hash(js_path)
        hash16 = file_hash16(js_path)
        fingerprint = library_fingerprint(js_path)
        served = list(url_index.get(hash16) or [])
        entry = {
            "path": str(js_path),
            "content_hash": content_hash,
            "hash16": hash16,
            "basename": js_path.name.lower(),
            "lib_fingerprint": fingerprint,
            "served_urls": served,
        }
        js_entries.append(entry)
        if hash16:
            by_hash16[hash16] = entry
        by_basename.setdefault(js_path.name.lower(), []).append(entry)

    embeds: Dict[str, List[Dict[str, str]]] = {}
    by_served: Dict[str, Dict[str, Any]] = {}
    by_served_path: Dict[str, Dict[str, Any]] = {}
    for h16, urls in url_index.items():
        entry = by_hash16.get(h16)
        if entry is None:
            continue
        for served in urls:
            norm = _norm_script_url(served)
            if norm:
                by_served[norm] = entry
            path = urlparse(served).path.lower()
            if path:
                by_served_path[path] = entry
                by_served_path[path.lstrip("/")] = entry

    fingerprinted = [entry for entry in js_entries if entry.get("lib_fingerprint")]

    def _add_embed(entry: Dict[str, Any], page: Dict[str, Any], via: str) -> None:
        key = str(entry.get("content_hash") or entry.get("hash16") or "")
        if not key:
            return
        item = {
            "page_url": str(page.get("page_url") or ""),
            "html_path": str(page.get("html_path") or ""),
            "via": via,
        }
        bucket = embeds.setdefault(key, [])
        if not any(existing["page_url"] == item["page_url"] and existing["via"] == via for existing in bucket):
            bucket.append(item)

    for page in pages:
        refs = list(page.get("script_refs") or [])
        abs_refs = list(page.get("script_urls") or [])
        combined = list(dict.fromkeys(refs + abs_refs))
        lowered_refs = [str(ref).lower() for ref in combined]
        for ref in combined:
            h16 = _ref_hash16(ref)
            if h16 and h16 in by_hash16:
                _add_embed(by_hash16[h16], page, "hash16_src")
            base = _basename(ref)
            for entry in by_basename.get(base, []):
                _add_embed(entry, page, "basename")
            norm = _norm_script_url(ref)
            entry = by_served.get(norm)
            if entry is not None:
                _add_embed(entry, page, "sources_jsonl")
            path = urlparse(norm).path.lower() if "://" in norm else urlparse("https://x/" + str(ref).lstrip("/")).path.lower()
            if path and path in by_served_path:
                _add_embed(by_served_path[path], page, "sources_jsonl")
            elif path.lstrip("/") in by_served_path:
                _add_embed(by_served_path[path.lstrip("/")], page, "sources_jsonl")
        for entry in fingerprinted:
            needle = f"{entry.get('lib_fingerprint')}.js"
            if any(needle in ref for ref in lowered_refs):
                _add_embed(entry, page, "lib_filename")

    return {
        "pages": pages,
        "js_entries": js_entries,
        "embeds": embeds,
        "url_index": url_index,
        "by_hash16": {key: value["path"] for key, value in by_hash16.items()},
    }


def _embeds_for_finding(finding: Dict[str, Any], embed_graph: Dict[str, Any] | None) -> List[Dict[str, str]]:
    if not embed_graph:
        return []
    embeds = embed_graph.get("embeds") or {}
    content_hash = str(finding.get("content_hash") or "")
    hash16 = str(finding.get("file_hash16") or "")
    found: List[Dict[str, str]] = []
    for key in (content_hash, hash16):
        for item in embeds.get(key) or []:
            if item not in found:
                found.append(item)
    return found


def attach_artifact(
    finding: Dict[str, Any],
    embed_graph: Dict[str, Any] | None = None,
) -> Dict[str, Any]:
    """Fill identity fields on a finding. Does not drop library gadgets."""
    abs_p = str(finding.get("absolute_file_path") or "")
    rel = str(finding.get("relative_file_path") or finding.get("file_path") or "")
    path: Optional[Path] = None
    if abs_p:
        path = Path(abs_p)
    elif rel and Path(rel).is_file():
        path = Path(rel)
    content_hash = ""
    hash16 = ""
    fingerprint = library_fingerprint_from_name(rel or abs_p)
    if path is not None and path.is_file():
        content_hash = file_content_hash(path)
        hash16 = file_hash16(path)
        fingerprint = library_fingerprint(path) or fingerprint
    finding["content_hash"] = content_hash
    finding["file_hash16"] = hash16
    finding["sink_signature"] = sink_signature(finding)
    finding["lib_fingerprint"] = fingerprint
    finding["cluster_key"] = cluster_key(finding)
    embed_hits = _embeds_for_finding(finding, embed_graph)
    finding["embed_pages"] = embed_hits
    finding["embed_urls"] = [item.get("page_url") or "" for item in embed_hits if item.get("page_url")]
    served: List[str] = []
    if embed_graph and hash16:
        served = list((embed_graph.get("url_index") or {}).get(hash16) or [])
    finding["served_urls"] = served
    if fingerprint:
        finding["artifact_kind"] = "library_gadget"
    else:
        finding["artifact_kind"] = "first_party"
    return finding


def cluster_by_artifact(findings: List[Dict[str, Any]]) -> tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Keep one representative per (content_hash, sink_signature)."""
    groups: Dict[str, List[Dict[str, Any]]] = {}
    order: List[str] = []
    for finding in findings:
        key = str(finding.get("cluster_key") or cluster_key(finding))
        if key not in groups:
            groups[key] = []
            order.append(key)
        groups[key].append(finding)

    kept: List[Dict[str, Any]] = []
    summaries: List[Dict[str, Any]] = []
    for key in order:
        items = groups[key]
        rep = _pick_representative(items)
        embed_urls: List[str] = []
        served_urls: List[str] = []
        files: List[str] = []
        for item in items:
            for url in item.get("embed_urls") or []:
                if url and url not in embed_urls:
                    embed_urls.append(url)
            for url in item.get("served_urls") or []:
                if url and url not in served_urls:
                    served_urls.append(url)
            rel = str(item.get("relative_file_path") or item.get("file_path") or "")
            if rel and rel not in files:
                files.append(rel)
        rep["cluster_count"] = len(items)
        rep["cluster_key"] = key
        rep["embed_urls"] = embed_urls
        rep["served_urls"] = served_urls
        rep["cluster_files"] = files
        kept.append(rep)
        if len(items) > 1:
            summaries.append(
                {
                    "analysis_status": "dedup_grouped",
                    "dedup_group_key": f"artifact:{key[:24]}",
                    "dedup_count": len(items),
                    "finding": rep,
                }
            )
    return kept, summaries


def _has_attacker_sink_arg(item: Dict[str, Any]) -> bool:
    facts = item.get("fact_pack") if isinstance(item.get("fact_pack"), dict) else {}
    if "has_attacker_source" in facts:
        return bool(facts.get("has_attacker_source"))
    from fact_pack import ATTACKER_SINK_ARG_KINDS, extract_sink_argument

    kind = extract_sink_argument(
        str(item.get("code_snippet") or ""),
        str(item.get("rule_id") or ""),
    ).get("kind")
    return kind in ATTACKER_SINK_ARG_KINDS


def _pick_representative(items: List[Dict[str, Any]]) -> Dict[str, Any]:
    def score(item: Dict[str, Any]) -> tuple:
        return (
            1 if _has_attacker_sink_arg(item) else 0,
            len(item.get("embed_urls") or []),
            1 if item.get("artifact_kind") == "first_party" else 0,
            -int(item.get("start_line") or 0),
        )

    return max(items, key=score)

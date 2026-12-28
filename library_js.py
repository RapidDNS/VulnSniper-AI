"""Identify third-party library/framework JS so flow analysis can skip it.

Trailmark/Jev should not spend slices on jquery/vue/react/lodash internals.
First-party callers of those APIs stay.
"""

from __future__ import annotations

import re
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, Optional

# Last path component only. First-party names like app.js / main.abc123.js stay.
_LIBRARY_FILENAME_RE = re.compile(
    r"(?i)^(?:"
    r"jquery(?:-\d+(?:\.\d+)*)?(?:\.min|\.slim|\.pack)?|"
    r"vue(?:\.runtime)?(?:\.esm(?:-browser)?)?(?:\.min)?|"
    r"vue-router(?:\.min)?|"
    r"vuex(?:\.min)?|"
    r"react(?:-dom)?(?:\.production|\.development)?(?:\.min)?|"
    r"lodash(?:\.min)?|"
    r"underscore(?:\.min)?|"
    r"zepto(?:\.min)?|"
    r"angular(?:\.min)?|"
    r"bootstrap(?:\.min|\.bundle)?|"
    r"moment(?:-with-locales)?(?:\.min)?|"
    r"axios(?:\.min)?|"
    r"highcharts(?:\.src)?|"
    r"echarts(?:\.min)?|"
    r"d3(?:\.min)?|"
    r"three(?:\.min)?|"
    r"vconsole(?:\.min)?|"
    r"eruda(?:\.min)?|"
    r"layui|"
    r"swiper(?:\.min)?|"
    r"slick(?:\.min)?|"
    r"modernizr(?:-\d+(?:\.\d+)*)?|"
    r"html5shiv|"
    r"core-js|"
    r"polyfill(?:\.min)?|"
    r"zone(?:\.min)?|"
    r"rxjs(?:\.umd)?(?:\.min)?|"
    r"preact(?:\.min)?|"
    r"backbone(?:\.min)?|"
    r"ember(?:\.min)?|"
    r"knockout(?:\.min)?|"
    r"ckeditor|"
    r"tinymce|"
    r"hls(?:\.min)?|"
    r"aegis|"
    r"sentry(?:\.browser)?(?:\.min)?|"
    r"tea[-_.]?sdk|"
    r"qapm|"
    r"seajs(?:\.min)?|"
    r"require(?:\.min)?|"
    r"layer(?:\.min)?|"
    r"gtag|"
    r"analytics|"
    r"ga|"
    r"webcomponents(?:-lite)?(?:\.min)?|"
    r"polymer(?:-\d+(?:\.\d+)*)?(?:\.min)?|"
    r"firebase(?:-\w+)?(?:\.js)?|"
    r"recaptcha|"
    r"amp-(?:min|shadow|inabox)?"
    r")(?:\.js|\.mjs|\.cjs)?$"
)

# Shared SDKs that contain real gadgets (milo eval of postMessage). Fingerprint
# and analyze them; do not skip. Cluster later by content hash.
_GADGET_FILENAME_RE = re.compile(r"(?i)^milo(?:\.min)?(?:\.js|\.mjs|\.cjs)?$")
_GADGET_LIBRARY_LABELS = {"milo"}

# License/banner in the first kilobyte. Do not match a random "jquery" mention in app code.
_LIBRARY_BANNERS: tuple[tuple[bytes, str], ...] = (
    (b"jquery javascript library", "jquery"),
    (b"/*! jquery v", "jquery"),
    (b"* jquery v", "jquery"),
    (b"jquery v1.", "jquery"),
    (b"jquery v2.", "jquery"),
    (b"jquery v3.", "jquery"),
    (b"vue.js v", "vue"),
    (b"@license react", "react"),
    (b"react.production.min.js", "react"),
    (b"react-dom.production.min.js", "react"),
    (b"lodash <https://lodash.com/>", "lodash"),
    (b"underscore.js", "underscore"),
    (b"zepto.js", "zepto"),
    (b"angularjs v", "angular"),
    (b"bootstrap v3", "bootstrap"),
    (b"bootstrap v4", "bootstrap"),
    (b"bootstrap v5", "bootstrap"),
    (b"moment.js", "moment"),
    (b"highcharts js", "highcharts"),
    (b"apache echarts", "echarts"),
    (b"[discuz!]", "discuz"),
    (b"vconsole v", "vconsole"),
    (b"@sentry/", "sentry"),
    (b"aegis-sdk", "aegis"),
    (b"tea-sdk", "tea-sdk"),
    (b"core-js", "core-js"),
    (b"/*! seajs", "seajs"),
    (b"seajs.version", "seajs"),
    (b"requirejs.org", "requirejs"),
    (b"require.js", "requirejs"),
    (b"/*! swiper", "swiper"),
    (b"swiper v", "swiper"),
    (b"layui v", "layui"),
    (b"sentsin.com", "layer"),
    (b"knockout javascript library", "knockout"),
    (b"eruda v", "eruda"),
    (b"hls.js", "hls"),
    (b"gtag/js", "gtag"),
    (b"google tag manager", "gtag"),
    (b"googletagmanager", "gtag"),
    (b"amp_version", "amp"),
    (b"amp-version", "amp"),
    (b"goog.provide", "closure"),
    (b"goog.require", "closure"),
    (b"webcomponents-lite", "webcomponents"),
    (b"webcomponents.js", "webcomponents"),
    (b"firebase.google.com", "firebase"),
    (b"recaptcha/releases", "recaptcha"),
)

_GADGET_BANNERS: tuple[tuple[bytes, str], ...] = (
    (b"milo.loader", "milo"),
)

_JS_SUFFIXES = {".js", ".mjs", ".cjs", ".jsx"}
_STAGE_SUFFIXES = _JS_SUFFIXES | {".ts", ".tsx", ".html", ".htm", ".vue"}


def _decode_source(raw: bytes) -> str:
    """Decode JS/HTML for Trailmark. Tencent crawls are often GBK; mixed files use replace."""
    for enc in ("utf-8-sig", "utf-8", "gb18030"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("gb18030", errors="replace")


def _decode_js_source(raw: bytes) -> str:
    return _decode_source(raw)


def _needs_utf8_rewrite(raw: bytes) -> bool:
    try:
        raw.decode("utf-8")
        return False
    except UnicodeDecodeError:
        return True


def is_json_junk_body(head: bytes) -> bool:
    s = head.lstrip()
    return bool(s[:1] in (b"{", b"[") and b'":' in s[:120] and b"function" not in s[:200])


def is_junk_js_body(head: bytes) -> bool:
    """JSON errors, HTML saved as .js, and empty stubs are not first-party source."""
    s = head.lstrip()
    if len(s) < 20:
        return True
    low = s.lower()
    if low.startswith(b"<") and (b"<html" in low or b"<!doctype" in low):
        return True
    if s[:1] in (b"{", b"[") and b'":' in s[:120] and b"function" not in s[:200]:
        return True
    return False


def stage_first_party_tree(source_dir: Path, dest_dir: Path) -> dict[str, int]:
    """Stage first-party JS/HTML into dest_dir as UTF-8. Skip libraries and junk bodies.

    Trailmark reads files as UTF-8. GBK pages must be rewritten, not hardlinked.
    """
    import os
    import shutil

    kept = skipped_lib = skipped_junk = 0
    dest_dir.mkdir(parents=True, exist_ok=True)
    for path in source_dir.rglob("*"):
        if not path.is_file():
            continue
        suf = path.suffix.lower()
        if suf not in _STAGE_SUFFIXES:
            continue
        try:
            raw = path.read_bytes()
        except OSError:
            skipped_junk += 1
            continue
        if suf in _JS_SUFFIXES:
            head = raw[:1024]
            if is_junk_js_body(head):
                skipped_junk += 1
                continue
            if library_js_reason(path, head):
                skipped_lib += 1
                continue
        text = _decode_source(raw)
        rel = path.relative_to(source_dir)
        target = dest_dir / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        if _needs_utf8_rewrite(raw):
            target.write_text(text, encoding="utf-8")
        else:
            try:
                os.link(path, target)
            except OSError:
                shutil.copy2(path, target)
        kept += 1
    src_index = source_dir / "js" / "sources.jsonl"
    if src_index.is_file():
        dest_index = dest_dir / "js" / "sources.jsonl"
        dest_index.parent.mkdir(parents=True, exist_ok=True)
        try:
            shutil.copy2(src_index, dest_index)
        except OSError:
            pass
    return {"kept": kept, "skipped_lib": skipped_lib, "skipped_junk": skipped_junk}


def library_js_reason_from_name(name: str) -> Optional[str]:
    base = Path(str(name or "")).name
    if not base:
        return None
    if _GADGET_FILENAME_RE.match(base):
        return None
    if _LIBRARY_FILENAME_RE.match(base):
        return f"filename:{base}"
    return None


def library_fingerprint_from_name(name: str) -> Optional[str]:
    base = Path(str(name or "")).name
    if not base:
        return None
    if _GADGET_FILENAME_RE.match(base):
        return "milo"
    if _LIBRARY_FILENAME_RE.match(base):
        return _label_from_filename(base)
    return None


def _label_from_filename(base: str) -> str:
    stem = base.lower()
    for suffix in (".min.js", ".js", ".mjs", ".cjs"):
        if stem.endswith(suffix):
            stem = stem[: -len(suffix)]
            break
    stem = re.sub(r"-\d+(?:\.\d+)*$", "", stem)
    for prefix in (
        "jquery",
        "vue-router",
        "vuex",
        "vue",
        "react-dom",
        "react",
        "lodash",
        "axios",
        "bootstrap",
        "moment",
        "highcharts",
        "echarts",
        "sentry",
        "seajs",
        "require",
        "layer",
        "swiper",
        "gtag",
        "analytics",
        "webcomponents",
        "polymer",
        "firebase",
        "recaptcha",
    ):
        if stem.startswith(prefix):
            return prefix
    return stem.split(".", 1)[0] or stem


def _banner_label(head: bytes) -> Optional[str]:
    low = head.lstrip().lower()
    prefix = low[:800]
    for needle, label in _GADGET_BANNERS:
        if needle in prefix:
            return label
    for needle, label in _LIBRARY_BANNERS:
        if needle in prefix:
            return label
    return None


def library_js_reason(path: Path, head: bytes | None = None) -> Optional[str]:
    named = library_js_reason_from_name(path.name)
    if named:
        return named
    if head is None:
        try:
            with path.open("rb") as fh:
                head = fh.read(1024)
        except OSError:
            return None
    label = _banner_label(head)
    if label and label not in _GADGET_LIBRARY_LABELS:
        return f"banner:{label}"
    return None


def library_fingerprint(path: Path, head: bytes | None = None) -> Optional[str]:
    named = library_fingerprint_from_name(path.name)
    if named:
        return named
    if head is None:
        try:
            with path.open("rb") as fh:
                head = fh.read(1024)
        except OSError:
            return None
    return _banner_label(head)


@lru_cache(maxsize=8192)
def _reason_cached(resolved: str) -> Optional[str]:
    return library_js_reason(Path(resolved))


def library_reason_for_finding(finding: Dict[str, Any]) -> Optional[str]:
    abs_p = str(finding.get("absolute_file_path") or "")
    rel = str(finding.get("file_path") or finding.get("relative_file_path") or "")
    root = str(finding.get("source_root") or "")
    named = library_js_reason_from_name(rel or abs_p)
    path: Optional[Path] = None
    if abs_p:
        path = Path(abs_p)
    elif root and rel:
        path = Path(root) / rel
    elif rel and Path(rel).is_file():
        path = Path(rel)
    if path is not None:
        try:
            resolved = str(path.resolve())
        except OSError:
            resolved = str(path)
        if path.is_file():
            return _reason_cached(resolved) or named
    return named

#!/usr/bin/env python3
"""
    unwebpack_sourcemap.py
    by rarecoil (github.com/rarecoil/unwebpack-sourcemap)

    Reads Webpack source maps and extracts the disclosed
    uncompiled/commented source code for review. Can detect and
    attempt to read sourcemaps from Webpack bundles with the `-d`
    flag. Puts source into a directory structure similar to dev.
"""

import gevent
from gevent import monkey
monkey.patch_all()
import argparse
import base64
import hashlib
import json
import os
import re
import string
import sys
from urllib.parse import unquote, urljoin, urlparse
from unicodedata import normalize

import requests
from bs4 import BeautifulSoup, SoupStrainer

from requests.packages.urllib3.exceptions import InsecureRequestWarning
requests.packages.urllib3.disable_warnings(InsecureRequestWarning)

class SourceMapExtractor(object):
    """Primary SourceMapExtractor class. Feed this arguments."""

    _target = None
    _method = "R"
    _attempt_sourcemap_detection = False
    _target_extracted_sourcemaps = []
    _is_local = False
    _path_sanitiser = None
    _results_path = os.path.join(
        os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
        "results.txt",
    )
    _f = open(_results_path, "a", encoding="utf-8")

    def __init__(self, url, output, method, detect=False, detect_type="all"):
        """Initialize the class."""
        """
        
        if not output:
            raise SourceMapExtractorError("output_directory must be set in options.")
        else:
            self._output_directory = os.path.abspath(options['output_directory'])
            if not os.path.isdir(self._output_directory):
                if options['make_directory'] is True:
                    os.mkdir(self._output_directory)
                else:
                    raise SourceMapExtractorError("output_directory does not exist. Pass --make-directory to auto-make it.")
        """
        self._output = output
        self._method = method.upper()
        self._target = url.strip()
        self._attempt_sourcemap_detection = detect
        self._detect_type = detect_type.lower()
        self._download_js = self._detect_type in ("all", "js")
        self._extract_sourcemap = self._detect_type in ("all", "sourcemap")
        self._saved_remote_assets = set()
        self._processed_remote_scripts = set()
        self._processed_dependency_roots = set()
        self._recorded_results = set()
        self._manifest_entries = []
        self._manifest_entry_keys = set()
        self._target_root = self._build_target_root(self._target)
        self._source_path_sanitiser = PathSanitiser(os.path.join(self._target_root, "src"))
        self._site_path_sanitiser = PathSanitiser(os.path.join(self._target_root, "site"))
        self._external_path_sanitisers = {}
        self._parsed_target = urlparse(self._target)
        self._target_netloc = self._parsed_target.netloc

        if self._method == "R":
            self._is_local = False
        elif self._method == "L":
            self._is_local = True
            self._target_netloc = ""

        #self._path_sanitiser = PathSanitiser(self._output_directory)

        #if options['local'] == True:
        #    self._is_local = True

        #if options['detect'] == True:
        #    self._attempt_sourcemap_detection = True

        #self._validate_target(url)


    def run(self):
        """Run extraction process."""
        if self._is_local == False:
            if self._should_detect_remote_assets():
                detected_sourcemaps = self._detect_js_sourcemaps(self._target)

                for sourcemap, script_uri in detected_sourcemaps:
                    self._parse_remote_sourcemap(sourcemap)
            else:
                if not self._extract_sourcemap:
                    print("WARNING: detect type %s does not handle direct sourcemap targets, skipping %s" % (
                        self._detect_type, self._target))
                    return
                self._record_result("SOURCEMAP", self._target)
                self._parse_remote_sourcemap(self._target)
            self._write_manifest()

        else:
            self._parse_sourcemap(self._target)
            self._write_manifest()


    def _build_target_root(self, target):
        return os.path.join(
            self._output,
            target.replace("//", "_").replace(":", "_").replace("/", "_"),
        )


    def _should_detect_remote_assets(self):
        parsed = urlparse(self._target)
        return not parsed.path.endswith(".map")


    def _record_result(self, result_type, target, detail=None):
        parts = [result_type, target]
        if detail:
            parts.append(detail)

        line = "\t".join(parts)
        if line in self._recorded_results:
            return

        self._recorded_results.add(line)
        self._f.write(line + "\n")
        self._f.flush()


    def _validate_target(self, target):
        """Do some basic validation on the target."""
        parsed = urlparse(target)
        if self._is_local is True:
            
            self._target = os.path.abspath(target)
            if not os.path.isfile(self._target):
                raise SourceMapExtractorError("uri_or_file is set to be a file, but doesn't seem to exist. check your path.")
        else:
            if parsed.scheme == "":
                raise SourceMapExtractorError("uri_or_file isn't a URI, and --local was not set. set --local?")
            file, ext = os.path.splitext(parsed.path)
            self._target = target
            if ext != '.map' and self._attempt_sourcemap_detection is False:
                print("WARNING: URI does not have .map extension, and --detect is not flagged.")


    def _parse_remote_sourcemap(self, uri):
        """GET a remote sourcemap and parse it."""
        data = self._get_sourcemap_data(uri)
        if data:
            self._record_manifest_entry("SOURCEMAP", uri, None)
            self._parse_sourcemap(data, True, uri)
        else:
            print("WARNING: Could not retrieve sourcemap from URI %s" % uri)


    def _detect_js_sourcemaps(self, uri):
        """Pull HTML, save related assets, and parse sourcemaps when available."""
        remote_sourcemaps = []
        detected_sources = set()
        fetched_scripts = set()
        data = self._get_remote_data(uri)

        if not data:
            return []

        print("Detecting sourcemaps in HTML at %s" % uri)
        if self._download_js:
            self._save_remote_asset(uri, data, "index.html", result_type="HTML")

        script_strainer = SoupStrainer("script")
        try:
            soup = BeautifulSoup(data, "html.parser", parse_only=script_strainer)
        except:
            return []

        inline_index = 0
        for script in soup:
            source = script.get("src")
            if source:
                next_target_uri = self._resolve_remote_uri(uri, source)
                if not next_target_uri or next_target_uri in fetched_scripts:
                    continue

                fetched_scripts.add(next_target_uri)
                self._process_remote_script(
                    next_target_uri,
                    remote_sourcemaps,
                    detected_sources,
                    result_type="JS",
                )
                continue

            inline_code = script.get_text()
            if inline_code and inline_code.strip():
                inline_index += 1
                inline_script_id = "%s#inline_%03d" % (uri, inline_index)
                if self._download_js:
                    self._save_inline_script(uri, inline_code, inline_index)
                self._process_javascript_dependencies(
                    uri,
                    inline_code,
                    remote_sourcemaps,
                    detected_sources,
                    parent_uri=inline_script_id,
                    source_id=inline_script_id,
                )

        return remote_sourcemaps


    def _parse_sourcemap(self, target, is_str=False, sourcemap_origin=None):
        map_data = ""
        if is_str is False:
            if os.path.isfile(target):
                with open(target, 'r', encoding='utf-8', errors='ignore') as f:
                    map_data = f.read()
        else:
            map_data = target

        # with the sourcemap data, pull directory structures
        try:
            map_object = json.loads(map_data)
        except json.JSONDecodeError:
            print("ERROR: Failed to parse sourcemap %s. Are you sure this is a sourcemap?" % target)
            return False
        except:
            return False

        # we need `sourcesContent` and `sources`.
        # do a basic validation check to make sure these exist and agree.
        if 'sources' not in map_object or 'sourcesContent' not in map_object:
            print("ERROR: Sourcemap does not contain sources and/or sourcesContent, cannot extract.")
            return False

        if len(map_object['sources']) != len(map_object['sourcesContent']):
            print("WARNING: sources != sourcesContent, filenames may not match content")

        idx = 0
        for source in map_object['sources']:
            if idx < len(map_object['sourcesContent']):
                path = source
                content = map_object['sourcesContent'][idx]
                idx += 1

                # remove webpack:// from paths
                # and do some checks on it
                write_path = self._get_sanitised_file_path(source)
                if write_path is not None:
                    try:
                        os.makedirs(os.path.dirname(write_path), mode=0o755, exist_ok=True)
                        with open(write_path, 'w', encoding='utf-8', errors='ignore') as f:
                            print("Writing %s..." % os.path.basename(write_path))
                            f.write(content)
                            f.write("\n")
                        self._record_manifest_entry(
                            "SOURCE",
                            source,
                            write_path,
                            parent=sourcemap_origin or target,
                        )
                    except:
                        pass
            else:
                break

    def _get_sanitised_file_path(self, sourcePath):
        """Sanitise webpack paths for separators/relative paths"""
        sourcePath = sourcePath.replace("webpack:///", "")
        exts = sourcePath.split(" ")

        if exts[0] == "external":
            print("WARNING: Found external sourcemap %s, not currently supported. Skipping" % exts[1])
            return None

        path, filename = os.path.split(sourcePath)
        if path[:2] == './':
            path = path[2:]
        if path[:3] == '../':
            path = 'parent_dir/' + path[3:]
        if path[:1] == '.':
            path = ""

        filepath = self._source_path_sanitiser.make_valid_file_path(path, filename)
        return filepath

    def _get_remote_data(self, uri):
        """Get remote data via http."""
        try:
            result = requests.get(uri,verify=False,timeout=30)
        
            if result.status_code == 200:
                return result.text
            else:
                print("WARNING: Got status code %d for URI %s" % (result.status_code, uri))
                return False
        except:
            return False


    def _get_sourcemap_data(self, uri):
        if uri.startswith("data:"):
            try:
                header, payload = uri.split(",", 1)
            except ValueError:
                return False

            try:
                if ";base64" in header:
                    return base64.b64decode(payload).decode("utf-8", errors="ignore")
                return unquote(payload)
            except:
                return False

        return self._get_remote_data(uri)


    def _resolve_remote_uri(self, base_uri, target_uri):
        if not target_uri:
            return None

        target_uri = target_uri.strip()
        if target_uri.startswith("data:"):
            return target_uri

        resolved_uri = urljoin(base_uri, target_uri)
        parsed_uri = urlparse(resolved_uri)
        if parsed_uri.scheme not in ("http", "https"):
            return None
        return resolved_uri


    def _detect_sourcemap_uri(self, asset_uri, js_data):
        tail = js_data[-8192:]
        regex = r'(?:\/\/[@#]\s*sourceMappingURL=([^\s]+)|\/\*[@#]\s*sourceMappingURL=([^\s*]+)\s*\*\/)'
        matches = re.findall(regex, tail)
        if not matches:
            return None

        raw_uri = next((item for item in matches[-1] if item), None)
        if not raw_uri:
            return None

        return self._resolve_remote_uri(asset_uri, raw_uri)


    def _looks_like_webpack_bundle(self, js_data):
        webpack_markers = (
            "__webpack_require__",
            "webpackJsonp",
            "webpackChunk",
            "window.webpackJsonp",
            "self.webpackChunk",
            "/******/",
        )
        return any(marker in js_data for marker in webpack_markers)


    def _looks_like_bundler_artifact(self, script_uri, js_data):
        if self._looks_like_webpack_bundle(js_data):
            return True

        parsed_uri = urlparse(script_uri)
        path = parsed_uri.path.lower()
        filename = os.path.basename(path)

        strong_path_patterns = (
            r"/_next/",
            r"/_nuxt/",
            r"/static/js/",
            r"/dist/",
            r"/build/",
            r"/chunks?/",
        )
        if any(re.search(pattern, path) for pattern in strong_path_patterns):
            return True

        strong_name_patterns = (
            r"^(?:manifest|vendor|runtime|polyfills)(?:[-._][a-z0-9_-]+)*\.js$",
            r"^(?:chunk-vendors|chunk-common|commons)(?:[-._][a-z0-9_-]+)*\.js$",
            r"^(?:app|index|main)(?:[-._][a-z0-9_-]{6,})+\.js$",
            r"^[0-9]+(?:[-._][a-z0-9_-]{6,})+\.js$",
        )
        if any(re.match(pattern, filename) for pattern in strong_name_patterns):
            return True

        hashed_asset_patterns = (
            r"/assets/.+\.[a-f0-9]{6,}\.js$",
            r"/assets/(?:index|app|main|vendor|runtime|polyfills)[-._][a-z0-9_-]{6,}\.js$",
        )
        if any(re.search(pattern, path) for pattern in hashed_asset_patterns):
            return True

        content_markers = (
            "self.__next_f",
            "__NEXT_DATA__",
            "__NUXT__",
            "window.__NUXT__",
            "parcelRequire",
            "__vitePreload",
            "vite/modulepreload-polyfill",
            "System.register(",
        )
        return any(marker in js_data for marker in content_markers)


    def _is_same_origin(self, uri):
        parsed_uri = urlparse(uri)
        return parsed_uri.netloc == self._target_netloc


    def _get_external_sanitiser(self, host):
        if host not in self._external_path_sanitisers:
            safe_host = re.sub(r"[^A-Za-z0-9._-]", "_", host)
            self._external_path_sanitisers[host] = PathSanitiser(
                os.path.join(self._target_root, "external", safe_host)
            )
        return self._external_path_sanitisers[host]


    def _process_remote_script(self, script_uri, remote_sourcemaps, detected_sources, result_type="JS", parent_uri=None):
        if not script_uri or script_uri in self._processed_remote_scripts:
            return

        self._processed_remote_scripts.add(script_uri)
        js_data = self._get_remote_data(script_uri)
        if not js_data:
            return

        sourcemap_uri = self._detect_sourcemap_uri(script_uri, js_data)
        if sourcemap_uri:
            if self._extract_sourcemap and sourcemap_uri not in detected_sources:
                detected_sources.add(sourcemap_uri)
                print("Detected sourcemap at remote location %s" % sourcemap_uri)
                if sourcemap_uri.startswith("data:"):
                    self._record_result("INLINE_SOURCEMAP", script_uri)
                else:
                    self._record_result("SOURCEMAP", sourcemap_uri, script_uri)
                remote_sourcemaps.append((sourcemap_uri, script_uri))

            if self._download_js:
                self._save_remote_asset(
                    script_uri,
                    js_data,
                    "index.js",
                    result_type=result_type,
                    result_detail=parent_uri if result_type == "JS_DEPENDENCY" else None,
                )

            self._process_javascript_dependencies(
                script_uri,
                js_data,
                remote_sourcemaps,
                detected_sources,
                parent_uri=script_uri,
                source_id=script_uri,
            )
            return

        if self._looks_like_bundler_artifact(script_uri, js_data):
            self._record_result("SKIP_BUNDLER_NO_SOURCEMAP", script_uri)
            print("Skipping bundler artifact without sourcemap %s" % script_uri)
            return

        if self._download_js:
            self._save_remote_asset(
                script_uri,
                js_data,
                "index.js",
                result_type=result_type,
                result_detail=parent_uri if result_type == "JS_DEPENDENCY" else None,
            )

        self._process_javascript_dependencies(
            script_uri,
            js_data,
            remote_sourcemaps,
            detected_sources,
            parent_uri=script_uri,
            source_id=script_uri,
        )


    def _process_javascript_dependencies(self, base_uri, js_data, remote_sourcemaps, detected_sources, parent_uri=None, source_id=None):
        dedupe_key = source_id or base_uri
        if not dedupe_key or dedupe_key in self._processed_dependency_roots:
            return

        self._processed_dependency_roots.add(dedupe_key)
        dependency_uris = self._extract_javascript_dependency_uris(base_uri, js_data)
        for dependency_uri in dependency_uris:
            self._process_remote_script(
                dependency_uri,
                remote_sourcemaps,
                detected_sources,
                result_type="JS_DEPENDENCY",
                parent_uri=parent_uri or base_uri,
            )


    def _extract_javascript_dependency_uris(self, base_uri, js_data):
        dependencies = []
        seen = set()

        patterns = (
            r"""(?:import|export)\s+(?:[^'"]*?\sfrom\s*)?["']([^"'#?][^"']*)["']""",
            r"""import\s*\(\s*["']([^"'#?][^"']*)["']\s*\)""",
            r"""new\s+(?:Worker|SharedWorker)\s*\(\s*["']([^"']+)["']""",
            r"""navigator\.serviceWorker\.register\s*\(\s*["']([^"']+)["']""",
        )

        for pattern in patterns:
            for dependency in re.findall(pattern, js_data):
                dependency_uri = self._resolve_javascript_dependency_uri(base_uri, dependency)
                if dependency_uri and dependency_uri not in seen:
                    seen.add(dependency_uri)
                    dependencies.append(dependency_uri)

        for call_args in re.findall(r"""importScripts\s*\((.*?)\)""", js_data, re.S):
            for dependency in re.findall(r"""["']([^"']+)["']""", call_args):
                dependency_uri = self._resolve_javascript_dependency_uri(base_uri, dependency)
                if dependency_uri and dependency_uri not in seen:
                    seen.add(dependency_uri)
                    dependencies.append(dependency_uri)

        return dependencies


    def _resolve_javascript_dependency_uri(self, base_uri, dependency):
        if not dependency:
            return None

        dependency = dependency.strip()
        if dependency.startswith(("http://", "https://", "//", "/", "./", "../")):
            resolved_uri = self._resolve_remote_uri(base_uri, dependency)
            if resolved_uri and not resolved_uri.startswith("data:"):
                return resolved_uri

        return None


    def _get_remote_asset_write_path(self, uri, default_filename, asset_kind):
        parsed_uri = urlparse(uri)
        relative_path = parsed_uri.path.lstrip("/")
        if asset_kind == "html":
            path, filename = self._split_html_output_path(parsed_uri, relative_path, default_filename)
        else:
            path, filename = self._split_script_output_path(parsed_uri, relative_path, default_filename)

        if parsed_uri.query:
            stem, ext = os.path.splitext(filename)
            query_hash = hashlib.md5(parsed_uri.query.encode("utf-8")).hexdigest()[:8]
            filename = "%s__%s%s" % (stem or "index", query_hash, ext)

        if self._is_same_origin(uri):
            return self._site_path_sanitiser.make_valid_file_path(path, filename)

        return self._get_external_sanitiser(parsed_uri.netloc).make_valid_file_path(path, filename)


    def _split_html_output_path(self, parsed_uri, relative_path, default_filename):
        if not relative_path or parsed_uri.path.endswith("/"):
            return relative_path.rstrip("/"), default_filename

        path, filename = os.path.split(relative_path)
        if os.path.splitext(filename)[1].lower() in (".html", ".htm"):
            return path, filename

        return relative_path, default_filename


    def _split_script_output_path(self, parsed_uri, relative_path, default_filename):
        if not relative_path or parsed_uri.path.endswith("/"):
            return relative_path.rstrip("/"), default_filename

        path, filename = os.path.split(relative_path)
        stem, ext = os.path.splitext(filename)
        if not ext:
            filename = "%s.js" % (stem or filename or "index")

        return path, filename


    def _write_text_file(self, write_path, content):
        if write_path is None:
            return

        os.makedirs(os.path.dirname(write_path), mode=0o755, exist_ok=True)
        with open(write_path, "w", encoding="utf-8", errors="ignore") as f:
            f.write(content)
            if content and not content.endswith("\n"):
                f.write("\n")


    def _save_remote_asset(self, uri, content, default_filename, result_type=None, result_detail=None):
        asset_kind = "html" if result_type == "HTML" else "script"
        write_path = self._get_remote_asset_write_path(uri, default_filename, asset_kind)
        if write_path is None or write_path in self._saved_remote_assets:
            return

        self._write_text_file(write_path, content)
        self._saved_remote_assets.add(write_path)
        if result_type:
            self._record_result(result_type, uri, result_detail)
            self._record_manifest_entry(result_type, uri, write_path, parent=result_detail)
        print("Saved remote asset %s" % write_path)


    def _save_inline_script(self, page_uri, content, index):
        parsed_uri = urlparse(page_uri)
        relative_path = parsed_uri.path.lstrip("/")

        if not relative_path or parsed_uri.path.endswith("/"):
            path = relative_path.rstrip("/")
            page_name = "index"
        else:
            path = os.path.dirname(relative_path)
            page_name = os.path.splitext(os.path.basename(relative_path))[0] or "index"

        inline_path = os.path.join(path, "_inline")
        filename = "%s_inline_%03d.js" % (page_name, index)
        write_path = self._site_path_sanitiser.make_valid_file_path(inline_path, filename)
        if write_path is None or write_path in self._saved_remote_assets:
            return

        self._write_text_file(write_path, content)
        self._saved_remote_assets.add(write_path)
        self._record_result("INLINE_JS", "%s#inline_%03d" % (page_uri, index))
        self._record_manifest_entry(
            "INLINE_JS",
            "%s#inline_%03d" % (page_uri, index),
            write_path,
            parent=page_uri,
        )
        print("Saved inline script %s" % write_path)


    def _record_manifest_entry(self, entry_type, source, local_path, parent=None):
        if local_path is None:
            local_path_value = None
        else:
            local_path_value = os.path.relpath(local_path, self._target_root)

        dedupe_key = (entry_type, source, local_path_value, parent)
        if dedupe_key in self._manifest_entry_keys:
            return

        self._manifest_entry_keys.add(dedupe_key)
        entry = {
            "type": entry_type,
            "source": source,
            "local_path": local_path_value,
        }
        if parent:
            entry["parent"] = parent

        self._manifest_entries.append(entry)


    def _write_manifest(self):
        manifest_path = os.path.join(self._target_root, "manifest.json")
        os.makedirs(self._target_root, mode=0o755, exist_ok=True)
        manifest = {
            "target": self._target,
            "detect_type": self._detect_type,
            "entries": self._manifest_entries,
        }
        with open(manifest_path, "w", encoding="utf-8") as f:
            json.dump(manifest, f, ensure_ascii=False, indent=2)

class PathSanitiser(object):
    """https://stackoverflow.com/questions/13939120/sanitizing-a-file-path-in-python"""

    EMPTY_NAME = "empty"

    empty_idx = 0
    root_path = ""

    def __init__(self, root_path):
        self.root_path = root_path

    def ensure_directory_exists(self, path_directory):
        if not os.path.exists(path_directory):
            os.makedirs(path_directory)

    def os_path_separators(self):
        seps = []
        for sep in os.path.sep, os.path.altsep:
            if sep:
                seps.append(sep)
        return seps

    def sanitise_filesystem_name(self, potential_file_path_name):
        # Sort out unicode characters
        valid_filename = normalize('NFKD', potential_file_path_name).encode('ascii', 'ignore').decode('ascii')
        # Replace path separators with underscores
        for sep in self.os_path_separators():
            valid_filename = valid_filename.replace(sep, '_')
        # Ensure only valid characters
        valid_chars = "-_.() {0}{1}".format(string.ascii_letters, string.digits)
        valid_filename = "".join(ch for ch in valid_filename if ch in valid_chars)
        # Ensure at least one letter or number to ignore names such as '..'
        valid_chars = "{0}{1}".format(string.ascii_letters, string.digits)
        test_filename = "".join(ch for ch in potential_file_path_name if ch in valid_chars)
        if len(test_filename) == 0:
            # Replace empty file name or file path part with the following
            valid_filename = self.EMPTY_NAME + '_' + str(self.empty_idx)
            self.empty_idx += 1
        return valid_filename

    def get_root_path(self):
        # Replace with your own root file path, e.g. '/place/to/save/files/'
        filepath = self.root_path
        filepath = os.path.abspath(filepath)
        # ensure trailing path separator (/)
        if not any(filepath[-1] == sep for sep in self.os_path_separators()):
            filepath = '{0}{1}'.format(filepath, os.path.sep)
        self.ensure_directory_exists(filepath)
        return filepath

    def path_split_into_list(self, path):
        # Gets all parts of the path as a list, excluding path separators
        parts = []
        while True:
            newpath, tail = os.path.split(path)
            if newpath == path:
                assert not tail
                if path and path not in self.os_path_separators():
                    parts.append(path)
                break
            if tail and tail not in self.os_path_separators():
                parts.append(tail)
            path = newpath
        parts.reverse()
        return parts

    def sanitise_filesystem_path(self, potential_file_path):
        # Splits up a path and sanitises the name of each part separately
        path_parts_list = self.path_split_into_list(potential_file_path)
        sanitised_path = ''
        for path_component in path_parts_list:
            sanitised_path = '{0}{1}{2}'.format(sanitised_path,
                self.sanitise_filesystem_name(path_component),
                os.path.sep)
        return sanitised_path

    def check_if_path_is_under(self, parent_path, child_path):
        # Using the function to split paths into lists of component parts, check that one path is underneath another
        child_parts = self.path_split_into_list(child_path)
        parent_parts = self.path_split_into_list(parent_path)
        if len(parent_parts) > len(child_parts):
            return False
        return all(part1==part2 for part1, part2 in zip(child_parts, parent_parts))

    def make_valid_file_path(self, path=None, filename=None):
        root_path = self.get_root_path()
        if path:
            sanitised_path = self.sanitise_filesystem_path(path)
            if filename:
                sanitised_filename = self.sanitise_filesystem_name(filename)
                complete_path = os.path.join(root_path, sanitised_path, sanitised_filename)
            else:
                complete_path = os.path.join(root_path, sanitised_path)
        else:
            if filename:
                sanitised_filename = self.sanitise_filesystem_name(filename)
                complete_path = os.path.join(root_path, sanitised_filename)
            else:
                complete_path = complete_path
        complete_path = os.path.abspath(complete_path)
        if self.check_if_path_is_under(root_path, complete_path):
            return complete_path
        else:
            return None

class SourceMapExtractorError(Exception):
    pass

def readfile(pfile):
    fp = open(pfile,"r")
    content = fp.read()
    fp.close()
    return content

if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="A tool to extract code from Webpack sourcemaps. Turns black boxes into gray ones.")
    parser.add_argument("-m", "--method", default="L",help="L:Local, R:Remote")
    parser.add_argument("-d", "--detect", action="store_true", default=False,
        help="Legacy flag. Remote HTML/JS detection is automatic for non-.map targets.")
    parser.add_argument(
        "-t", "--detect-type",
        choices=["all", "sourcemap", "js"],
        default="all",
        help="Remote detection mode: all=restore sourcemaps and save HTML/JS, sourcemap=only restore sourcemaps, js=only save HTML/JS."
    )
    parser.add_argument("-o","--output", default="./output/",
        help="Make the output directory if it doesn't exist.")
    
    parser.add_argument("uri_or_file", help="The target URI or file.")

    args = parser.parse_args()
    targets = []
    #print(args["uri_or_file"])
    if args.method=="R" and os.path.exists(args.uri_or_file):
        targets = [line.strip() for line in readfile(args.uri_or_file).split("\n") if line.strip()]
    else:
        target = args.uri_or_file
        targets.append(target)
    
    for target in targets:
        print(target)
        if target:
            extractor = SourceMapExtractor(target, args.output, args.method, args.detect, args.detect_type)
            extractor.run()
    #extractor = SourceMapExtractor(vars(args))
    #extractor.run()

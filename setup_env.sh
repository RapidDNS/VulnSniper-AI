#!/usr/bin/env bash
# Cross-platform install entry for Linux and macOS. Windows: py -3 deploy\install.py
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
exec python3 "$ROOT/deploy/install.py" "$@"

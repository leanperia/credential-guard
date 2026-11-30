#!/usr/bin/env bash
# Cursor command hook: JSON in, JSON decision out.
guard_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)" || exit 2
exec python3 "$guard_dir/credential_guard.py"

#!/bin/bash
# Refuse Go releases affected by GO-2026-7037 before building or packaging
# the HTTP agent. With a binary path, inspect its embedded build version.
set -euo pipefail

if (( $# > 1 )); then
    echo "usage: $0 [agent-binary]" >&2
    exit 2
fi

if (( $# == 0 )); then
    version_text="$(go version)"
    version_text="${version_text#go version }"
else
    version_text="$(go version "$1")"
    version_text="${version_text##*: }"
fi

if [[ "$version_text" == *devel* ]]; then
    echo "error: cannot establish a released Go toolchain version: $version_text" >&2
    exit 1
fi
if [[ "$version_text" =~ ^go1\.([0-9]+)\.([0-9]+)($|[[:space:]-]) ]]; then
    minor="${BASH_REMATCH[1]}"
    patch="${BASH_REMATCH[2]}"
else
    echo "error: cannot establish a released Go toolchain version: $version_text" >&2
    exit 1
fi

if (( minor < 26 || (minor == 26 && patch < 12) || (minor == 27 && patch < 5) )); then
    echo "error: affected Go toolchain: $version_text; require Go 1.26.12 or 1.27.5 or newer" >&2
    exit 1
fi

echo "==> patched Go toolchain: $version_text"

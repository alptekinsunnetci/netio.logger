#!/usr/bin/env bash
# Copyright 2026 Alptekin Sünnetci
# SPDX-License-Identifier: Apache-2.0
# Prints the license and notice files of every module compiled into the
# release binaries, for THIRD_PARTY_NOTICES.txt.
set -euo pipefail

modules() {
    for os in linux windows; do
        GOOS="$os" go list -deps \
            -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}} {{.Dir}}{{end}}{{end}}' .
    done | sort -u
}

echo "netio.logger includes the following third-party software."
echo "Each component is distributed under the license reproduced below."

section() {
    printf '\n\n================================================================================\n'
    printf '%s\n' "$1"
    printf '================================================================================\n'
}

section "Go standard library and runtime ($(go env GOVERSION))"
printf '\n--- LICENSE ---\n\n'
tr -d '\r' < "$(go env GOROOT)/LICENSE"

modules | while read -r path version dir; do
    files=()
    for f in "$dir"/*; do
        case "$(basename "$f")" in
            LICENSE* | LICENCE* | COPYING* | NOTICE*) [ -f "$f" ] && files+=("$f") ;;
        esac
    done
    if [ "${#files[@]}" -eq 0 ]; then
        echo "no license file found for $path" >&2
        exit 1
    fi
    section "$path $version"
    for f in "${files[@]}"; do
        printf '\n--- %s ---\n\n' "$(basename "$f")"
        tr -d '\r' < "$f"
    done
done

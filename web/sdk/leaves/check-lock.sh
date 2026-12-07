#!/usr/bin/env bash
# Fails unless this crate resolved the compiler crates the nodes run: the
# versions and checksums in its Cargo.lock must be those in the workspace lock.
# Cargo treats a copied lock only as a preference, so this is what holds it.

set -Eeuo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
repo_dir="$(cd -- "${script_dir}/../../.." && pwd)"

# "name version checksum" of every locked package of these names.
locked() {
    awk '
        /^\[\[package\]\]/ { name = ""; version = ""; checksum = "" }
        /^name = /     { name = $3 }
        /^version = /  { version = $3 }
        /^checksum = / {
            checksum = $3
            if (name ~ /^"(simplicityhl|simplicity-lang|simplicity-sys|elements)"$/)
                print name, version, checksum
        }
    ' "$1" | tr -d '"' | sort
}

ours="$(locked "${script_dir}/Cargo.lock")"
theirs="$(locked "${repo_dir}/Cargo.lock")"
if [[ -z "${ours}" || "${ours}" != "${theirs}" ]]; then
    echo "web/sdk/leaves resolved other compiler crates than the nodes:" >&2
    diff <(echo "${theirs}") <(echo "${ours}") >&2 || true
    exit 1
fi
echo "compiler crates match the workspace lock:"
echo "${ours}"

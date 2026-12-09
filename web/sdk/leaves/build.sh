#!/usr/bin/env bash
# Builds dist/leaves.wasm, the leaf compiler `@price-oracle/sdk/leaves` loads.
#
# The build runs in a container: the compiler has C parts, and building those
# for WebAssembly takes a clang with that backend, which macOS does not ship.
# The contract sources are read from contracts/src/artifacts, so `simplex
# build` has to have run in contracts first.

set -Eeuo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
repo_dir="$(cd -- "${script_dir}/../../.." && pwd)"
# The image is pinned by digest, so a moved tag cannot change the toolchain.
image="${LEAVES_BUILD_IMAGE:-rust:1.97.1-trixie@sha256:b1b3c9c0d921d7fa0a6d1f9ec7e4eab87f8c8ec97644c3d791450f131dec813f}"

for contract in account voucher; do
    source="${repo_dir}/contracts/src/artifacts/simf/${contract}.simf"
    if [[ ! -f "${source}" ]]; then
        echo "${source} is missing: run 'simplex build' in contracts first" >&2
        exit 1
    fi
done

# The workspace lock decides the compiler version, so the module compiles
# with the one the nodes run.
cp "${repo_dir}/Cargo.lock" "${script_dir}/Cargo.lock"
mkdir -p "${script_dir}/target/registry"

docker run --rm \
    --env "LEAVES_BUILD_JOBS=${LEAVES_BUILD_JOBS:-4}" \
    --volume "${repo_dir}:/src" \
    --volume "${script_dir}/target/registry:/usr/local/cargo/registry" \
    --workdir /src/web/sdk/leaves \
    "${image}" bash -euc '
        apt-get update -qq
        apt-get install --yes -qq --no-install-recommends clang llvm wasi-libc >/dev/null
        rustup target add wasm32-wasip1 >/dev/null
        export CC_wasm32_wasip1=clang AR_wasm32_wasip1=llvm-ar
        export CFLAGS_wasm32_wasip1="-isystem /usr/include/wasm32-wasi"
        cargo build --jobs "${LEAVES_BUILD_JOBS}" --release --target wasm32-wasip1
    '

# The build resolved its own lock; it must still be the nodes' compiler.
"${script_dir}/check-lock.sh"

mkdir -p "${script_dir}/../dist"
cp "${script_dir}/target/wasm32-wasip1/release/price_oracle_leaves.wasm" \
    "${script_dir}/../dist/leaves.wasm"
ls -l "${script_dir}/../dist/leaves.wasm"
# What a published module is checked against.
(cd "${script_dir}/../dist" && shasum -a 256 leaves.wasm | tee leaves.wasm.sha256)

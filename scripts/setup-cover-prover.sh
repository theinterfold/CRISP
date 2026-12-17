#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-3.0-only
#
# Sets up a machine to prove the availability cover (guest B) and checks the result against the
# pins of openvm-images.json and the checksums of openvm-setup.sha256. Needs the repository (for the
# pins and guest-avail/openvm.toml), the network, about 15 GB of disk for the OpenVM setup and, to
# prove, about 37 GB of RAM on a CPU.
#
#   scripts/setup-cover-prover.sh [--check-only] [directory]
#
# Everything lands in <directory> (default $HOME/.crisp-cover-prover) except the OpenVM setup of
# `cargo openvm setup`, which cargo-openvm keeps in ~/.openvm and which any OpenVM guest shares:
#   guest-avail.vmexe   the released executable, verified against the pinned SHA-256
#   tools/bin/interfold-openvm-prover   the worker, built from the pinned Interfold revision
#   keys/app.pk         the application key (it depends on openvm.toml only)
#   prepared/           the aggregation key and identity.json
#   prover.json         the worker configuration; export it as OPENVM_PROVER_CONFIG
#
# `--check-only` installs and downloads nothing: it verifies an existing setup and fails if a piece
# is missing.
#
# Environment:
#   CUDA=1                 also build the CUDA worker (tools-cuda/bin/interfold-openvm-prover); untested
#   SEGMENT_MEMORY_BYTES   the worker's segment memory limit (default 8589934592, the compute guest's)
#   RELEASE_TAG            the release holding the executable (default: derived from the pins file)
#   NICE=19                run the heavy steps at a low priority
set -euo pipefail

check_only=0
if [ "${1:-}" = "--check-only" ]; then check_only=1; shift; fi
[ "$#" -le 1 ] || { echo "Usage: setup-cover-prover.sh [--check-only] [directory]" >&2; exit 2; }

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
pins="$here/openvm-images.json"
sums="$here/openvm-setup.sha256"
dir="${1:-$HOME/.crisp-cover-prover}"
openvm_home="$HOME/.openvm" # cargo-openvm reads and writes nothing else
segment="${SEGMENT_MEMORY_BYTES:-8589934592}"
repo=theinterfold/CRISP
# The Interfold release of interfold-release.json and the commit its tag points to; cargo-openvm
# v2.0.2 and its commit. Immutable revisions, not tags. Move them with the release.
worker_release=0.20.0
worker_rev=a2d7e854570e45655111a879179e3813c0202ba5
cargo_openvm_rev=59a69b8b0cbee7011ac978e4cc07707ee3681944

low() { if [ -n "${NICE:-}" ]; then nice -n "$NICE" "$@"; else "$@"; fi; }
sha256() {
  if command -v sha256sum >/dev/null; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi
}
lower() { tr 'A-F' 'a-f' <<<"${1#0x}"; }
step() { echo; echo "== $*"; }
pin() { jq -r --arg k "$1" '.guests["guest-avail"][$k]' "$pins"; }
missing() { echo "$1 is missing: run the script without --check-only" >&2; exit 1; }

for tool in cargo rustup jq curl; do
  command -v "$tool" >/dev/null || { echo "$tool is needed" >&2; exit 2; }
done
[ "$(jq -r .version "$here/interfold-release.json")" = "$worker_release" ] || {
  echo "interfold-release.json moved: update worker_release and worker_rev in this script" >&2; exit 1; }
verifier_sha256="$(awk '$2 == "halo2/src/v2.0-base/verifier.bytecode.json" {print $1}' "$sums")"
[ -n "$verifier_sha256" ] || { echo "$sums has no entry for the verifier artifact" >&2; exit 1; }

mkdir -p "$dir"
dir="$(cd "$dir" && pwd)"

step "cargo-openvm v2.0.2 (59a69b8)"
if ! cargo openvm --version 2>/dev/null | grep -q 'v2.0.2 (59a69b8)'; then
  [ "$check_only" = 0 ] || missing "cargo-openvm v2.0.2"
  low cargo install --locked --git https://github.com/openvm-org/openvm.git --rev "$cargo_openvm_rev" cargo-openvm
  cargo openvm --version | grep -q 'v2.0.2 (59a69b8)' || { echo "cargo-openvm is not v2.0.2 (59a69b8)" >&2; exit 1; }
fi
cargo openvm --version

step "The executable of the release"
tag="${RELEASE_TAG:-openvm-guests-$(sha256 "$pins" | cut -c1-12)}"
vmexe="$dir/guest-avail.vmexe"
if [ ! -f "$vmexe" ]; then
  [ "$check_only" = 0 ] || missing "$vmexe"
  curl --proto '=https' --tlsv1.2 -fsSL --retry 5 -o "$vmexe.partial" \
    "https://github.com/$repo/releases/download/$tag/guest-avail.vmexe"
  mv "$vmexe.partial" "$vmexe"
fi
[ "$(sha256 "$vmexe")" = "$(lower "$(pin vmexe_sha256)")" ] || {
  echo "$vmexe (release $tag) does not have the pinned SHA-256 $(pin vmexe_sha256); delete it and use the release of the pins file" >&2
  exit 1
}
echo "release $tag: guest-avail.vmexe has the pinned SHA-256"

step "The OpenVM setup (Halo2 key, KZG parameters, verifier), checked against openvm-setup.sha256"
if [ ! -f "$openvm_home/halo2.pk" ] || [ ! -f "$openvm_home/internal_recursive.pk" ] || [ ! -f "$openvm_home/halo2/src/v2.0-base/verifier.bytecode.json" ]; then
  [ "$check_only" = 0 ] || missing "$openvm_home"
  low cargo openvm setup --evm --download
fi
# halo2.pk is 10 GB: a few minutes.
if command -v sha256sum >/dev/null; then
  (cd "$openvm_home" && low sha256sum --check --quiet "$sums")
else
  (cd "$openvm_home" && low shasum -a 256 --check --quiet "$sums")
fi
echo "all $(wc -l <"$sums" | tr -d ' ') files of $openvm_home match"

step "Application key, and the commitments recomputed from the executable"
manifest="$here/guest-avail/Cargo.toml"
mkdir -p "$dir/keys"
if [ ! -f "$dir/keys/app.pk" ] || [ ! -f "$dir/keys/agg_prefix.pk" ]; then
  [ "$check_only" = 0 ] || missing "$dir/keys"
  cargo openvm keygen --manifest-path "$manifest" --output-dir "$dir/keys" --target-dir "$dir/target"
fi
commit="$(cargo openvm commit --manifest-path "$manifest" --exe "$vmexe" --app-pk "$dir/keys/app.pk" \
  --agg-prefix-pk "$dir/keys/agg_prefix.pk" --output-dir "$dir/keys" --target-dir "$dir/target")"
exe_commit="$(sed -n 's/^exe commit: //p' <<<"$commit")"
vm_commit="$(sed -n 's/^vm commit: //p' <<<"$commit")"
[ "$(lower "$exe_commit")" = "$(lower "$(pin exe_commit)")" ] || { echo "exe commit $exe_commit, pinned $(pin exe_commit)" >&2; exit 1; }
[ "$(lower "$vm_commit")" = "$(lower "$(pin vm_commit)")" ] || { echo "vm commit $vm_commit, pinned $(pin vm_commit)" >&2; exit 1; }
echo "exe commit $exe_commit, vm commit $vm_commit: the pinned ones"

step "The worker"
install_worker() { # <root> [cargo arguments]
  low cargo install --locked --git https://github.com/theinterfold/interfold --rev "$worker_rev" \
    interfold-openvm-prover --root "$1" "${@:2}"
}
worker="$dir/tools/bin/interfold-openvm-prover"
if [ ! -x "$worker" ]; then
  [ "$check_only" = 0 ] || missing "$worker"
  install_worker "$dir/tools"
fi
cuda_worker="$dir/tools-cuda/bin/interfold-openvm-prover"
if [ "${CUDA:-}" = 1 ]; then
  if [ ! -x "$cuda_worker" ]; then
    [ "$check_only" = 0 ] || missing "$cuda_worker"
    install_worker "$dir/tools-cuda" --features cuda
  fi
  "$cuda_worker" probe
fi

step "The worker configuration"
identity_matches() { # <identity.json>
  [ -f "$1" ] && [ "$(lower "$(jq -r .app_commit.app_exe_commit "$1")")" = "$(lower "$(pin exe_commit)")" ] \
    && [ "$(lower "$(jq -r .app_commit.app_vm_commit "$1")")" = "$(lower "$(pin vm_commit)")" ]
}
if ! { identity_matches "$dir/prepared/identity.json" && [ -f "$dir/prepared/aggregation.pk" ]; }; then
  [ "$check_only" = 0 ] || missing "$dir/prepared"
  rm -rf "$dir/prepared" "$dir/prepared.new"
  low "$worker" prepare "$dir/keys/app.pk" "$vmexe" "$dir/prepared.new"
  mv "$dir/prepared.new" "$dir/prepared"
fi
identity_matches "$dir/prepared/identity.json" || { echo "prepared/identity.json is not the pinned identity" >&2; exit 1; }
rm -f "$dir/prover.json.new"
"$worker" write-config "$dir/prover.json.new" "$dir/keys/app.pk" "$vmexe" "$dir/prepared" "$openvm_home" "$segment"

step "Checks against the pins"
new="$dir/prover.json.new"
identity_matches "$new" || { echo "prover.json: not the pinned identity" >&2; exit 1; }
[ "$(jq -r .verifier_sha256 "$new")" = "$verifier_sha256" ] || { echo "prover.json: another verifier artifact" >&2; exit 1; }
# Loads every key and parameter file and the verifier, and checks the identity against the
# executable: what `prove` would otherwise find out hours in.
low "$worker" check "$new"
mv "$new" "$dir/prover.json"

step "Ready"
if [ "${CUDA:-}" = 1 ]; then
  # prove-cover.sh prefers OPENVM_PROVER_BIN over OPENVM_PROVER_BIN_CUDA: set only the CUDA one.
  echo "export OPENVM_PROVER_BIN_CUDA=\"$cuda_worker\""
else
  echo "export OPENVM_PROVER_BIN=\"$worker\""
fi
echo "export OPENVM_PROVER_CONFIG=\"$dir/prover.json\""
echo "scripts/prove-cover.sh <server-url> <e3-id>"

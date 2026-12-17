#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-3.0-only
#
# Sets up a machine to prove the availability cover (guest B) and checks the result against the
# pins of openvm-images.json. Needs the repository (for the pins and guest-avail/openvm.toml), the
# network, about 15 GB of disk for the OpenVM setup and, to prove, about 37 GB of RAM on a CPU.
#
#   scripts/setup-cover-prover.sh [directory]
#
# Everything lands in <directory> (default $HOME/.crisp-cover-prover) except the OpenVM setup of
# `cargo openvm setup`, which stays in ~/.openvm and is shared with any other OpenVM guest:
#   guest-avail.vmexe   the released executable, verified against the pinned SHA-256
#   tools/bin/interfold-openvm-prover   the worker, built from the Interfold release in interfold-release.json
#   keys/app.pk         the application key (it depends on openvm.toml only)
#   prepared/           the aggregation key and identity.json
#   prover.json         the worker configuration; export it as OPENVM_PROVER_CONFIG
#
# Environment:
#   CUDA=1                 also build the CUDA worker (tools-cuda/bin/interfold-openvm-prover); untested here
#   SEGMENT_MEMORY_BYTES   the worker's segment memory limit (default 8589934592, what the compute guest uses)
#   OPENVM_HOME            the OpenVM setup directory (default ~/.openvm)
#   RELEASE_TAG            the release holding the executable (default: derived from the pins file)
#   NICE=19                run the heavy steps at a low priority
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
pins="$here/openvm-images.json"
dir="${1:-$HOME/.crisp-cover-prover}"
openvm_home="${OPENVM_HOME:-$HOME/.openvm}"
segment="${SEGMENT_MEMORY_BYTES:-8589934592}"
verifier_sha256=6f2dac7ec5dd42fbff0d5a1e5ba99e3b53c005d94dc699b5dc4c50b0bd891b99
repo=theinterfold/CRISP
low=()
[ -z "${NICE:-}" ] || low=(nice -n "$NICE")

for tool in cargo rustup jq curl; do
  command -v "$tool" >/dev/null || { echo "$tool is needed" >&2; exit 2; }
done
sha256() {
  if command -v sha256sum >/dev/null; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi
}
lower() { tr 'A-F' 'a-f' <<<"${1#0x}"; }
step() { echo; echo "== $*"; }
pin() { jq -r --arg k "$1" '.guests["guest-avail"][$k]' "$pins"; }

mkdir -p "$dir"
dir="$(cd "$dir" && pwd)"

step "cargo-openvm v2.0.2 (59a69b8)"
if ! cargo openvm --version 2>/dev/null | grep -q 'v2.0.2 (59a69b8)'; then
  "${low[@]}" cargo install --locked --git https://github.com/openvm-org/openvm.git --tag v2.0.2 cargo-openvm
fi
cargo openvm --version

step "The executable of the release"
tag="${RELEASE_TAG:-openvm-guests-$(sha256 "$pins" | cut -c1-12)}"
vmexe="$dir/guest-avail.vmexe"
if [ ! -f "$vmexe" ]; then
  curl --proto '=https' --tlsv1.2 -fsSL --retry 5 -o "$vmexe.partial" \
    "https://github.com/$repo/releases/download/$tag/guest-avail.vmexe"
  mv "$vmexe.partial" "$vmexe"
fi
[ "$(sha256 "$vmexe")" = "$(lower "$(pin vmexe_sha256)")" ] || {
  echo "$vmexe (release $tag) does not have the pinned SHA-256 $(pin vmexe_sha256); delete it and use the release of the pins file" >&2
  exit 1
}
echo "release $tag: guest-avail.vmexe has the pinned SHA-256"

step "The OpenVM setup (Halo2 key, KZG parameters, verifier)"
verifier="$openvm_home/halo2/src/v2.0-base/verifier.bytecode.json"
if [ ! -f "$openvm_home/halo2.pk" ] || [ ! -f "$verifier" ] || [ ! -f "$openvm_home/internal_recursive.pk" ]; then
  "${low[@]}" cargo openvm setup --evm --download
fi
[ "$(sha256 "$verifier")" = "$verifier_sha256" ] || {
  echo "$verifier is not the OpenVM v2.0-base verifier ($verifier_sha256)" >&2; exit 1; }
echo "verifier artifact: $verifier_sha256"

step "Application key, and the commitments recomputed from the executable"
manifest="$here/guest-avail/Cargo.toml"
mkdir -p "$dir/keys"
if [ ! -f "$dir/keys/app.pk" ]; then
  cargo openvm keygen --manifest-path "$manifest" --output-dir "$dir/keys"
fi
commit="$(cargo openvm commit --manifest-path "$manifest" --exe "$vmexe" --app-pk "$dir/keys/app.pk" \
  --agg-prefix-pk "$dir/keys/agg_prefix.pk" --output-dir "$dir/keys")"
exe_commit="$(sed -n 's/^exe commit: //p' <<<"$commit")"
vm_commit="$(sed -n 's/^vm commit: //p' <<<"$commit")"
rm -rf "$here/guest-avail/openvm"
[ "$(lower "$exe_commit")" = "$(lower "$(pin exe_commit)")" ] || { echo "exe commit $exe_commit, pinned $(pin exe_commit)" >&2; exit 1; }
[ "$(lower "$vm_commit")" = "$(lower "$(pin vm_commit)")" ] || { echo "vm commit $vm_commit, pinned $(pin vm_commit)" >&2; exit 1; }
echo "exe commit $exe_commit, vm commit $vm_commit: the pinned ones"

step "The worker"
release="$(jq -r .version "$here/interfold-release.json")"
install_worker() { # <root> [cargo features]
  "${low[@]}" cargo install --locked --git https://github.com/theinterfold/interfold --tag "v$release" \
    interfold-openvm-prover --root "$1" "${@:2}"
}
install_worker "$dir/tools"
worker="$dir/tools/bin/interfold-openvm-prover"
if [ "${CUDA:-}" = 1 ]; then
  install_worker "$dir/tools-cuda" --features cuda
  "$dir/tools-cuda/bin/interfold-openvm-prover" probe
fi

step "The worker configuration"
if [ ! -d "$dir/prepared" ]; then
  "${low[@]}" "$worker" prepare "$dir/keys/app.pk" "$vmexe" "$dir/prepared"
fi
"$worker" write-config "$dir/prover.json.new" "$dir/keys/app.pk" "$vmexe" "$dir/prepared" "$openvm_home" "$segment"
mv "$dir/prover.json.new" "$dir/prover.json"

step "Checks against the pins"
config_exe="$(jq -r .app_commit.app_exe_commit "$dir/prover.json")"
config_vm="$(jq -r .app_commit.app_vm_commit "$dir/prover.json")"
[ "$(lower "$config_exe")" = "$(lower "$(pin exe_commit)")" ] || { echo "prover.json: exe commit $config_exe" >&2; exit 1; }
[ "$(lower "$config_vm")" = "$(lower "$(pin vm_commit)")" ] || { echo "prover.json: vm commit $config_vm" >&2; exit 1; }
[ "$(jq -r .verifier_sha256 "$dir/prover.json")" = "$verifier_sha256" ] || { echo "prover.json: another verifier artifact" >&2; exit 1; }
# Loads every key, both KZG parameter files and the verifier, and checks the identity against the
# executable: what `prove` would otherwise find out hours in.
"${low[@]}" "$worker" check "$dir/prover.json"

step "Ready"
cat <<DONE
export OPENVM_PROVER_BIN="$worker"
export OPENVM_PROVER_CONFIG="$dir/prover.json"
scripts/prove-cover.sh <server-url> <e3-id>
DONE

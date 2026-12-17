#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-3.0-only
#
# The availability cover's seal path against real crypto: the OpenVM receipt verifier and Halo2
# verifier on an anvil node, guest B (`guest-avail`) proved by the real worker through
# scripts/prove-cover.sh, and the server's real HTTP routes. It shows that a valid seal is accepted
# and stages `A || tail`, that a tampered seal is refused with 422, and that an unreachable node is
# 503. The round is synthetic (valid Avail proofs made by `avail-cover`); its L1 state is set on
# scripts/fixtures/CoverFixtureProgram.sol. Nothing is sent anywhere but the local anvil.
#
#   scripts/cover-real-crypto.sh
#
# Environment:
#   OPENVM_PROVER_BIN   the worker, interfold-openvm-prover (built from the Interfold release)
#   APP_PK, VMEXE       guest-avail's application key and executable (`cargo openvm keygen`/`build`)
#   SETUP_DIR           what `cargo openvm setup --evm` wrote (default ~/.openvm)
#   WORK_DIR            scratch space (default: a temporary directory); needs ~1 GB
#   INTERFOLD           an Interfold checkout with packages/interfold-contracts (the receipt verifier)
#   PINNED_IMAGE=1      the released guest: the Halo2 verifier's runtime code is placed at the address
#                       openvm-images.json names, and the receipt verifier built from the pinned
#                       commitments must have the pinned image id (the run fails otherwise)
# Needs anvil, cast, forge, jq, curl and xxd. About 37 GB of RAM for the proof on a CPU.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
bin="${OPENVM_PROVER_BIN:?Set OPENVM_PROVER_BIN}"
app_pk="${APP_PK:?Set APP_PK}"
vmexe="${VMEXE:?Set VMEXE}"
setup="${SETUP_DIR:-$HOME/.openvm}"
interfold="${INTERFOLD:?Set INTERFOLD}"
work="${WORK_DIR:-$(mktemp -d)}"
mkdir -p "$work"
port="${ANVIL_PORT:-8613}"
rpc="http://127.0.0.1:$port"
# anvil's first dev account: it exists only on a throw-away local chain.
key=0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80

# The worker's identity for the executable, and its configuration.
[ -d "$work/prepared" ] || "$bin" prepare "$app_pk" "$vmexe" "$work/prepared"
"$bin" write-config "$work/config.json" "$app_pk" "$vmexe" "$work/prepared" "$setup" 8589934592
exe="$(jq -r .app_commit.app_exe_commit "$work/config.json")"
vm="$(jq -r .app_commit.app_vm_commit "$work/config.json")"

lower_hex() { tr 'A-F' 'a-f' <<<"${1#0x}"; }

# The node, and the real contracts: the Halo2 verifier of the OpenVM setup, the receipt verifier of
# Interfold over it, and fixtures for VectorX and the program's getters.
anvil --chain-id 1 --port "$port" --silent &
anvil_pid=$!
trap 'kill $anvil_pid 2>/dev/null || true' EXIT
for _ in $(seq 50); do cast chain-id --rpc-url "$rpc" >/dev/null 2>&1 && break; sleep 0.2; done

deploy() { cast send --rpc-url "$rpc" --private-key "$key" --create "$1" --json | jq -r .contractAddress; }
halo2="$(deploy "$(jq -r .bytecode "$setup/halo2/src/v2.0-base/verifier.bytecode.json")")"
if [ "${PINNED_IMAGE:-}" = 1 ]; then
  pinned_halo2="$(jq -r .halo2_verifier "$here/openvm-images.json")"
  cast rpc --rpc-url "$rpc" anvil_setCode "$pinned_halo2" "$(cast code --rpc-url "$rpc" "$halo2")" >/dev/null
  echo "Halo2 verifier runtime code keccak $(cast keccak "$(cast code --rpc-url "$rpc" "$pinned_halo2")") placed at $pinned_halo2"
  halo2="$pinned_halo2"
fi

sol="$work/sol"
mkdir -p "$sol/src/verifiers" "$sol/src/interfaces"
contracts="$interfold/packages/interfold-contracts/contracts"
cp "$contracts/verifiers/OpenVmReceiptVerifier.sol" "$sol/src/verifiers/"
cp "$contracts/interfaces/IOpenVmReceiptVerifier.sol" "$sol/src/interfaces/"
cp "$here/scripts/fixtures/CoverFixtureProgram.sol" "$here/extensions/aztec/l1/contracts/test/MockVectorx.sol" "$sol/src/"
printf '[profile.default]\nsrc="src"\nout="out"\nsolc="0.8.28"\nevm_version="cancun"\n' >"$sol/foundry.toml"
(cd "$sol" && forge build >/dev/null)
artifact() { jq -r .bytecode.object "$sol/out/$1.sol/$2.json"; }

verifier="$(deploy "$(artifact OpenVmReceiptVerifier OpenVmReceiptVerifier)$(cast abi-encode 'c(address,bytes32,bytes32)' "$halo2" "$exe" "$vm" | cut -c3-)")"
image_id="$(cast call --rpc-url "$rpc" "$verifier" 'imageId()(bytes32)')"
vectorx="$(deploy "$(artifact MockVectorx MockVectorx)")"
program="$(deploy "$(artifact CoverFixtureProgram CoverFixtureProgram)$(cast abi-encode 'c(address,bytes32,address)' "$verifier" "$image_id" "$vectorx" | cut -c3-)")"
echo "halo2 $halo2, receipt verifier $verifier (image $image_id), vectorx $vectorx, program $program"

if [ "${PINNED_IMAGE:-}" = 1 ]; then
  [ "$(lower_hex "$image_id")" = "$(lower_hex "$(jq -r '.guests["guest-avail"].image_id' "$here/openvm-images.json")")" ] || { echo "image id $image_id is not the pinned one" >&2; exit 1; }
  cp "$here/openvm-images.json" "$work/openvm-images.json"
else
# The pin this build of the guest has: not the released one, which needs the pinned container.
vmexe_sha="$(shasum -a 256 "$vmexe" | cut -d' ' -f1)"
jq --arg exe "$exe" --arg vm "$vm" --arg sha "$vmexe_sha" --arg id "$image_id" \
  '.guests["guest-avail"] = {exe_commit: $exe, vm_commit: $vm, vmexe_sha256: $sha, image_id: $id}' \
  "$here/openvm-images.json" >"$work/openvm-images.json"
fi

export REAL_RPC_URL="$rpc" REAL_SENDER_KEY="$key" REAL_PROGRAM="$program" REAL_VECTORX="$vectorx"
export REAL_VERIFIER="$verifier" REAL_IMAGE_ID="$image_id" REAL_EXE_COMMIT="$exe" REAL_ANVIL_PID="$anvil_pid"
export REAL_PROVE_SCRIPT="$here/scripts/prove-cover.sh"
export OPENVM_PROVER_BIN="$bin" OPENVM_PROVER_CONFIG="$work/config.json" PINS="$work/openvm-images.json" WORK_DIR="$work/prove"
cd "$here"
cargo test -p crisp --lib real_receipt_verifier_accepts_and_refuses_seals_over_http -- --ignored --nocapture

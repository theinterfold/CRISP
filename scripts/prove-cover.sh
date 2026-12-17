#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-3.0-only
#
# Proves the availability cover (guest B) of one round and submits the seal to the CRISP server.
# Run it where the memory and the keys are: the prover machine that proves the compute guest, or any
# machine with the OpenVM setup (about 37 GB of RAM on a CPU, less on a GPU).
#
#   scripts/prove-cover.sh <server-url> <e3-id>
#
# Environment:
#   OPENVM_PROVER_BIN     the worker, interfold-openvm-prover (or OPENVM_PROVER_BIN_CUDA)
#   OPENVM_PROVER_CONFIG  the worker configuration of guest B (`write-config` with guest-avail's
#                         application key and executable); absolute paths inside
#   PINS                  openvm-images.json (default: the one beside this script's repository)
#   WORK_DIR              scratch space for the input and the seal (default: a temporary directory)
#
# It checks, before proving, that the executable in the worker configuration is the pinned one
# (SHA-256 and execution commitment of the `guest-avail` entry), that the server asks for the same
# commitment, and that the downloaded input and journal match the digests the server announced.
# The server checks the seal against the program's receipt verifier before it accepts it.
set -euo pipefail

server="${1:?Usage: prove-cover.sh <server-url> <e3-id>}"
e3="${2:?Usage: prove-cover.sh <server-url> <e3-id>}"
server="${server%/}"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
pins="${PINS:-$here/openvm-images.json}"
bin="${OPENVM_PROVER_BIN:-${OPENVM_PROVER_BIN_CUDA:-}}"
config="${OPENVM_PROVER_CONFIG:-}"
[ -n "$bin" ] || { echo "Set OPENVM_PROVER_BIN (or OPENVM_PROVER_BIN_CUDA) to interfold-openvm-prover" >&2; exit 2; }
[ -f "$config" ] || { echo "Set OPENVM_PROVER_CONFIG to the worker configuration of guest-avail" >&2; exit 2; }
for tool in curl jq xxd; do
  command -v "$tool" >/dev/null || { echo "$tool is needed" >&2; exit 2; }
done

sha256() {
  if command -v sha256sum >/dev/null; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi
}
lower() { tr 'A-F' 'a-f' <<<"${1#0x}"; }

work="${WORK_DIR:-$(mktemp -d)}"
mkdir -p "$work"
echo "Scratch space: $work"

# 1. What the server wants proved.
status="$(curl -sS -o "$work/meta.json" -w '%{http_code}' "$server/availability/cover-input/$e3")"
case "$status" in
  200) ;;
  425) echo "Round $e3 is not ready: $(jq -c . "$work/meta.json")" >&2; exit 3 ;;
  409) echo "Round $e3 cannot be covered: $(jq -c . "$work/meta.json")" >&2; exit 4 ;;
  404) echo "The server proves no availability cover for round $e3" >&2; exit 4 ;;
  *) echo "The server answered $status: $(cat "$work/meta.json")" >&2; exit 5 ;;
esac
exe_commit="$(jq -r .exe_commit "$work/meta.json")"
journal="$(jq -r .journal "$work/meta.json")"
journal_sha="$(jq -r .journal_sha256 "$work/meta.json")"
input_sha="$(jq -r .input_sha256 "$work/meta.json")"
input_bytes="$(jq -r .input_bytes "$work/meta.json")"
echo "Round $e3: $(jq -r .num_inputs "$work/meta.json") inputs, $(jq '.ranges | length' "$work/meta.json") ranges, input $input_bytes bytes"

# 2. The executable and the commitment are the pinned ones.
pinned_exe="$(jq -r '.guests["guest-avail"].exe_commit' "$pins")"
pinned_sha="$(jq -r '.guests["guest-avail"].vmexe_sha256' "$pins")"
[ "$(lower "$exe_commit")" = "$(lower "$pinned_exe")" ] || {
  echo "The server asks for execution commitment $exe_commit, but $pins pins $pinned_exe" >&2; exit 6; }
config_exe="$(jq -r '.app_commit.app_exe_commit' "$config")"
[ "$(lower "$config_exe")" = "$(lower "$pinned_exe")" ] || {
  echo "The worker configuration is for execution commitment $config_exe, not the pinned $pinned_exe" >&2; exit 6; }
vmexe="$(jq -r .executable "$config")"
[ "$(sha256 "$vmexe")" = "$(lower "$pinned_sha")" ] || {
  echo "$vmexe is not the released guest-avail executable (SHA-256 $pinned_sha): use the file of the release, not a local build" >&2; exit 6; }

# 3. The input and the journal.
curl -sS -f -o "$work/input.bin" "$server/availability/cover-input/$e3/input"
[ "$(sha256 "$work/input.bin")" = "$(lower "$input_sha")" ] || {
  echo "The input does not match the digest the server announced; the round may have changed: run again" >&2; exit 7; }
printf '%s' "${journal#0x}" | xxd -r -p >"$work/journal.bin"
[ "$(sha256 "$work/journal.bin")" = "$(lower "$journal_sha")" ] || {
  echo "The journal does not match its digest" >&2; exit 7; }

# 4. Prove. The worker checks the proof against the journal before it writes the seal.
rm -f "$work/seal.bin"
"$bin" prove "$config" "$work/input.bin" "$work/journal.bin" "$work/seal.bin"

# 5. Submit. Anyone may; the server asks the program's receipt verifier before it accepts.
status="$(curl -sS -o "$work/answer.json" -w '%{http_code}' -X POST \
  -H 'content-type: application/octet-stream' --data-binary "@$work/seal.bin" \
  "$server/availability/cover-seal/$e3")"
echo "The server answered $status: $(cat "$work/answer.json")"
[ "$status" = 200 ]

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
#   WORK_DIR              where the input and the seal are kept (default: one directory per server and
#                         round under ${XDG_CACHE_HOME:-~/.cache}/crisp-cover, removed after a success; a WORK_DIR you name is kept)
#
# It checks, before proving, that the executable in the worker configuration is the pinned one
# (SHA-256 and execution commitment of the `guest-avail` entry), that the server asks for the same
# commitment, and that the downloaded input and journal match the digests the server announced.
# The server checks the seal against the program's receipt verifier before it accepts it.
#
# The seal is kept in the work directory, which is the same for the same server and round: if the
# submission fails, or the script is run again for the same journal, the proof is not made again. A
# refused seal is deleted; a success removes the directory.
#
# Exit codes: 0 submitted (or the cover was already ready); 2 setup (variables, tools); 3 the round
# is not ready (still tracking: a bridge proof or a re-post is missing, or the root is not on L1); 4 the round cannot be covered, or the server proves no cover for it; 5 the server
# answered something unexpected (or not JSON); 6 a pin does not match (executable, commitments); 7 the input or the
# journal does not match the digest announced, or the round changed; 8 the server could not be
# reached; 9 the seal was refused or could not be submitted; the worker's own code if it fails.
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

# The HTTP status of a request, or 000 when the server could not be reached.
http() {
  local out="$1"; shift
  curl -sS --connect-timeout 15 --max-time "${HTTP_MAX_SECONDS:-600}" -o "$out" -w '%{http_code}' "$@" 2>"$work/curl.err" || true
}

if [ -n "${WORK_DIR:-}" ]; then
  work="$WORK_DIR"
  mkdir -p "$work"
else
  host="$(sed -E 's#^[a-z]+://##; s#[^A-Za-z0-9._-]+#_#g' <<<"$server")"
  work="${XDG_CACHE_HOME:-$HOME/.cache}/crisp-cover/$host/$e3"
  mkdir -p "$work"
  # A success leaves nothing of the round behind; a failure keeps the seal for the next run. A
  # directory the operator named is theirs and is left alone.
  trap 'rc=$?; [ "$rc" -ne 0 ] || rm -rf "$work"' EXIT
fi
echo "Scratch space: $work"

unreachable() { echo "Could not reach $server: $(cat "$work/curl.err")" >&2; exit 8; }

# 0. Nothing to do when the cover is ready (the compute proof's output may not be).
status="$(http "$work/cover.json" "$server/availability/cover/$e3")"
[ "$status" != 000 ] || unreachable
if [ "$status" = 200 ]; then
  cover_state="$(jq -r '.cover // empty' "$work/cover.json" 2>/dev/null)" || {
    echo "The server's answer is not JSON: $(head -c 300 "$work/cover.json")" >&2; exit 5; }
  case "$cover_state" in
    ready) echo "The availability cover of round $e3 is already ready; nothing to prove"; exit 0 ;;
    tracking) echo "Round $e3 is not ready: its cover is still tracking (a bridge proof or a re-post is missing)" >&2; exit 3 ;;
  esac
fi

# 1. What the server wants proved.
status="$(http "$work/meta.json" "$server/availability/cover-input/$e3")"
case "$status" in
  200) ;;
  000) unreachable ;;
  425) echo "Round $e3 is not ready: $(jq -c . "$work/meta.json")" >&2; exit 3 ;;
  409) echo "Round $e3 cannot be covered: $(jq -c . "$work/meta.json")" >&2; exit 4 ;;
  404) echo "The server proves no availability cover for round $e3" >&2; exit 4 ;;
  *) echo "The server answered $status: $(cat "$work/meta.json")" >&2; exit 5 ;;
esac
jq -e . "$work/meta.json" >/dev/null 2>&1 || {
  echo "The server's answer is not JSON: $(head -c 300 "$work/meta.json")" >&2; exit 5; }
exe_commit="$(jq -r .exe_commit "$work/meta.json")"
journal="$(jq -r .journal "$work/meta.json")"
journal_sha="$(lower "$(jq -r .journal_sha256 "$work/meta.json")")"
input_sha="$(jq -r .input_sha256 "$work/meta.json")"
input_bytes="$(jq -r .input_bytes "$work/meta.json")"
echo "Round $e3: $(jq -r .num_inputs "$work/meta.json") inputs, $(jq '.ranges | length' "$work/meta.json") ranges, input $input_bytes bytes"

# 2. The executable and the commitments are the pinned ones.
pinned_exe="$(jq -r '.guests["guest-avail"].exe_commit' "$pins")"
pinned_vm="$(jq -r '.guests["guest-avail"].vm_commit' "$pins")"
pinned_sha="$(jq -r '.guests["guest-avail"].vmexe_sha256' "$pins")"
[ "$(lower "$exe_commit")" = "$(lower "$pinned_exe")" ] || {
  echo "The server asks for execution commitment $exe_commit, but $pins pins $pinned_exe" >&2; exit 6; }
config_exe="$(jq -r '.app_commit.app_exe_commit' "$config")"
[ "$(lower "$config_exe")" = "$(lower "$pinned_exe")" ] || {
  echo "The worker configuration is for execution commitment $config_exe, not the pinned $pinned_exe" >&2; exit 6; }
config_vm="$(jq -r '.app_commit.app_vm_commit' "$config")"
[ "$(lower "$config_vm")" = "$(lower "$pinned_vm")" ] || {
  echo "The worker configuration is for VM commitment $config_vm, not the pinned $pinned_vm" >&2; exit 6; }
vmexe="$(jq -r .executable "$config")"
[ "$(sha256 "$vmexe")" = "$(lower "$pinned_sha")" ] || {
  echo "$vmexe is not the released guest-avail executable (SHA-256 $pinned_sha): use the file of the release, not a local build" >&2; exit 6; }

# 3. The seal: the one a previous run proved for this journal, or a new proof.
if [ -s "$work/seal.bin" ] && [ "$(cat "$work/seal.journal_sha256" 2>/dev/null || true)" = "$journal_sha" ]; then
  echo "Reusing the seal in $work/seal.bin, proved for this journal"
else
  status="$(http "$work/input.bin" "$server/availability/cover-input/$e3/input")"
  case "$status" in
    200) ;;
    000) unreachable ;;
    *) echo "The server answered $status for the input: $(head -c 300 "$work/input.bin")" >&2; exit 5 ;;
  esac
  [ "$(sha256 "$work/input.bin")" = "$(lower "$input_sha")" ] || {
    echo "The input does not match the digest the server announced; the round may have changed: run again" >&2; exit 7; }
  printf '%s' "${journal#0x}" | xxd -r -p >"$work/journal.bin"
  [ "$(sha256 "$work/journal.bin")" = "$journal_sha" ] || {
    echo "The journal does not match its digest" >&2; exit 7; }
  # The worker checks the proof against the journal before it writes the seal.
  rm -f "$work/seal.bin" "$work/seal.journal_sha256"
  "$bin" prove "$config" "$work/input.bin" "$work/journal.bin" "$work/seal.bin"
  printf '%s' "$journal_sha" >"$work/seal.journal_sha256"
  rm -f "$work/input.bin"
fi

# 4. Submit. Anyone may; the server asks the program's receipt verifier before it accepts. A busy
# server (429), an unavailable node (503) or a connection that fails is waited out: the proof took
# long, and the same seal is sent again.
attempts="${SUBMIT_ATTEMPTS:-60}"
wait_seconds="${SUBMIT_WAIT_SECONDS:-30}"
for attempt in $(seq "$attempts"); do
  status="$(http "$work/answer.json" -X POST -H 'content-type: application/octet-stream' \
    --data-binary "@$work/seal.bin" "$server/availability/cover-seal/$e3")"
  case "$status" in
    200) echo "The server accepted the seal: $(cat "$work/answer.json")"; exit 0 ;;
    000|429|503)
      echo "Submission $attempt/$attempts: ${status/000/no answer ($(cat "$work/curl.err"))}; trying again in ${wait_seconds}s" >&2
      sleep "$wait_seconds" ;;
    422)
      echo "The receipt verifier refused the seal: $(cat "$work/answer.json")" >&2
      rm -f "$work/seal.bin" "$work/seal.journal_sha256"; exit 9 ;;
    409|425)
      echo "The round changed or is not ready ($status): $(cat "$work/answer.json"); run again" >&2
      exit 9 ;;
    *) echo "The server answered $status: $(cat "$work/answer.json")" >&2; exit 5 ;;
  esac
done
echo "The seal could not be submitted after $attempts attempts; it is kept in $work/seal.bin: run again" >&2
exit 9

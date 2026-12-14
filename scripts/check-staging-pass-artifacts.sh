#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-3.0-only
#
# Rebuild the staging pass circuits from source and refuse a `compiled/` directory that is not what
# that source produces. The server verifies passes against `compiled/*.vk` and the SDK proves with
# `compiled/*.json`, so a stale or hand-edited artifact would let the audited source and the
# deployed verifier disagree without any test noticing.
#
# Needs nargo 1.0.0-rc.3 and bb 6.0.0 on the PATH (what `build.sh` needs). The committed files are
# restored afterwards, also when a build fails, so the check leaves the working tree as it found it.
#
# The `hash` field of the circuit JSON is left out of the comparison: nargo derives it from the
# build environment (it differs between two builds of unchanged source on different checkouts),
# and nothing reads it. The bytecode, the ABI and the verification key are compared exactly.
set -euo pipefail
cd "$(dirname "$0")/../extensions/core/circuits"

committed="$(mktemp -d)"
circuits=(staging_pass staging_pass_votes)
for circuit in "${circuits[@]}"; do
    cp "$circuit/compiled/$circuit.json" "$circuit/compiled/$circuit.vk" "$committed/"
done
# Restore the committed files whatever happens, also when a build fails half way.
restore() {
    for circuit in "${circuits[@]}"; do
        cp "$committed/$circuit.json" "$committed/$circuit.vk" "$circuit/compiled/"
    done
    rm -rf "$committed"
}
trap restore EXIT

failed=0
for circuit in "${circuits[@]}"; do
    "./$circuit/build.sh" >/dev/null

    if ! cmp -s "$committed/$circuit.vk" "$circuit/compiled/$circuit.vk"; then
        echo "::error::$circuit/compiled/$circuit.vk is not the key of the circuit source" >&2
        failed=1
    fi
    if ! diff -q <(jq -S 'del(.hash)' "$committed/$circuit.json") \
        <(jq -S 'del(.hash)' "$circuit/compiled/$circuit.json") >/dev/null; then
        echo "::error::$circuit/compiled/$circuit.json is not the compiled circuit source" >&2
        failed=1
    fi
done

if [ "$failed" -ne 0 ]; then
    echo "Rebuild with extensions/core/circuits/<circuit>/build.sh and commit the result." >&2
    exit 1
fi
echo "The staging pass artifacts match their sources."

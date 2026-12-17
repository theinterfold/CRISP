#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-3.0-only
#
# CRISP's OpenVM tasks. The OpenVM workers (`crates/openvm-prover`) and the interfold CLI build in
# the interfold repository: run `pnpm openvm prover-build` and `pnpm openvm cli-build` there.
# `interfold program compile` builds CRISP's guest, keys, receipt identity, worker configuration
# and program runner.
set -euo pipefail
CRISP="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
command="${1:-}"
shift || true

# The VM commitment of `guest/openvm.toml`, which the live receipt verifier pins. The availability
# guests must have the same one: it depends only on `openvm.toml`.
EXPECTED_VM_COMMIT=0x009034802c4d22df352e22772fc613453a77e387b95479ef296bbef78edc588a

# `vm_commit <manifest> <exe> <output-directory>`: asserts the guest's VM commitment. It needs the
# aggregation keys of `cargo openvm setup`, so it runs only where they exist.
vm_commit() {
  if [ -f "$HOME/.openvm/internal_recursive.pk" ]; then
    cargo openvm keygen --manifest-path "$1" --output-dir "$3"
    commit="$(cargo openvm commit --manifest-path "$1" --exe "$2" --app-pk "$3/app.pk" \
      --agg-prefix-pk "$3/agg_prefix.pk" --output-dir "$3" | sed -n 's/^vm commit: //p')"
    if [ "$commit" != "$EXPECTED_VM_COMMIT" ]; then
      echo "vm commit $commit, expected $EXPECTED_VM_COMMIT" >&2
      exit 1
    fi
    echo "vm commit $commit"
  else
    cargo openvm keygen --manifest-path "$1" --app-only --output-dir "$3"
    echo "vm commit not computed: run 'cargo openvm setup' for the aggregation keys"
  fi
}

# `run_refused <run-function> <fixture-directory>`: every input under `refused/` must stop the guest
# with the error recorded beside it.
run_refused() {
  # A fixture without refused inputs would pass vacuously.
  local count=0
  for input in "$2"/refused/*/input.json; do
    [ -e "$input" ] || { echo "$2/refused holds no inputs" >&2; exit 1; }
    dir="$(dirname "$input")"
    if [ -z "$(tr -d '[:space:]' < "$dir/error.txt")" ]; then
      echo "$dir: error.txt is empty, so the stop could not be told from any other" >&2
      exit 1
    fi
    count=$((count + 1))
    if log="$("$1" "$input" 2>&1)"; then
      echo "$dir: the availability guest completed on a refused input: $(cat "$dir/name.txt")" >&2
      exit 1
    fi
    if ! grep -qF "$(cat "$dir/error.txt")" <<<"$log"; then
      echo "$dir: the availability guest stopped for another reason than '$(cat "$dir/error.txt")': $(cat "$dir/name.txt")" >&2
      exit 1
    fi
  done
  echo "the availability guest stops on all $count refused inputs"
}
case "$command" in
  fixture)
    export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$CRISP/target/openvm/crisp-server}"
    exec cargo run --locked --release --manifest-path "$CRISP/Cargo.toml" -p e3-user-program --example openvm_fixture -- "$@"
    ;;
  crisp-server-build|crisp-server-test)
    export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$CRISP/target/openvm/crisp-server}"
    exec cargo "${command#crisp-server-}" --locked --manifest-path "$CRISP/Cargo.toml" -p crisp "$@"
    ;;
  # CRISP's program runner: runner/, which serves the proving service.
  service-build|service-check)
    exec cargo "${command#service-}" --locked --manifest-path "$CRISP/Cargo.toml" -p e3-user-program-runner "$@"
    ;;
  service-start)
    cd "$CRISP"
    export OPENVM_PROVER_CONFIG="${OPENVM_PROVER_CONFIG:-$CRISP/.interfold/caches/openvm/prover.json}"
    exec cargo run --locked --release --bin program-runner -- openvm
    ;;
  # Builds CRISP's guest and runs it, without proving, on a fixture made by `fixture`, then checks
  # that it reveals the SHA-256 digest of the journal the native host computed.
  guest-parity)
    fixture="${1:?Usage: pnpm openvm guest-parity <fixture-directory>}"
    out="$CRISP/target/openvm/guest-parity"
    export OPENVM_BUILD_LOCKED=1
    RUSTFLAGS="${RUSTFLAGS:-} --cfg crisp_openvm --cfg crisp_fhe_optimized" \
      cargo openvm build --manifest-path "$CRISP/guest/Cargo.toml" --target-dir "$out/target" --output-dir "$out"
    revealed="$(cargo openvm run --manifest-path "$CRISP/guest/Cargo.toml" --exe "$out/e3-openvm-guest.vmexe" \
      --input "$fixture/execute/input.json" | sed -n 's/^Execution output: //p')"
    expected="$(python3 -c 'import hashlib, sys; print(list(hashlib.sha256(open(sys.argv[1], "rb").read()).digest()))' \
      "$fixture/execute/journal.bin")"
    if [ "$revealed" != "$expected" ]; then
      echo "The guest revealed ${revealed:-nothing}; the host journal hashes to $expected" >&2
      exit 1
    fi
    echo "The guest revealed the digest of the host's journal"
    ;;
  # `cargo openvm <arguments>` in CRISP's guest, with the guest's configuration flags.
  guest)
    export RUSTFLAGS="${RUSTFLAGS:-} --cfg crisp_openvm --cfg crisp_fhe_optimized"
    export OPENVM_BUILD_LOCKED=1
    cd "$CRISP/guest"
    exec cargo openvm "$@"
    ;;
  # `cargo openvm <arguments>` in the availability guest.
  guest-avail)
    export OPENVM_BUILD_LOCKED=1
    cd "$CRISP/guest-avail"
    exec cargo openvm "$@"
    ;;
  # Builds the availability guest and runs it, without proving, on the fixtures that
  # `avail_cover_fixture` wrote (`cargo run --release -p avail-cover --example avail_cover_fixture
  # -- <directory>`): each round under `guest-avail/` must reveal the digest of the journal the host
  # predicts, and each input under `guest-avail/refused/` must stop it. Asserts that `openvm.toml`
  # equals the compute guest's and, where the aggregation keys exist, the VM commitment.
  guest-avail-parity)
    fixture="${1:?Usage: pnpm openvm guest-avail-parity <fixture-directory>}/guest-avail"
    guest="$CRISP/guest-avail"
    out="$CRISP/target/openvm/guest-avail-parity"
    export OPENVM_BUILD_LOCKED=1
    cargo openvm build --manifest-path "$guest/Cargo.toml" --target-dir "$out/target" --output-dir "$out"
    exe="$out/crisp-avail-guest.vmexe"
    run() { cargo openvm run --manifest-path "$guest/Cargo.toml" --exe "$exe" --input "$1" "${@:2}"; }
    for expected in "$fixture"/*/expected.txt; do
      dir="$(dirname "$expected")"
      revealed="$(run "$dir/input.json" | sed -n 's/^Execution output: //p')"
      if [ "$revealed" != "$(cat "$expected")" ]; then
        echo "$dir: the guest revealed ${revealed:-nothing}, the host expects $(cat "$expected")" >&2
        exit 1
      fi
      echo "$(basename "$dir"): the guest revealed the digest of the host's journal"
    done
    run_refused run "$fixture"
    cmp "$guest/openvm.toml" "$CRISP/guest/openvm.toml"
    vm_commit "$guest/Cargo.toml" "$exe" "$out"
    instructions="$(run "$fixture/synthetic-1024/input.json" --mode meter --output-dir "$out" | sed -n 's/^Number of instructions executed: //p')"
    per_leaf=$((instructions / 1024))
    echo "n = 1024: $instructions instructions, $per_leaf per leaf"
    if [ "$per_leaf" -gt 80000 ]; then
      echo "over the budget of 80000 instructions per leaf" >&2
      exit 1
    fi
    rm -rf "$guest/openvm"
    ;;
  contract-test)
    exec pnpm --filter @crisp-e3/contracts test --network default tests/openvm-receipt.test.ts tests/crisp.journal.test.ts "$@"
    ;;
  proof-test)
    OPENVM_REQUIRE_PROOF_TEST=1 exec pnpm --filter @crisp-e3/contracts test --network default tests/openvm-proof.test.ts "$@"
    ;;
  # Builds `crates/avail-cover/guest-check` and runs it, without proving, on the fixtures that
  # `avail_cover_fixture` wrote (`cargo run --release -p avail-cover --example avail_cover_fixture
  # -- <directory>`): every check must complete and reveal the digest the host expects, and every
  # input under `refused/` must make the availability guest stop. Prints the instruction cost of the
  # n = 1,024 round, whose budget is 80,000 per leaf.
  avail-cover-guest-check)
    fixture="${1:?Usage: pnpm openvm avail-cover-guest-check <fixture-directory>}"
    check="$CRISP/crates/avail-cover/guest-check"
    out="$CRISP/target/openvm/avail-cover-guest-check"
    export OPENVM_BUILD_LOCKED=1
    cargo openvm build --manifest-path "$check/Cargo.toml" --target-dir "$out/target" --output-dir "$out"
    exe="$out/avail-cover-guest-check.vmexe"
    run() { cargo openvm run --manifest-path "$check/Cargo.toml" --exe "$exe" --input "$1" "${@:2}"; }
    for dir in pairs digests roots-fixtures roots-edge roots-65536 outcomes cover-real cover-1024; do
      revealed="$(run "$fixture/$dir/input.json" | sed -n 's/^Execution output: //p')"
      if [ "$revealed" != "$(cat "$fixture/$dir/expected.txt")" ]; then
        echo "$dir: the guest revealed ${revealed:-nothing}, the host expects $(cat "$fixture/$dir/expected.txt")" >&2
        exit 1
      fi
      echo "$dir: the guest revealed the host's digest"
    done
    run_refused run "$fixture"
    # The receipt identity: the VM commitment depends only on `openvm.toml`, and the live receipt
    # verifier pins the one of `guest/openvm.toml`; the same configuration lets a verifier for the
    # availability guest reuse its Halo2 verifier.
    cmp "$check/openvm.toml" "$CRISP/guest/openvm.toml"
    vm_commit "$check/Cargo.toml" "$exe" "$out"
    instructions="$(run "$fixture/cover-1024/input.json" --mode meter --output-dir "$out" | sed -n 's/^Number of instructions executed: //p')"
    per_leaf=$((instructions / 1024))
    echo "n = 1024: $instructions instructions, $per_leaf per leaf"
    if [ "$per_leaf" -gt 80000 ]; then
      echo "over the budget of 80000 instructions per leaf" >&2
      exit 1
    fi
    # `keygen` and `commit` leave their artifacts beside the manifest as well.
    rm -rf "$check/openvm"
    ;;
  *) echo 'Usage: pnpm openvm fixture|crisp-server-build|crisp-server-test|service-build|service-check|service-start|guest-parity|avail-cover-guest-check|guest|guest-avail|guest-avail-parity|contract-test|proof-test [arguments]' >&2; exit 2 ;;
esac

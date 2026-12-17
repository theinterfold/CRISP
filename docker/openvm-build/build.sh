#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-3.0-only
#
# Runs inside the build image: reads a tar of the source tree on stdin, builds the guest at the
# image's fixed path and writes a tar of the artifacts to stdout (everything else goes to stderr).
set -euo pipefail
exec 3>&1 1>&2

case "$OPENVM_GUEST" in
  guest) crate=e3-openvm-guest ;;
  guest-avail) crate=crisp-avail-guest ;;
  *) echo "unknown guest $OPENVM_GUEST" >&2; exit 2 ;;
esac
: "${SOURCE_COMMIT:?SOURCE_COMMIT is the git commit of the source tree}"
: "${SOURCE_TREE:?SOURCE_TREE is the git tree of the source}"
: "${OPENVM_RUST_TOOLCHAIN:?the image sets the guest toolchain}"
# `fhe`'s build script would regenerate its protobuf sources with a `protoc` on the PATH; the
# pinned builds use the checked-in ones (see the Dockerfile).
if command -v protoc >/dev/null; then
  echo "protoc is installed: the build would not be the canonical one" >&2
  exit 1
fi

work="$OPENVM_WORKDIR"
cache="$work/.interfold/caches/openvm"
mkdir -p "$work"
tar -x -C "$work"

export OPENVM_BUILD_LOCKED=1 CARGO_INCREMENTAL=0
manifest="$work/$OPENVM_GUEST/Cargo.toml"
RUSTFLAGS="$OPENVM_RUSTFLAGS" \
  cargo openvm build --manifest-path "$manifest" --target-dir "$cache/$OPENVM_GUEST-target" --output-dir "$cache/$OPENVM_GUEST"
exe="$cache/$OPENVM_GUEST/$crate.vmexe"
cargo openvm keygen --manifest-path "$manifest" --output-dir "$cache/keys"
cargo openvm commit --manifest-path "$manifest" --exe "$exe" --app-pk "$cache/keys/app.pk" \
  --agg-prefix-pk "$cache/keys/agg_prefix.pk" --output-dir "$cache/commit"

commit="$cache/commit/$crate.commit.json"
out="$(mktemp -d)"
cp "$exe" "$out/$OPENVM_GUEST.vmexe"
sha256="$(sha256sum "$exe" | cut -d' ' -f1)"
# No timestamps: two builds of one source must produce byte-identical manifests.
jq -n \
  --arg guest "$OPENVM_GUEST" \
  --arg source_commit "$SOURCE_COMMIT" \
  --arg source_tree "$SOURCE_TREE" \
  --arg head_commit "${SOURCE_HEAD_COMMIT:-$SOURCE_COMMIT}" \
  --arg exe_commit "$(jq -r .app_exe_commit "$commit")" \
  --arg vm_commit "$(jq -r .app_vm_commit "$commit")" \
  --arg vmexe_sha256 "$sha256" \
  --arg workdir "$work" \
  --arg home "$HOME" \
  --arg rustflags "$OPENVM_RUSTFLAGS" \
  --arg rustc "$(rustc --version)" \
  --arg guest_rustc "$(rustc "+$OPENVM_RUST_TOOLCHAIN" --version)" \
  --arg cargo_openvm "$(cargo openvm --version)" \
  --arg base_image "$(. /etc/os-release && echo "$PRETTY_NAME")" \
  '{guest: $guest, source_commit: $source_commit, source_tree: $source_tree,
    head_commit: $head_commit, exe_commit: $exe_commit, vm_commit: $vm_commit,
    vmexe_sha256: $vmexe_sha256,
    environment: {workdir: $workdir, home: $home, rustflags: $rustflags, rustc: $rustc,
                  guest_rustc: $guest_rustc, cargo_openvm: $cargo_openvm, os: $base_image,
                  locked: true}}' > "$out/$OPENVM_GUEST.provenance.json"
cat "$out/$OPENVM_GUEST.provenance.json"
tar -C "$out" -c . >&3

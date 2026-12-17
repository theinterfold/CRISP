#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-3.0-only
#
# Reproducible builds of CRISP's two OpenVM guests: `guest` (compute, guest A) and `guest-avail`
# (availability, guest B). A guest's executable commitment depends on the absolute paths it was
# built at, so both build in the pinned container of docker/openvm-build, from `git archive HEAD`.
# A native build, on any host, is never canonical. Needs Docker (linux/amd64) for `build`.
#
#   build <guest> <directory>    builds HEAD; writes <guest>.vmexe and <guest>.provenance.json
#   compare <directory> <directory> <guest>   the two builds are byte-identical
#   check <directory> <guest>    a build equals its pin in openvm-images.json
#   pin <directory> <guest>      prints the pin of a build, for openvm-images.json
set -euo pipefail
CRISP="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PINS="$CRISP/openvm-images.json"
command="${1:-}"
shift || true

# `OpenVmReceiptVerifier.imageId`: keccak256(abi.encode(IMAGE_DOMAIN, halo2Verifier, exe, vm)).
image_id() {
  local domain
  domain="$(cast keccak "INTERFOLD_OPENVM_RECEIPT_V1")"
  cast keccak "$(cast abi-encode 'f(bytes32,address,bytes32,bytes32)' "$domain" "$(jq -r .halo2_verifier "$PINS")" "$1" "$2")"
}

field() { jq -r ".$2" "$1/$3.provenance.json"; }

case "$command" in
  build)
    guest="${1:?Usage: repro-build.sh build <guest|guest-avail> <directory>}"
    out="${2:?Usage: repro-build.sh build <guest|guest-avail> <directory>}"
    [ -z "$(git -C "$CRISP" status --porcelain --untracked-files=no)" ] || echo "warning: the working tree has uncommitted changes; only HEAD is built" >&2
    image="crisp-openvm-build-$guest"
    docker build --platform linux/amd64 --target "$guest" -t "$image" "$CRISP/docker/openvm-build"
    mkdir -p "$out"
    # The tree is what is built; on a pull request HEAD is a merge commit that will never exist on
    # main, so CI also passes the commit of the branch (SOURCE_HEAD_COMMIT).
    commit="$(git -C "$CRISP" rev-parse HEAD)"
    git -C "$CRISP" archive --format=tar HEAD \
      | docker run --rm -i --platform linux/amd64 -e SOURCE_COMMIT="$commit" \
          -e SOURCE_TREE="$(git -C "$CRISP" rev-parse 'HEAD^{tree}')" -e SOURCE_HEAD_COMMIT="${SOURCE_HEAD_COMMIT:-$commit}" "$image" \
      | tar -x -C "$out"
    ;;
  compare)
    a="${1:?Usage: repro-build.sh compare <a> <b> <guest>}"; b="${2:?}"; guest="${3:?}"
    cmp "$a/$guest.vmexe" "$b/$guest.vmexe"
    cmp "$a/$guest.provenance.json" "$b/$guest.provenance.json"
    echo "$guest: the two builds are byte-identical ($(field "$a" vmexe_sha256 "$guest"))"
    ;;
  check)
    dir="${1:?Usage: repro-build.sh check <directory> <guest>}"; guest="${2:?}"
    for key in exe_commit vm_commit vmexe_sha256; do
      built="$(field "$dir" "$key" "$guest")"
      pinned="$(jq -r --arg g "$guest" ".guests[\$g].$key" "$PINS")"
      if [ "$built" != "$pinned" ]; then
        echo "$guest: $key is $built, openvm-images.json pins $pinned" >&2
        exit 1
      fi
    done
    id="$(image_id "$(field "$dir" exe_commit "$guest")" "$(field "$dir" vm_commit "$guest")")"
    pinned="$(jq -r --arg g "$guest" '.guests[$g].image_id' "$PINS")"
    if [ "$id" != "$pinned" ]; then
      echo "$guest: image id is $id, openvm-images.json pins $pinned" >&2
      exit 1
    fi
    echo "$guest: the build equals its pin (image id $id)"
    ;;
  pin)
    dir="${1:?Usage: repro-build.sh pin <directory> <guest>}"; guest="${2:?}"
    jq -n --arg exe "$(field "$dir" exe_commit "$guest")" --arg vm "$(field "$dir" vm_commit "$guest")" \
      --arg sha "$(field "$dir" vmexe_sha256 "$guest")" --arg id "$(image_id "$(field "$dir" exe_commit "$guest")" "$(field "$dir" vm_commit "$guest")")" \
      '{exe_commit: $exe, vm_commit: $vm, vmexe_sha256: $sha, image_id: $id}'
    ;;
  *) echo 'Usage: repro-build.sh build|compare|check|pin [arguments]' >&2; exit 2 ;;
esac

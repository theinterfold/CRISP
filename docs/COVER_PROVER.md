# The availability-cover prover kit

Guest B (`guest-avail/`) proves that every ciphertext of an Aztec round is on Avail. Its proof is
appended to the compute guest's, and `scripts/prove-cover.sh` produces and submits it (see
[Proving the availability cover](../extensions/aztec/README.md#proving-the-availability-cover)).
This page is what the machine that runs it needs, and what must be kept so that proofs for the
immutable receipt verifier can always be made. The pins are
[`openvm-images.json`](../openvm-images.json).

## Set up a prover machine

```sh
scripts/setup-cover-prover.sh [directory]     # default ~/.crisp-cover-prover; NICE=19 to run at low priority
export OPENVM_PROVER_BIN=<directory>/tools/bin/interfold-openvm-prover
export OPENVM_PROVER_CONFIG=<directory>/prover.json
scripts/prove-cover.sh <server-url> <e3-id>
```

Needs `cargo` through `rustup` (Rust 1.91.1), `jq`, `curl`, `xxd`, about 15 GB of disk and, to
prove, about 37 GB of RAM on a CPU. The script, which stops at the first mismatch:

1. installs `cargo-openvm` v2.0.2 (`59a69b8`) if it is not that version;
2. downloads `guest-avail.vmexe` from the release
   `openvm-guests-<first 12 hex of sha256(openvm-images.json)>` and checks its SHA-256 against the
   pin (never use a local rebuild: its execution commitment differs);
3. runs `cargo openvm setup --evm --download` (Halo2 key, KZG parameters, verifier, in `~/.openvm`)
   unless it is there, and checks the verifier artifact's SHA-256;
4. generates the application key (`keygen`) and **recomputes the execution and VM commitments from
   the downloaded executable** with `cargo openvm commit`, comparing both with the pins;
5. builds the worker `interfold-openvm-prover` from the Interfold release in
   `interfold-release.json` (`cargo install --locked --git … --tag v0.20.0`; about 11 minutes the
   first time);
6. writes the worker configuration (`prepare`, `write-config`, segment memory 8 GiB unless
   `SEGMENT_MEMORY_BYTES`), compares its identity with the pins, and runs
   `interfold-openvm-prover check`, which loads every key and parameter file and checks the
   aggregation key and the identity against the executable (what `prove` would otherwise find out
   hours in).

`CUDA=1` also builds the CUDA worker; that path is not tested here (no GPU).

## Keys: nothing new for guest B

Both guests have the same `openvm.toml`, so everything derived from it is the same. Compared byte
for byte (SHA-256) between the two release executables' key generations here and Hamza's
`crisp-0.29.0-guest` (compute guest):

| File                                      | SHA-256                                                            | Same for guest A and guest B |
| ----------------------------------------- | ------------------------------------------------------------------ | ---------------------------- |
| `app.pk`                                  | `9e9b1113aa08b6697b8b99b37b5a0e524f4b8ea93dc6e77aa1193d00db0391c9` | yes (and Hamza's)            |
| `app.vk`                                  | `7e1e326e46dd4602bf4b6d6f6fa4d1b8035c47e2b65584157b9f52e7240b8e80` | yes (and Hamza's)            |
| `agg_prefix.pk`                           | `6924661d1c5c664704b120266e171a9ba719cac29c6ad5406037a56e0845e587` | yes                          |
| `aggregation.pk` (`prepare`)              | `9f3ddbf1a5cfe9b6c9d240b670b60acde1a65c68a0550d0c1557d8bf54bdaa43` | yes (Hamza's equals it)      |
| `~/.openvm/halo2.pk`, `params/`, verifier | see the recovery list                                              | shared                       |

A machine that already proves the compute guest therefore needs only guest B's `.vmexe` and a worker
configuration that points at it (`identity.json` is the one thing that differs: `app_exe_commit`
`0x008ad1f2…` instead of `0x0018def6…`). Hamza's `app.pk` and `aggregation.pk` can be used as they
are.

## What it costs on Apple Silicon

Mac Studio class (30 cores, 256 GB), CPU only, `cargo openvm prove evm` / the worker's `prove`:

| Round                      | Wall time    | Peak memory  | Conditions                          |
| -------------------------- | ------------ | ------------ | ----------------------------------- |
| n = 3 (real Turing proofs) | 383 s        | 36.9 GB      | idle machine                        |
| n = 3, the pinned guest    | 890 s        | 36.8 GB      | machine loaded (load average 60-90) |
| n = 1,024                  | not measured | not measured |                                     |

The n = 3 time is dominated by the aggregation and the Halo2 wrap, which do not depend on n; the
guest executes 40,432 instructions per leaf (41.4 M at n = 1,024), so a large round adds
application-proving time that was not measured. Memory above is the n = 3 peak.

## Recovery package (keep forever)

The receipt verifier of guest B is immutable: it pins the execution commitment of
`guest-avail.vmexe`. Proofs for it can be made only with an executable that has that commitment, so
keep, in at least two places that do not depend on GitHub or on a rebuild:

| What                                                                                 | Checksum / identity                                                                                                                                                                                                                                                                                         |
| ------------------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `guest-avail.vmexe` (release `openvm-guests-07d8a6f772a1`)                           | SHA-256 `7933386d6ea0c21b6fd592f7b480237eace8a0eaee33f2c890b35f34dbc3e560`, exe commit `0x008ad1f280adcb042c24fc07c8f28da235f010c3425b6a6bd7be934216c9ee4e`                                                                                                                                                 |
| `guest.vmexe` (compute guest, live image `0xf810…`)                                  | SHA-256 `760161a201f14b001a4f0b7dc5646d49170a17d3af7b651500286ccd0d0a0b79`, exe commit `0x0018def64b32f6e0a829d166ebe017c8a766f0547ee002d686929b51f2bdd4d4`                                                                                                                                                 |
| The release's two `*.provenance.json` and `openvm-images.json`                       | source commit `c14e1bd87dd57d8cec469090ac5c612ed6be0413`, tree `32e5411de67c73a88279dc935f34bf6b38ccd7c6`; the pins file itself                                                                                                                                                                             |
| `app.pk`, `app.vk`, `agg_prefix.pk`, `aggregation.pk`, `identity.json` of each guest | the hashes above (both guests share the keys); `identity.json` of guest B is the two commitments of the pins                                                                                                                                                                                                |
| `~/.openvm/halo2.pk` (10.2 GB)                                                       | `7f634aea7ab09ed63fba3b2440645eba1a346871af3ae34be055ee2a40626fec`                                                                                                                                                                                                                                          |
| `~/.openvm/root.pk`, `internal_recursive.pk`, `internal_recursive.vk`                | `91461d6a…3fda`, `d08091d2…c7cc`, `6d6c3cdf…9501` (full values below)                                                                                                                                                                                                                                       |
| `~/.openvm/params/kzg_bn254_{10..24}.srs`                                            | see below                                                                                                                                                                                                                                                                                                   |
| `~/.openvm/halo2/src/v2.0-base/verifier.bytecode.json`                               | `6f2dac7ec5dd42fbff0d5a1e5ba99e3b53c005d94dc699b5dc4c50b0bd891b99`; its runtime is the Halo2 verifier `0x75cECF62f1ADe2C7b95d5a93460f450c6885F904` (code hash `0xc164e9a2f1317f2babaccd3b14efe13a172225dbee3ffff0f95d5afda7b6b99c`)                                                                         |
| Worker `interfold-openvm-prover`                                                     | source: Interfold `v0.20.0` (`a2d7e854570e45655111a879179e3813c0202ba5`), `crates/program/openvm-prover` with its `Cargo.lock`; keep the binary you proved with (a build of this host: `5c755ec5be61f04d9a686e8df3f510972f99d5010b20be0bb858efa2aa39e73a`, aarch64 macOS, not reproducible across machines) |
| `cargo-openvm`                                                                       | v2.0.2, `59a69b8`; Linux release archive SHA-256 `c2a1d63a96c093a4969c799f3021fb991b0c51f56b53f26e3468d2d13676de2f`                                                                                                                                                                                         |
| Toolchains                                                                           | Rust 1.91.1 (`ed61e7d7e`); guest nightly `nightly-2026-01-18` (`rustc 1.94.0-nightly (fe98ddcfc 2026-01-17)`)                                                                                                                                                                                               |
| Build recipe                                                                         | `docker/openvm-build/` (base image `ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd`) and `scripts/repro-build.sh`, at the commit above                                                                                                                                |
| Worker configurations                                                                | `prover.json` (paths are machine-specific; regenerate with `write-config`, then `check`) and the segment memory limit (8 GiB)                                                                                                                                                                               |

`halo2.pk`, `params/` and the verifier artifact come from `cargo openvm setup --evm --download` and
can be fetched again, but only a copy with these checksums is known good: keep one. The `.vmexe` is
the irreplaceable item: a rebuild is possible only inside the container (`scripts/repro-build.sh`),
and the GitHub release and the CI artifacts are not a safe store.

Full list of the setup checksums:

```
7f634aea7ab09ed63fba3b2440645eba1a346871af3ae34be055ee2a40626fec  halo2.pk
d08091d2a4e2b72f06fdcd8c378bf140af79a2d91fcb1febc9ddf384868ec7cc  internal_recursive.pk
6d6c3cdf9cb78ca70f8e004b3ab94b5590e94af9fc57230dfe91b2a9609e9501  internal_recursive.vk
91461d6a3b8134e34cf2a2a1481e3bf26cba7798e958465f0ec21a0acac83fda  root.pk
4c5c78871f2d08b0436e68cd577f3e8b1a3283b5d717ed7dbc2b5664ffdc869b  params/kzg_bn254_10.srs
10715ee99b81e01a3a9dcc6803cf7994ae50c6657e4998bd2d9fb6e14a64d8dc  params/kzg_bn254_11.srs
6669b9d5c705603d948c34786aefc8cb00f39e7fd9f9328cdcf5145aaee387de  params/kzg_bn254_12.srs
ff7e044c842f4a2b1bb889618e5b4e8e15268f8c589b5c37f628f528b4969a02  params/kzg_bn254_13.srs
ea7257f0ea1f784d6291ef5a5585c759c8dd1785929ad9e7e9da51aed2226a64  params/kzg_bn254_14.srs
4cdb1688ec4457351582cc99a31e073279bb3abe1ee6fe04c401cc9e390ab67b  params/kzg_bn254_15.srs
05ab2fea166aeffa3ed42b0389ea310bba37946f035a385df563357959e5b9dc  params/kzg_bn254_16.srs
453e94db33f5ed769a202eb9deb4ff79043d505085a6f83558cea5e745d759c2  params/kzg_bn254_17.srs
6071042d794576964315f180851f09f140f81bea533976c5ff69522313d555a2  params/kzg_bn254_18.srs
9d56d8a0f90966e28a38712d71b3e3446e6b4857a1c5e60a277befb7a013ca1f  params/kzg_bn254_19.srs
1da994b8fb7236790012f19c6d334a457ed36780de6ad1088c9c0efbbb5fdf9b  params/kzg_bn254_20.srs
22f837adf81775b2a5cfe6590b8ea15bc73590d245e86a69108d01f5d751af8d  params/kzg_bn254_21.srs
67fb2d8615c2046a8adb48fc2dd5c6402c647316036a8056f9d6fb23722727bb  params/kzg_bn254_22.srs
555e28455023565767226136ddbdb4b4c033c4d1b0bd30d32b054c276ae72ecd  params/kzg_bn254_23.srs
a127862a8542989872cdfbff1fc184076cde0bf28223f1360f0b74b7f819d714  params/kzg_bn254_24.srs
6f2dac7ec5dd42fbff0d5a1e5ba99e3b53c005d94dc699b5dc4c50b0bd891b99  halo2/src/v2.0-base/verifier.bytecode.json
```

## Not covered here

- Linux amd64 and CUDA workers (`CUDA=1` is untested here); a GPU box needs its own `probe` and a
  timing.
- No receipt verifier for guest B is deployed yet; its address and image id (`0x52ea6d8c…283705` for
  the Halo2 verifier `0x75cE…F904`) belong in this list once it is.

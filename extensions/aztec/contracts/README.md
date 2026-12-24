# CRISP on Aztec: contracts

`CrispAztec` (crate `crisp_aztec`, aztec-nr v6.0.0) is the Aztec side of a CRISP round whose ballots are
cast on Aztec. It is paired with `CRISPAztecProgram` on L1 (`../l1`). The workspace also holds `CrispFpc` (crate `crisp_fpc`, [its README](crisp_fpc/README.md)): the fee payer of networks without a SponsoredFPC. And a second contract, `CrispAztecVotes`
(crate `crisp_aztec_votes`, [below](#crispaztecvotes-token-weighted-voting)), for token-weighted rounds; both use the library crate
`crisp_aztec_lib`.

```
L1 program ──ROUND──▶ open_round        voters:  register ──▶ census tree (LeanIMT, Poseidon)
L1 program ──KEY────▶ publish_key                 cast ──────▶ input tree  (LazyIMT, Poseidon)
close_round ──ROOT──▶ L1 program         (input root and count, through the Outbox)
```

Voters register a slot (an Ethereum address) with a ZKPassport proof, then cast ballots with the two base proofs of
the ballot (`user_data_encryption` and the CRISP ballot circuit, no aggregation) plus an
attestation from the availability service. The contract checks the proofs, builds both Merkle trees with the same hashing as
the Solidity code and the circuits, and sends the final input root to L1.

## Build and test

```bash
export PATH=$HOME/.aztec/versions/6.0.0/bin:$HOME/.aztec/bin:$PATH   # aztec CLI 6.0.0
cd extensions/aztec/contracts

aztec compile        # target/crisp_aztec-CrispAztec.json and target/crisp_aztec_votes-CrispAztecVotes.json, transpiled for the AVM
aztec test           # crisp_aztec_test (TXE): both contracts, crisp_fpc_test (TXE): the fee payer; add --package to pick one
aztec-nargo test --package crisp_aztec   # pure-function unit tests of the shared code (crisp_aztec/src/tests.nr)
aztec profile gates target
pnpm -C ../sdk codegen   # regenerate the TypeScript bindings (../sdk/src/bindings/)
```

Run `aztec compile` from this directory (the workspace root); from a member directory it skips the transpile step. The `bug:
Brillig function call isn't properly covered…` lines come from aztec-nr and the vendored ZKPassport verifier.

## Vendored ZKPassport

`vendor/zkpassport/{core,registry_contract,verifier}` are copied from
[`zkpassport/zkpassport-packages`](https://github.com/zkpassport/zkpassport-packages) `packages/aztec/noir` at commit
`1aa9d007601433e1c0c63d1bde4f260cbae6bd39` (Apache-2.0), because Nargo can only pin a git dependency to a tag and upstream has none.
Upstream's own tests (`mod test` blocks, `registry_contract/src/test.nr`, `verifier_test_contract`) are removed; `core/src/fixtures*`
stays because `crisp_aztec_test` uses `fixtures::proof` and `fixtures::txe`. The registry is a workspace member so that TXE can deploy
it. Upstream targets Aztec 6.1.0; the vendored `Nargo.toml`s point at aztec-nr / aztec-packages `v6.0.0` instead (the code compiles
unchanged). Two CRISP patches, to drop when upstream catches up:

- **`Query::nationality_in_commitment(commitment)`** (`verifier/src/query.nr`). Upstream's `nationality_in` takes the country list
  (`nationality_out_commitment` takes a commitment); a round stores only its commitment (`nationality_commitment`), so this builds the
  inclusion check from a commitment given as is. The SDK computes it with `@zkpassport/utils` `getCountryParameterCommitment`.
- **`LOCAL_NETWORK_REGISTRY_ADDRESS`** (`registry_contract/src/local_network_registry.nr`). The registry's address depends on its compiled
  bytecode, so it moves with the aztec-nr version; the constant is the address of the registry compiled with v6.0.0.

This vendored library verifies ZKPassport circuits **0.23.x**, whose `outer_count_K` proofs carry `K + 6` public inputs (the last is
the `verification_method`, 100 for an eMRTD chip read). The proof capsule is `vk(115) ‖ proof(458) ‖ public_inputs(K + 6) ‖ circuit_version`,
the version packed as the registry keys verification keys by it (`0.23.0` is `0x0000001700…00`); the SDK builds it
(`sdk/src/zkpassport.ts`). `core/src/fixtures/proof.nr` is a real `outer_count_5` proof of that release.

**The proof is bound to the caller and the network.** `bind_user_address` commits to the caller's address *and* the chain id of the
network the contract runs on, which for an Aztec network is its rollup version (`context.version()`: `679261766` on the testnet,
`2070860440` on mainnet). The app must request the proof with `.bind('chain', 'aztec_testnet')` (`'aztec'` on mainnet) as well as the
user address; a proof bound to the address alone, or to another network, fails with `param commitment mismatch`. This is what lets the
proof use the certificate root of that network's ZKPassport registry. Contracts deployed from the earlier vendored verifier
(`bc1c080`) commit to the address only, so they accept only proofs that bind no chain.

## Storage and trees

All maps are keyed by `round_id` first, so rounds never share state. `Interfold.request` numbers E3s from `uint160(interfold) << 96`,
which does not fit a field, so the contract names a round by `round_id = uint96(e3Id)` (one L1 program serves one Interfold, so this
is injective); `Config.interfold` plus `full_e3_id` rebuild the full id wherever it is hashed or signed. Messages and logs carry the
round id. `Config` (constructor) holds the L1 program and Interfold, both EIP-712 domain separators, the availability signer's
secp256k1 key, the two base circuits' verification-key hashes, the ZKPassport settings and `allow_mock_documents`; `RoundConfig`
(`open_round`) the round's window, census limit, credits, scope hash and age and nationality rules.

Both trees take at most `MAX_LEAVES = 65536` leaves (depth 16), the cap L1 puts on `inputLimit` and `censusLimit`, hashed with circom
Poseidon `hash_2`. The **input tree** is zk-kit `InternalLazyIMT` with `CRISPProgram`'s leaf; only the frontier is stored and the
root is folded when the round closes. The **census tree** is zk-kit `InternalLeanIMT` with leaves `hash_2([slot, credits])`; every
root after an insert is kept, so a ballot proved against an earlier census still counts.

## Functions

| Function                | Kind                    | What it does                                                                                                                                 |
| ----------------------- | ----------------------- | -------------------------------------------------------------------------------------------------------------------------------------------- |
| `open_round`            | public                  | Rebuilds the ROUND message content from its arguments, consumes it (secret `0`, sender = L1 program), stores `RoundConfig`. Rejects `census_limit` 0 or > 65536, an empty window, and a round that accepts mock documents when `Config.allow_mock_documents` is false. |
| `publish_key`           | public                  | Same for the KEY message; stores the committee public key.                                                                                   |
| `register`, `register_with_age`, `register_with_nationality`, `register_with_age_and_nationality` | private | Verify a ZKPassport proof bound to the caller, the network and the round scope, spend the uniqueness nullifier, enqueue `_add_member`. One entry point per rule combination because a ZKPassport query's size is a compile-time constant. A slot of 2^160 or more (not an address, so it could never cast) is refused. |
| `_add_member`           | public, `#[only_self]`  | Registration window, slot uniqueness, census limit, LeanIMT insert, new root, log.                                                           |
| `cast`                  | private                 | Verifies the two base proofs, their verification-key hashes, the links between them and the availability attestation (ECDSA); enqueues `_append_input`. |
| `_append_input`         | public, `#[only_self]`  | Window, attestation expiry, known census root, tree capacity, last-seen guard (the sender's view of the slot's latest input must be current, which rejects a lost race), replay set (a leaf commits once), parent existence, slot and commitment, LazyIMT insert. |
| `close_round`           | public                  | After `input_end`, once: folds the root, sends `(roundId, inputRoot, numInputs)` to L1.                                                      |
| views                   | utility                 | `get_config`, `get_round`, `get_committee_key`, `is_closed`, `get_input_count`, `get_census_*`, `is_slot_registered`, `get_input`. |

Message contents are `sha256_to_field(abi.encode(...))` (first 31 bytes), kind first, then `roundId`; the vectors are in
`../l1/tests/fixtures/message-vectors.json`.

Non-obvious points:

- **The public follow-ups are enqueued with `enqueue_self`**: `#[only_self]` needs `msg_sender` to be this contract, which
  `enqueue_incognito` (a hidden sender) cannot give. The public side never sees the voter's account.
- **Registration is bound twice**: to `msg_sender` and the network's chain id (`bind_user_address`) and to the service scope `round.scope_hash`, which L1
  derives from `crisp-aztec:<chainId>:<lowercase program address>:<full e3Id, decimal>`. One document registers once per
  round (the uniqueness nullifier, scoped to the round); `_add_member` also refuses a slot twice.
- **The attestation covers the ballot**: `cast` recomputes `inputId` and the EIP-712 `InputAvailability` digest from its arguments.
- **Parent and last-seen guard**: `cast` takes two indices (plus one; `0` for none). `parent_index_plus_one` is the entry the input
  extends and `prev_commitment` its commitment (`0` with no parent). `last_seen_plus_one` is the slot's latest committed input as
  the sender saw it; the contract tracks it per `(round, slot)` and reverts when it is not current. The two differ because the
  tally (`program/src/lib.rs`, `chain_head_per_slot`) takes an entry only when its parent is the end of the slot's chain of
  *usable* entries (bytes that re-commit to the commitment), and the contract cannot tell a usable entry from one that is not:
  it never sees the bytes. So the sender, who reads them, names the last usable entry as the parent (or none when the slot holds
  nothing usable, which is allowed on an occupied slot) and the literal latest entry as the guard. The contract checks that the
  parent exists, is of the same slot and that `prev_commitment` is its commitment. A lost race (another input landed first)
  finds the guard stale and reverts, so the sender re-reads the slot and retries with the same attestation (a reverted transaction
  writes nothing). The guard is the sender's own argument, so it cannot be the replay guard: `committed_leaves` (declared last, after
  `slot_heads`, so the fee server's slots stay) refuses a leaf a second time, and one attestation commits one leaf. Anyone can mask any slot, and every committed input moves the guard, usable or not, so an attested-but-unusable
  entry no longer freezes a slot: the next input names it as last seen and the last usable entry as parent. Not fixed: an attested
  input whose bytes are never published still makes the round unprovable. `TXE` and `program/tests/selection.rs` carry the same
  sequences (`explicit_parent_*` tests on both sides).
- **Limits**: `census_limit` (`min(65536, (t - 1) / credits)`, from L1) caps registrations, so one selected input per slot can never
  push an option total to `t`. Inputs (votes, updates, masks) are bounded only by the tree (65536) and there is no per-slot quota: a
  few slots can consume the tree's capacity with successive updates, after which nobody can cast.
- **Nationality.** `nationality_mode` 0 is no rule, 1 in the list, 2 not in it. The list itself is not on Aztec: ROUND carries
  `nationality_commitment` (`nationalityCommitment` in the SDK; exclusion lists are sorted first) and the nationality
  `register*` functions require the proof's subproof to carry exactly that commitment. `open_round` and L1 both refuse an
  unknown mode, a commitment with no rule and a rule with no commitment. L1 and L2 cannot tell whether the commitment is the one
  of the advertised list: a creator can announce `RoundRules(countries=[…])` and commit to another list, and the round is then
  registrable under those other rules. **Clients must recompute `nationalityCommitment(mode, countries)` from `RoundRules` and
  compare it with L2 `get_round().nationality_commitment` before showing the rules or offering registration.**
- **Mock documents.** ZKPassport mock documents cost nothing to mint, so a round that accepts them admits unlimited Sybil
  registrations. `Config.allow_mock_documents` (constructor, immutable) is the deployment-wide switch: `open_round` refuses a round
  with `allow_mock_documents` when it is false, and `CRISPAztecProgram.allowMockDocuments` refuses the request on L1 so no
  unopenable E3 is left. Sepolia: true; mainnet: false (the L1 constructor refuses true on chain id 1). Apps must show
  eligibility from L2 `get_round().allow_mock_documents`, which is authoritative.

## Privacy

The uniqueness nullifier and the slot are published in the same transaction: `register*` spends the document's nullifier
(`NULLIFIER_TYPE_NON_SALTED`, a function of the document, the public domain and the round scope) and enqueues `_add_member` with
the slot, which also appears in the `MEMBER_REGISTERED` log and in every `INPUT_COMMITTED` log of the round. Anyone able to compute
a document's non-salted identifier (the issuing state, anyone who has read the chip) can therefore tell that the document
registered in a round, and follow the input activity of that slot (timing and count; ballot contents stay encrypted). Moving to
the salted identifier (ZKPassport offers it together with a strict face match) or to a two-step register / claim flow would
remove the link; either needs a new `CrispAztec` and L1 program, so it is a planned redeploy, not a configuration change.
Paying fees from the voter's own account instead of a shared fee-payment contract also links the account to the slot.

## The ballot proofs

On L1 a voter's proof is a stack of three: the two base circuits (`user_data_encryption` and the CRISP ballot circuit), then
`crisp_fold` (2^21 gates). On Aztec the voter proves only the two base circuits and `cast` verifies both
(`verify_honk_proof_non_zk`), making in Noir every check the fold circuit makes (`crisp_aztec_lib/src/ballot.nr`): each
verification key's Poseidon2 hash equals `Config.{encryption,crisp}_vk_hash`; the `user_data_encryption` proof's public inputs are
exactly `[pk_commitment, ct_commitment, k1_commitment]`; its ciphertext and `k1` commitments are placed in the crisp proof's public
inputs; its public-key commitment equals the round's committee key. That both ciphertext halves share one `u` is constrained inside
`user_data_encryption` itself. The circuits are unchanged and L1 still uses the fold.

- **The proofs must never leave the device.** They are `noir-recursive-no-zk` (410 fields): zero knowledge is not needed because
  they are private arguments of `cast`, hidden inside the zero-knowledge transaction proof. A verifier that publishes them needs
  the ZK flavour or the fold.
- **One preset per deployment.** The two key hashes are fixed by the BFV preset (`insecure-64`, `secure-8192`);
  `pnpm base-vk-hashes <preset>` in `../sdk` prints them. The command compiles the circuits for that preset and rewrites the tracked `circuits/lib/src/preset.nr`; restore it afterwards, from the repository root (`scripts/compile_circuits.sh insecure-64`, or `git restore circuits/lib/src/preset.nr`; the deploy driver does this itself and keeps the result in `e2e/.work/vk-cache.json` for the same circuit sources, preset and compilers, `--fresh-vk` derives again), so a later direct `compile:crisp` does not build the other preset. A round's preset is its `paramSet` on Interfold (`insecure-64` is set 4,
  `secure-8192` set 3), so a deployment serves the rounds of one set: constructing the contract with the other preset's hashes makes
  `cast` reject every ballot, after the voter has proved it. The hashes of the circuits published in `@crisp-e3/sdk` 0.29.0
  (`noir-recursive-no-zk`; bb.js in Chrome and WebKit, bb.js in Node and the native Barretenberg of the mobile app all agree):

  | Preset | `encryptionVkHash` | `crispVkHash` |
  | --- | --- | --- |
  | `insecure-64` | `0x0e3125146d5c11b54cd466942d48661d73cf3e4b987ab5c5c6cd8d736747805b` | `0x1bfc0bf296db462aa99f853566cadea70e63856f800d156616d1c52539a92a51` |
  | `secure-8192` | `0x2d3310e93b6dbb75dce12dea382f47cac8b552cd26fe060390495c173bfeb28a` | `0x057ee1af2d57713a105f42ae78b645861ee996ff505fbfea8671407b4dce11d7` |

  `CRISPAztecProgram` pins the same set through `expectedParamsHash` = `keccak256(paramSetRegistry(paramSet))` (`CRISPAztecVotesProgram` has no such pin yet): `0x4f4025982214c2149028270dccc0ad45c24c2441a3496cdf1a29f5d1e1b908c3` for set 3 (the same on the Ethereum mainnet Interfold and on Sepolia), `0x2898f8a9fbc317e2812695161febb2c738bf0548327f4805d0329c6f6bb3a844` for Sepolia's set 4.

  Only the two base circuits depend on the preset. The proofs and keys have the same shape in both (115-field key, 410-field
  proof, 3 and 10 public inputs), so `cast` is the same circuit; the staging pass (`core/circuits/staging_pass`) and the masks'
  and votes' transactions do not depend on it either. What grows is the ciphertext the voter stages with the server: 1,316 bytes
  for `insecure-64`, 368,666 bytes for `secure-8192`, under the server's 1 MiB cap on a staged object. Proving the two base
  proofs takes about 30 s and 4 GiB natively (mobile app) and 25 to 40 s and 6 to 8 GB in a desktop browser.

## Deployment

### Mainnet checklist

Every item below is fixed for the life of the deployment (immutable on L2 and L1, or pinned in the L2 constructor). Verify each
one against an independent source before deploying; `CrispAztec` cannot be changed afterwards.

- **Registry** equals ZKPassport's `MAINNET_REGISTRY_ADDRESS` (`0x1478d067…e8fc`; compare the full address with
  `@zkpassport/aztec`). A wrong registry admits arbitrary registrations; the registry's admin (after its update delay) is a
  trust assumption of every deployment.
- **Circuits release**: `zkpassport_circuit_version` is `0.23.0` packed (`0x0000001700…00`); the vendored verifier accepts only 0.23.x.
- **Domain**: `zkpassport_domain_hash` is `scope_hash(<production hostname>)` (the SDK's `domainHash`), the hostname the app
  requests proofs for.
- **Validity period**: the constructor refuses 0 and more than 7 days.
- **Verification keys**: `encryption_vk_hash` and `crisp_vk_hash` equal `pnpm base-vk-hashes secure-8192` (`../sdk`), the production
  preset (Interfold param set 3). `CRISPAztecProgram` pins the same set (`expectedParamsHash`).
- **Signer key**: `availability_signer_pubkey_{x,y}` is the public key of the availability server's signer.
- **EIP-712 separators**: `ballot_domain_separator` and `availability_domain_separator` are both
  `domainSeparator(1, <L1 program>)` (`name: CRISP`, `version: 1`, chain id 1, verifying contract the L1 program).
- **`l1_program`** is the deployed `CRISPAztecProgram` and **`interfold`** the mainnet Interfold proxy.
- **`allow_mock_documents`** is `false`.

### The deployment driver

`pnpm -C e2e deploy:aztec-mainnet <init|status|bridge|claim|crisp|fpc|deploy-admin|admin-call|check-signer|forget>` (`e2e/src/deploy-mainnet.ts`; needs the workspace built: `pnpm build:sdk`, `pnpm -C sdk build`) is the one
tool that sends to the Aztec mainnet. Everything that sends is a dry run unless `--send` is given, and a mainnet `--send` also needs the typed
confirmation it prints (`--confirm "<phrase>"` when there is no terminal). On a node of L1 chain 1 `crisp` asserts the checklist above before it
sends anything: mock documents off, the registry, circuits 0.23.0, the secure-8192 hashes (derived with `pnpm base-vk-hashes secure-8192` and compared with the table
above), the `poll.theinterfold.com` domain hash, the separators of `(1, <L1 program>)`, the Interfold, an L1 program that has code, no `l2Program` and this rollup's Inbox,
Outbox and version, and the contract class equal to the vendored one, `0x18936246e58e0ac4a650fe817eb35f3e481deed84782697bf29ebffe397385fc` (`classId` in `e2e/mainnet-inputs.json`; the class with `cast`'s parent, last-seen guard and replay set; the earlier builds `0x167b5397…` and `0x242e9883…` were never deployed). It prints the expected address (fixed by the
`--salt`, default 0, and the deployer) and checks the deployed one against it. The confirmation phrase names that address. On the mainnet an L1 program read that does not
answer fails the check unless it is named in `--waive-l1-program-checks=<list>` (for a program of another shape); the prompt lists what was waived. A `--server-url`
must serve chain 1 and the given L1 program, and the availability and ticket signers must not be well-known development keys. 

On the mainnet the deployment's own values are not flags but the reviewed file [`e2e/mainnet-inputs.json`](../e2e/mainnet-inputs.json): the deployer, the availability signer (public key and
address), the validity period (the server's `FEE_ZKPASSPORT_VALIDITY_SECONDS`; its default is the same 604,800), the verification-key hashes, the contract class ids, the salt, the FPC admin, the
ticket signer and the policy (gas caps, fee caps, priorities), and the addresses these give. A flag or variable that differs from the file is refused ("change the file in a reviewed commit");
one that equals it is a cross-check. A mainnet `crisp --send` also needs the availability signer checked, one of: `--server-url` (the running CRISP server's `GET /voting/remote-input/config` must report the pinned signer (its `PRIVATE_KEY`), L1 chain 1 and the given L1 program; a response that leaves one of those out fails), or, while the server has no Aztec contract to answer that from, the offline check: `check-signer --key-env PRIVATE_KEY` run where the server key is (on the host through the secrets loader) or `check-signer --ssm-parameter /crisp-signal/mainnet/relayer-l1-key` anywhere with the aws CLI. It derives the public key in memory, never prints the key, compares it with `availabilitySignerPublicKey`, and on a match has the server key **sign** a message naming the network (L1 chain 1, the rollup version), the pinned public key, the purpose and the day. That signature is the evidence (`signer-check:v2:<date>:<signature>`, recorded in `.work/signer-check.json`): `crisp --send` accepts the record on that machine or `--signer-checked-offline <evidence>` from another, verifies that the signature recovers exactly the pinned public key for this network, requires it to be at most a week old, and lists it at the confirmation. It cannot be made from the committed file, and a refusal never says what would pass. The driver also checks the file against itself (a signer address is the one of its public
key) and against the node, the vendored verifier and the derived hashes. `l1Program` and the two `expectedAddress` pins are empty until the L1 program is deployed: a mainnet dry run takes the program
from `--l1-program` and prints the address to pin, and a send refuses until all three are pinned in a reviewed commit. A new class or a moved fee cap is the same kind of change.

1. `init` makes the deployer account (a state file under `e2e/.work/`; back it up) and prints its address. There is no SponsoredFPC on the mainnet.
2. Fund it with Fee Juice: `bridge <amount>` (an L1 key holding the fee asset: `L1_PRIVATE_KEY`, `L1_RPC_URL`; an L1 transaction, so also dry run by default; on a test network `L1_GAS_PRICE` (wei) pins its fee, 50000000 on Sepolia) or a
   bridge made elsewhere to that address, whose claim goes in `--claim-file`. `bridge` saves the claim secret in the state file before it sends the deposit and keeps
   every unspent claim (`status` lists them; `--claim <message hash>` picks one when several are eligible); after a crash the next command finds the deposit on L1 again, and
   no new bridge starts while one is unresolved (`forget <secret hash> --l1-rpc …` drops one only after it read L1 to the end and found no deposit, or a reverted one; a recorded transaction with no receipt needs `--force`). A command that sends holds a lock file next to the state file, so two cannot run at once. The first transaction pays with `FeeJuicePaymentMethodWithClaim`; the dry run
   prints the Fee Juice it needs (simulated gas at the current price, twice over).
3. `crisp` (mainnet: `--l1-program <addr>` until the file pins it; `--server-url <CRISP server>` to cross-check the signer; off the mainnet also `--signer-public-key <x‖y> --validity-seconds <≤ 7 d>`), then `--send`.
4. `fpc` deploys `CrispFpc` with the documented policy (6.5M L2 gas, 2,560 DA gas, fee caps about 3x the price; off the mainnet `--admin <address> --ticket-signer-public-key <x‖y>`);
   the ticket key is the CRISP server's **public** key. The fee caps are constructor arguments, so they are pinned in the file (a price outside 1.5x to 10x of the cap fails the check: pin new ones in a reviewed change); off the mainnet they default to the current price and the dry run prints what to pass. `pnpm fpc policy|balance <address>` read it back (they only read, and run on the mainnet).
5. Fund the FPC in steps once its policy is in effect (one hour): `bridge <amount> --to <FPC address> --send`, then `claim --send` (the deployer pays for the claim). The order of all of this is below.
6. `deploy-admin --admin-account-file <env file> --send` deploys the FPC admin: an ECDSA-K account (`EcdsaKAccount`) whose secp256k1 signing key is held outside. The env file (`AZTEC_ACCOUNT_SECRET`,
   `_SALT`, `_SIGNING_PUBKEY`, `_TYPE=ecdsasecp256k1`; keep it private: the secret and salt are the account's) fixes the address together with the signer's **public** key. The driver checks that the
   derived address is the FPC admin of `mainnet-inputs.json`, that the signer is the reviewed one and that the class is the reviewed class, publishes the class and the instance, and the **deployer**
   sends and pays (its first transaction can spend a claim): the account's own entrypoint is not used, so nothing is signed with the admin's signing key (the dry run's simulation never asks for it).

   Calling the admin: `admin-call set-policy --ticket-signer-public-key <x‖y> --max-fee-per-l2-gas <n> --max-fee-per-da-gas <n>`, `admin-call propose-admin <address>` and `admin-call accept-admin`
   (all with `--admin-account-file`, dry run by default). The driver builds the transaction from the admin account, prints the outer hash and the digest `sha256(outer hash)`, and waits for the
   signer's signature at the prompt (or in the file `--signature-file` names, for a signer on another machine; it writes `<file>.request` and polls the file). On the machine that holds the
   key of `0x3465…`: `ADMIN_SIGNER_KEY=… pnpm -C extensions/aztec/e2e sign-admin-hash <outer hash> --expect <signer address>` prints a raw secp256k1 ECDSA signature `r ‖ s` (64 bytes, low-s) of the digest,
   never the key. The account contract verifies exactly that (a raw signature over `sha256(hash)`, no Ethereum message prefix; checked with bb.js's verifier, the primitive the account uses), and the
   driver verifies the signature against the pinned public key before the transaction is sent, so a wrong or high-s signature stops it. The admin pays with its **own** Fee Juice: an Aztec
   transaction has one entrypoint, so the deployer's account cannot pay for another account's; fund it with `bridge --to <admin address>` and `claim` (a claim to the admin is spent by its first call).
   The call needs the FPC and the admin account on the node (the dry run simulates, which asks for no signature); `set-policy` takes effect one hour after its block, and its fee caps and signer
   are checked like the deployment's. The confirmation phrase names the FPC and the call (a hash of the new policy, the proposed admin).

### Send order on the mainnet

Each send is a dry run first, then the same command with `--send` and the typed phrase. A step that has never run on mainnet comes before anything that cannot be undone.

1. `init`, then `bridge 100 --send` to the deployer (about 80 FJ is the gate of the first seven sends; see the Fee Juice plan of the pull request). Wait for the message.
2. `fpc --send`. Its policy takes effect one hour later (`pnpm fpc policy <FPC>`).
3. `deploy-admin --admin-account-file <env file> --send`, then `bridge 25 --to <admin address> --send` and `claim --send` (the admin pays for its own calls).
4. **One real admin call, with the values of the deployment:** `admin-call set-policy --ticket-signer-public-key <the pinned ticket signer> --max-fee-per-l2-gas <the pinned cap> --max-fee-per-da-gas <the pinned cap> --send`, signed through `sign-admin-hash`. It proves the admin path end to end while nothing depends on it, and it changes no value. If it fails, fix the tooling here, before the float and before any poll: Fee Juice cannot leave the FPC, and without a working admin a policy cannot be changed (the FPC refuses when the base fee exceeds cap/1.5).
5. `check-signer` where the server key is; then, after the L1 `CRISPAztecProgram` is deployed, a `crisp` dry run, pin `l1Program` and `expectedAddress` in `mainnet-inputs.json` in a reviewed commit, and `crisp --send`.
6. Configure the CRISP server with the new contract (`AZTEC_CONTRACT_ADDRESS`, `AZTEC_START_BLOCK`), start it, and require `GET /voting/remote-input/config` to report the signer `0x1b97236cd22a6004e16FF0cCc345D531afb2B8b2`, chain 1 and the L1 program. Only then `wire:set-l2` (`CRISP_AZTEC_L2_ADDRESS`: on the mainnet it must equal `crispAztec.expectedAddress` of `mainnet-inputs.json`, or it refuses), which is one-shot and cannot be checked on chain.
7. Keeper: `bridge … --to <keeper> --send`, `claim --send`.
8. FPC: the smoke funding once the policy is in effect, read it back, then the float in steps (each `bridge --to <FPC> --send` and `claim --send`). Only then polls.

### Order and recomputing the address

`CrispAztec` takes the L1 program's address and the L1 program takes the L2 address afterwards (`setL2Program`, once). Nothing on
L1 can verify what is at that address, so check it off-chain before `setL2Program`: the Aztec address is a function of the
contract class id (the artifact hash), the constructor arguments (the initialization hash), the salt, the deployer and the
public keys. Recompute it with the published artifact and the arguments above, and compare it with the deployed one:

```ts
import { getContractInstanceFromInstantiationParams } from '@aztec-labs/aztec.js/contracts'
const instance = await getContractInstanceFromInstantiationParams(artifact, { constructorArgs, salt, deployer })
// instance.address equals the deployed address; instance.currentContractClassId the published class id.
```

Then the owner calls `setL2Program(address)` (`pnpm wire:set-l2` in `l1/`). Ownership is renounced only after the DAO has registered the program and the owner has bound it (`pnpm wire:bind`, then `pnpm wire:renounce`): see the mainnet runbook in [`../l1/README.md`](../l1/README.md#mainnet-deployment).

### After deploying (testnet and mainnet)

A deploy is not finished until the apps can register against it. Two testnet registrations broke on steps nobody listed.

1. **Swap the vendored artifact in both apps.** crisp-signal (`app/src/lib/zkpassport-registry/CrispAztec.json`) and crisp-mobile
   (`web/src/zkpassport-registry/CrispAztec.json`) vendor the CrispAztec artifact and refuse any other contract class. Copy this
   build's `target/crisp_aztec-CrispAztec.json`, re-serialised without whitespace (`jq -c . < target/crisp_aztec-CrispAztec.json`), into
   both, update the class and commit pin in each `zkpassport-registry/README.md`, and check that
   `getContractClassFromArtifact(artifact)` equals the instance's `currentContractClassId` (read it from the node).
2. **Check the published SDK against the ABI.** The apps pin a published `@crisp-e3/aztec`; its `CrispAztec` must read the fields the
   contract returns. Diff the return structs of `get_round` and `get_config` in the artifact with what the SDK reads (for example
   `input_limit` was renamed `census_limit` and 0.29.0 still read the old name: `getRound` threw `Cannot convert undefined to a
   BigInt`). If the SDK lags, release a new one or confirm both apps carry an override for the affected method.
3. **Smoke test through the website before announcing**: one real registration and one vote on a live poll through the deployed site
   (mock document on testnet, a real passport on mainnet), not only scripts or SDK tests.

### Redeploy for a ZKPassport circuits release

The contract is immutable and pinned to one circuits release, so when ZKPassport moves to a new minor (or the registry stops
accepting 0.23), registrations stop for good and a new pair is needed:

1. Vendor the new verifier, set the version in the constructor, recompile, regenerate the SDK bindings (`pnpm codegen`).
2. Deploy a new `CRISPAztecProgram` (L1 owner binds Interfold; the old program keeps serving its in-flight rounds).
3. Deploy `CrispAztec` with the new L1 address and the checklist above, then `setL2Program` on the new program.
4. Register the new program with Interfold, point the app and the keeper at the new pair, and stop creating polls on the old one.

## Public logs

Raw public logs (`emit_public_log_unsafe`), read with `getPublicLogsByTag`; tag `1` `INPUT_COMMITTED`, `2` `MEMBER_REGISTERED`, `3`
`ROUND_CLOSED`, `4` `ROUND_OPENED`, `5` `KEY_PUBLISHED`; `CrispAztecVotes` adds `6` `STAGING_KEY_BOUND` `[round_id, index, slot, commitment, root]`. The field layouts are in `crisp_aztec/src/main.nr`; `CrispAztecVotes` emits the same tags and layouts, so one log reader serves both.

## Tests

`crisp_aztec/src/tests.nr` (testing `crisp_aztec_lib`) asserts, against values produced by the real Solidity code and viem, the tree roots, the input-tree
fixtures of `packages/crisp-contracts/tests/fixtures/input-tree*.json`, the EIP-712 digests, `inputId`, an attestation and the L1
message contents of `message-vectors.json`.

`crisp_aztec_test` (TXE) covers everything around the proofs. **TXE does not run proof verification** (`verify_honk_proof` and the
ZKPassport outer-proof check are no-ops), so real verification, the L1 round trip and the public logs need a local network (the
`../e2e` harness). The ZKPassport fixture is bound to an address and a chain TXE does not have (TXE is rollup version 1), so the tests re-bind it to a created account on TXE's chain
and move its unique identifier to stand for different documents; that works only because TXE does not check the proof. The `cast`
tests use zero proofs with the real verification keys of `crisp_aztec_test/src/base_fixture.nr` (`insecure-64`).

## CrispAztecVotes: token-weighted voting

For token-weighted governance rounds (`CRISPAztecVotesProgram` on L1, `../l1`) there is no identity registration: the L1 program
reads `getPastVotes` at the round snapshot and bridges each slot's weight in an ENROLL message, so nobody can forge a weight. The
constructor has no ZKPassport settings, `open_round` consumes the 6-word ROUND
`sha256_to_field(abi.encode(1, roundId, numOptions, inputStart, inputEnd, inputLimit))`, and `publish_key`, `cast`, `_append_input`,
`close_round`, the trees and the logs are as in `CrispAztec`. The weight is the census leaf's second input, so a ballot's `credits` is
the slot's weight.

| Function | Kind | What it does |
| -------- | ---- | ------------ |
| `enroll(round_id, slot, weight, leaf_index)` | public, permissionless | Consumes ENROLL `abi.encode(4, roundId, uint256(slot), weight)`; the round must be open, `now < input_end`, the slot not enrolled, `weight != 0`. Inserts the leaf `hash_2([slot, weight])` into the census LeanIMT, keeps the new root and logs `MEMBER_REGISTERED`. |
| `bind_staging_key(round_id, slot, public_key_x, public_key_y, signature)` | private | The slot's wallet signs EIP-712 `StagingKey(uint256 e3Id)` in the ballot domain. Checks the secp256k1 signature in-circuit and `address(pubkey) == slot`, derives `secret = Poseidon2::hash([r_hi, r_lo, s_hi, s_lo], 4)` (the signature's `r`, `s` as 128-bit big-endian limbs) and the commitment `hash_2([secret, round_id])`, and enqueues `_bind`. The signature stays on the device. |
| `_bind(round_id, slot, commitment)` | public, `#[only_self]` | Slot enrolled, at most `MAX_STAGING_BINDS = 3` binds per slot and round, commitment not already in the tree; LeanIMT insert into the round's staging tree, keeps the root, logs `STAGING_KEY_BOUND`. |
| views | utility | The `CrispAztec` views with `is_slot_enrolled` for `is_slot_registered`, plus `get_staging_bind_count`, `get_staging_root`, `is_staging_root_known`. |

The staging tree lets a voter prove membership (`staging_pass_votes`) without naming a slot: a governance slot's public key is public,
so a tag derived from it would link a staging request to its sender. Only `hash_2([secret, round_id])` leaves the voter.
Storage is merged into `Counts` and `SlotState` structs because the contract's storage type would otherwise exceed Noir's type-complexity limit.

## CrispAztecGated: rounds with pluggable gates

`CrispAztecGated` (`CRISPAztecGatedProgram` on L1) is `CrispAztec` without a built-in rule for who
may vote: a round names 1 to 4 **gates**, contracts that decide it. A voter passes all of them in
one private transaction (`register`), which registers a voting key made for the round; casting,
masking and closing are as in `CrispAztec`. The gates are fixed by the L1 request and arrive in the
round message, so nobody can swap one later. This repository has three:

| Gate                 | Who passes                                                                                     | `config`               | What it shows in public                               |
| -------------------- | ---------------------------------------------------------------------------------------------- | ---------------------- | ----------------------------------------------------- |
| `crisp_gate_id`      | One person per identity document (ZKPassport) that meets the round's age and nationality rules | Hash of the rules      | Nothing about the person                              |
| `crisp_gate_list`    | One wallet per address of a published list, by its signature                                   | Root of the voter tree | Which addresses registered, and with which voting key |
| `crisp_gate_example` | One Aztec account                                                                              | The account            | Which account registered. To copy, not to use         |

### Writing a gate

A gate is any Aztec contract with a private function of this signature. Nothing in CRISP has to
change or to know of it.

```noir
#[external("private")]
fn check(round_id: Field, scope_hash: Field, account: AztecAddress, slot: Field, config: Field)
```

It returns if `account` may register the voting key `slot` and fails otherwise. Start from
`crisp_gate_example`; the interface is documented in `crisp_aztec_lib/src/gate.nr`.

1. **Use each credential once.** A voting key is free to make, so a gate that forgets this lets one
   person vote many times. Push a nullifier over the credential, `round_id` and `msg_sender` (the
   voting contract: two of them may use the same round id). Include `config` if a round may name the
   gate twice with different settings. Nullify what is scarce (the document, the address), not
   `account` or `slot`.
2. **Bind the credential to this registration.** A proof or signature that does not cover `account`
   can be copied by whoever sees it and used for another key. `account` is the sender of the
   transaction; `scope_hash` belongs to this round alone.
3. **Put the round's settings in `config`.** It is one field: hash them if there are more, and have
   the voter hand the preimage in.
4. **Take what the voter brings from capsules**, scoped to `account`. Treat it as untrusted:
   constrain everything. `capsule_slot(config)` keeps two uses of one gate apart. (`aztec compile`
   prints "bug: … separate subgraph" for the `capsules::load` of the two gates here. That heuristic
   flags any oracle value whose link to the constraints it cannot follow; the values are
   constrained, by the signature and Merkle checks and by the hash of the rules and the proof.)
5. **Decide what is public.** A nullifier over something guessable, such as an address, tells
   everyone who took part.

A gate cannot see how anyone votes. A bad one can let in people it should not, or nobody, and it can
publish what it is given: the voter's account and voting key, and what they brought to pass.

To use it:

- **In a round:** `gateSelector(artifact)` gives the selector; the round request takes
  `{ contractAddress, selector, config, data }`. `data` is not checked by any contract: use it to
  tell apps what `config` stands for, and have them compare.
- **In a client:** implement `GatePass` of `@crisp-e3/aztec` (`../sdk/src/gates.ts`), the gate's
  artifact and the capsules it reads, and give one to `CrispAztecGated.register` per gate, in the
  round's order.
- **With the CRISP server:** it stages ciphertexts only for rounds with at least one gate of
  `STAGING_GATES` (`../README.md`), because a gate that lets anyone in makes its storage free to
  fill. Add yours there if it limits the number of voters.

## Gas and gates

A transaction may declare at most what the node reports in `txsLimits` (`node_getNodeInfo`): 6,540,000 L2 gas on the Aztec mainnet node (6.2.0, read 2026-12-17), and the `CrispFpc` policy caps a sponsored one at 6,500,000. Each circom Poseidon `hash_2` costs about 270,000 L2 gas, so an
insert costs one hash per trailing one bit of its index (16 at most) and `close_round` one hash per level: at index 65535
`_add_member`, `_append_input` and `close_round` use 4.5 to 4.7M. Private gates (`aztec profile gates target`): `cast` 227,954,
`register` 22,944; the ZKPassport proof itself is verified by the registry (`assert_proof_valid`, 25,175 gates). A mock-document
`outer_count_6` proof takes 43 to 71 seconds to generate.

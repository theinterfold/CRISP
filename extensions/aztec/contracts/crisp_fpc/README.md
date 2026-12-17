# `CrispFpc`: the fee payer of CRISP voters

Aztec mainnet has no SponsoredFPC (the testnet one is a test contract that pays for anything). `CrispFpc` (crate `crisp_fpc`, aztec-nr
v6.0.0) is the fee payer CRISP deploys and funds itself. It pays a transaction's fee, in Fee Juice from its own balance, when the
transaction's account presents a **ticket**: a single-use voucher, signed for that account by the CRISP server's issuer.

```
voter's account ──entrypoint──▶ CrispFpc.sponsor(ticket)   (setup phase: checks, becomes the fee payer, ends setup)
                └─────────────▶ CrispAztec.register / cast  (revertible phase: the voter's actual call)
```

## Design decision

### What a fee payer can verify (Aztec 6.0.0)

`sponsor` runs in the **setup phase** as one call of the account's entrypoint. Facts about that position, from the aztec-nr v6.0.0
`PrivateContext` and the node's phase validator (`@aztec-labs/p2p` `PhasesTxValidator`):

- It sees its own arguments, its caller (`msg_sender`, the account), the transaction's gas settings (`gas_settings()`), the chain id and
  rollup version, and the anchor block (so public state, through `PublicImmutable` and `DelayedPublicMutable` reads).
- It does **not** see the other calls of the transaction. The app payload is a sibling call of the same entrypoint; nothing in the
  private context exposes it, and a fee payer cannot inspect or constrain it.
- It cannot enqueue a public check that would run later. A public function enqueued in the setup phase must be on the node's
  **setup allow-list**, which holds only Fee Juice, the AuthRegistry and nothing of ours (`getDefaultAllowedSetupFunctions`;
  operators can extend it, a public network's cannot be relied on). A *teardown* check that reverts does not help: the transaction is
  still included, reverted, and the fee payer still pays.
- It can end the setup phase (`end_setup`) and read time (`set_expiration_timestamp` bounds when the transaction may be included).

So "only sponsor calls to `CrispAztec`" is not enforceable by an FPC contract. The three ways to get something like it:

| Option | What it checks | Verdict |
| --- | --- | --- |
| (a) **Our own `SponsoredFPC`** | Nothing. Pays for any transaction from anyone. | Anyone with a script drains it: a transaction that burns its gas limit costs the FPC ~8 Fee Juice at today's testnet price, and nothing limits how many are sent. Unacceptable with real Fee Juice. |
| (b1) **Wrap the call**: `fpc.sponsor_and_call(target, selector, args)` | The FPC makes the app call itself, so it can restrict target and selector. | `CrispAztec.register*` binds the ZKPassport proof to `msg_sender`, which would be the FPC, not the voter; `cast` carries ~900 field arguments the FPC would re-hash. Needs an authwit variant of every entry point, i.e. a change to the audited `CrispAztec` and slower proofs. |
| (b2) **Restrict the account class**: the FPC accepts only accounts of a custom class whose entrypoint can only call `CrispAztec` | The class id of `msg_sender` is provable (an address commits to its class). | A new account contract in both apps (new address for every existing voter, new audit surface). The FPC still pays for `CrispAztec` calls that revert in public (an already-registered slot, a closed round) as often as the sender likes. |
| (c) **Operator tickets** (this contract) | Account, network and expiry are signed by the operator; one use per ticket; gas settings within a policy. | Does not constrain *what* the transaction does, but constrains *who* gets sponsored and *how often*, and the operator can stop it instantly. |

### Recommendation: (c), operator tickets

- **The budget and the abuse policy live where they can change.** Per credential, per round, per day: whatever the issuer (the CRISP
  server, which already knows registrations and staging passes) decides, without a contract change. A fee payer cannot keep such
  counters: it has no public state it can read and write in the setup phase.
- **The contract bounds one ticket's worth of damage.** The policy caps gas limits and fee bids, so a ticket cannot buy more than
  `max_l2_gas * max_fee_per_l2_gas + max_da_gas * max_fee_per_da_gas` (priority fees default to zero: a validator could otherwise
  collect a large tip from the FPC), and teardown gas limits must be zero (nothing runs in teardown, so an allowance is only exposure).
- **Instant off-switch, no stranded funds.** Fee Juice cannot be withdrawn from a contract, so migrating to a new FPC strands the
  balance. The signer is part of a policy that the admin replaces with `set_policy` (effective one hour later, the shortest delay
  Aztec's `DelayedPublicMutable` allows). Stopping the issuer stops sponsorship immediately; rotating the key makes outstanding tickets
  worthless after the delay.
- **Cost of being wrong is small and visible.** An attacker who can get tickets spends ~1 Fee Juice per ticket on registrations or
  ballots; tickets are only issued against a credential (below), each credential gets a few, and the issuer's per-round and per-day
  budgets are the hard cap on what leaves the FPC.

What (c) does not do: it will sponsor any transaction a ticket-holder builds, not only CRISP ones. The ticket is single-use and
account-bound, and the issuer decides who holds tickets; that is the tradeoff against (b1)/(b2) and it is why the issuer, not the
contract, is where the limits belong. A restriction to CrispAztec calls would need `CrispAztec` itself to change (b1).

The keeper does not use the FPC: it pays its own Aztec transactions from the Fee Juice of its account (`AZTEC_FEE=account`,
`../../keeper/README.md`), so a stalled FPC never stalls round bookkeeping.

## The issuer: the CRISP server

Tickets are issued by the **CRISP server** (`server/`, Aztec mode), which keeps persistent storage and already knows who may act in a
round. There is no other issuer: no serverless function, no shared quota, no ticket key outside the server. Credential-bound issuance:

| Request (`POST /voting/remote-input/fee-ticket`) | Credential | Limit |
| --- | --- | --- |
| `{ kind: "cast", e3Id, tag, account }` (casts and masks) | the **staging-pass tag** of a staging the server accepted for that round (`POST /voting/remote-input` with a verified pass) | one ticket, plus `FEE_REISSUES_PER_PASS` (default 2) re-issues while the first is not yet committed, per tag |
| `{ kind: "register", e3Id, account, proof }` | the **ZKPassport proof** the registration carries, verified by the server for that round's scope and rules (real documents only; mock documents only if the round allows them **and** `FEE_ALLOW_MOCK_DOCUMENTS=true` on a non-mainnet deployment) | one ticket per (round, unique identifier), plus `FEE_REISSUES_PER_IDENTIFIER` (default 1) once it expired |

Answers: 200 `{ ticketId, expiresAt, maxL2Gas, maxDaGas, signature }` (the signed gas limits, below) (`expiresAt` rounded down to a 10-minute boundary; `FEE_TICKET_TTL_SECONDS`, default 1500, so a
ticket lasts 15-25 minutes: at least 10 minutes plus proving time); 403 refused credential; 429 a per-credential limit or a budget; 503 no
fee configuration. `GET /voting/remote-input/fee-ticket/config` returns `{ fpc, chainId, rollupVersion }`.

- **Budgets**, in the server's store: per round (`FEE_ROUND_BUDGET_FJ`) and per UTC day (`FEE_DAILY_BUDGET_FJ`), each a decimal number of whole Fee Juice that
  must cover one maximal ticket; a ticket is charged at its own gas limits times the fee bid (`FEE_MAX_FEE_PER_L2_GAS` / `FEE_MAX_FEE_PER_DA_GAS`, default
  the policy's caps), and `FEE_RESERVED_SHARE_PERCENT` (default 30) of a round budget is kept for **registrations only** (ballots draw on the rest). So the budget bounds what the
  FPC can lose to this issuer. A registration ticket is also refused when the document is **already registered** in the round, checked again on every re-issue. The
  `aztec-votes` program kind cannot issue tickets: the server refuses `FEE_TICKET_KEY` there. There is **no unauthenticated global
  quota**: a ticket is never issued without a credential, and a credential's allowance is its own.
- **The pass is anonymous.** A staging pass proves the sender holds some registered slot key without saying which one, and is rate-limited
  per slot key; the tag it exposes is what the tickets are keyed by. A registration proof's unique identifier is scoped to the round
  (ZKPassport's scoped nullifier), so it links nothing across rounds.
- **Keys.** `FEE_TICKET_KEY` is its own secp256k1 key, **not** the attestation key. Unset (or `FEE_*` absent), the route answers 503: that is
  the emergency stop (below). The key's public key is the policy's `signer`.
- **The digest is the contract's** (`sha256(tag ‖ fpc ‖ chain id ‖ rollup version ‖ account ‖ ticket id ‖ expires at ‖ max l2 gas ‖ max da gas)`); the Rust issuer is pinned to
  the same test value as `ticket.nr` and `sdk/tests/fpc.test.ts`.

Apps never sign tickets. `requestFeeTicket(serverUrl, request)` in `@crisp-e3/aztec` calls the route.

## Privacy

A ticket is bound to the `msg_sender` of `sponsor` (the account), and a ZKPassport registration is bound to the account that sends it, so
the account of a registration is public on chain. Therefore:

- The apps use a **fresh, throwaway initializerless account for every sponsored transaction** (`connectAztec` with no `account`: random keys,
  nothing stored): the slot key (not the Aztec account) authorizes a cast, and a registration binds its `msg_sender` only within that one
  transaction. Two transactions of one person share no account, no ticket and no signer.
- A ticket is requested **for that account only**, when the transaction is built, and cached for that transaction only (the simulation and
  the send share it; it is dropped after the send).
- **The server never logs the account, the client IP or the ticket id** (tags and proofs neither): it logs counts and the budget's level.
  Per-credential counters are keyed by the tag or the scoped identifier, not by account or address. Put no IP-logging reverse proxy in
  front of the route either, or do not log request bodies there.
- A ticket's gas limits reveal the **size class** of the action (a registration at a low index is cheaper than one at a high index), so apps declare
  exactly the ticket's limits and nothing finer; the issuer should round limits up to a coarse step, not to the exact estimate.
- What an observer of the chain does see: that a fresh account paid through the FPC and its ticket nullifier (unlinkable to the credential).
  The 10-minute-rounded `expires_at` is shared by every ticket issued in the same window, so the field does not single out a transaction.

## Sizing

What one sponsored transaction may cost, and what the policy therefore caps (`pnpm fpc deploy` schedules these; `FPC_POLICY_CAPS` in
the SDK is the same pair). The policy is the hard ceiling; each **ticket carries its own, smaller limits** (`max_l2_gas`, `max_da_gas`, signed), sized by
the issuer to the action it sponsors, and the transaction must declare limits at most the ticket's (`sdk`: `session.nextFee()` fixes them):

| Policy field | Value | Why |
| --- | --- | --- |
| `max_l2_gas` | **6,500,000** | the worst `register*` / `cast` is ~5.13M (the last leaf of a 65,536-voter round, 16 tree hashes; derivation below) plus ~27% headroom, just under the node's 6.54M per-transaction maximum; real transactions 0.8-1.1M |
| `max_da_gas` | **2,560** | measured from real tx effects: a registration is 832 DA gas, a ballot 928; the worst registration writes up to 16 more tree nodes (~1.8k), plus the ticket nullifier: ~1.9k, +30% |
| teardown gas limits | **0** (enforced by `sponsor`) | nothing runs in teardown |
| `max_fee_per_l2_gas`, `max_fee_per_da_gas` | **~3x the current price** (testnet: 3.75e12 and 1e9) | a wallet bids the current price + 50%, so sponsorship stops when the base fee passes cap / 1.5; alert on that and raise the cap (one hour's delay) before it |
| priority fees | 0 | a validator could otherwise collect a tip from the FPC |

**Measurement** (`pnpm fpc costs 0x303cce3a…07de0bc 60`, the live testnet `CrispAztec`: L2 gas = fee / block price, DA gas = tx-effect blob fields × 32 + 96, tree hashes
from the log's index):

| Action | tree hashes | L2 gas | DA gas | tx effect |
| --- | --- | --- | --- | --- |
| registration | 0 / 1 | 787,793 / 1,059,044 | 832 | 2 nullifiers, 5 public writes, 1 public log |
| ballot (`cast`) | 0 / 1 / 2 / 3 | 794,684 / 1,070,264 / 1,341,098 / 1,611,932 | 928 | 1 nullifier, 6 public writes, 1 public log |

One extra tree hash costs 271k L2 gas (registration) to 275.6k (the first of a ballot) then 270.8k each, exactly linear. The live rounds are small (index ≤ 8),
so the worst case is derived: the insert costs one hash per set bit of the census index (`lean_insert`) or per trailing one of the input index
(`lazy_insert`), up to 16 at index 65,535, so registration ≤ 787,793 + 16 × 271,251 ≈ **5.13M** and ballot ≤ 794,684 + 275,580 + 15 × 270,834 ≈ **5.13M**
L2 gas. (An earlier figure of ~4.5M left the base cost out.) DA: the tree writes are one per zero bit of the index below the depth, 64 gas each, so
at index 2^15 a registration writes 15 more nodes: 832 + 15 × 64 = 1,792, +32 for the ticket's nullifier ≈ 1.9k; a ballot's DA does not grow with its
index. The numbers come from transactions paid by the SponsoredFPC; the `sponsor` call adds a nullifier and a little private gas (an empty batch
through the FPC measured 0.59 Fee Juice, ~0.47M L2 gas, including the transaction's fixed cost), inside the headroom.

**The issuer's cost model** (what the CRISP server signs as a ticket's `max_l2_gas` / `max_da_gas`; the numbers are measured at 0-3 hashes and
extrapolated linearly to 16, which the exact linearity above supports; they have not been run at index 65,535, a round that large not existing on the
testnet yet):

| | overhead (0 hashes) | per tree hash | per zero bit | worst (16 hashes) |
| --- | --- | --- | --- | --- |
| `register*` (hashes = set bits of the census index; zero bits = clear bits below the tree depth, depth = ceil(log2(index + 1))) | 787,793 | 271,251 | **33,140** (a `lean_insert` writes the level's node: an SSTORE, where a set bit hashes instead) | 5,127,809 |
| `cast` (hashes = trailing ones of the input index) | 794,684 | 275,580 for the first, 270,834 each after | 0 (`lazy_insert` writes one node) | 5,132,774 |

A registration's cost is `787,793 + 271,251 × set bits + 33,140 × zero bits below the depth`. A set bit costs 238,111 more than a zero bit, so the worst
census index is the all-ones one (65,535), where there are no zero bits: 5,127,809 as before. The zero-bit term matters below it: index 32,768 (one set bit, fifteen
zero bits) costs 787,793 + 271,251 + 15 × 33,140 = 1,556,144, which a model counting hashes alone would put at 1.06M. (The fee-per-hash points above were all measured
at indices whose lower bits are all ones, so they carry no zero-bit term.)

`max_l2_gas(register, index) = 850,000 + 276,000 × set bits + 33,140 × zero bits` with the depth fixed at 16 (zero bits = 16 − set bits, an upper bound for a smaller tree), `max_l2_gas(cast, index) = 850,000 + 276,000 × trailing ones`, then +20% margin
(round up), capped at the policy's 6.5M: ~1.0M for a ballot or a registration at an index with no hashes, up to ~6.3M at 16 hashes (the policy ceiling cuts it only above that). `max_da_gas` = 1,200 + 64 × (zero bits of the
index below the tree depth) for a registration, 1,264 for a ballot (the replay set adds 64), capped at 2,560. A ticket sized to its action costs the FPC nothing extra when the transaction
is cheap (gas is charged as used) but bounds a stolen or leaked ticket to that action's price instead of the ceiling. The issuer needs the index, which it
has: the census / input count of the round.

One ticket can therefore cost the FPC at most `6.5M × cap` (~24 Fee Juice at the testnet cap), but a real transaction costs ~1: gas is charged as
used. The node admits a transaction only if the FPC's balance covers its *limits × bid* (the floor below).

## Contract

| Function | Kind | What it does |
| --- | --- | --- |
| `constructor(admin, policy)` | public | Sets the admin and schedules the first policy. **Nothing is sponsored until the policy takes effect, one hour after the deployment block.** |
| `sponsor(ticket_id, expires_at, max_l2_gas, max_da_gas, signature)` | private | Checks the gas limits against the **ticket's** limits and the policy's caps (the hard ceiling; teardown limits must be zero), verifies the operator's secp256k1 signature of `ticket_digest(this, chain id, rollup version, msg_sender, ticket_id, expires_at, max_l2_gas, max_da_gas)`, bounds the transaction's inclusion by `expires_at`, spends the ticket (a nullifier), becomes the fee payer and ends setup. |
| `set_policy(policy)` | public, admin | Schedules a new policy (signer key and caps). One change can be pending; a new one replaces it. |
| `propose_admin(new_admin)` | public, admin | Step one of a handover: names the next admin (the zero address is refused). Nothing changes until it accepts; a new proposal replaces the old. |
| `accept_admin()` | public, proposed admin | Step two: only the proposed account can call it; it becomes the admin and the proposal clears. A mistyped address cannot lock the contract. |
| `get_admin`, `get_pending_admin`, `get_policy` | utility | The admin, the proposed admin (zero if none) and the policy in effect. |

`Policy` (`src/types.nr`): `signer_x/y` (secp256k1 public key as 128-bit halves), `max_l2_gas`, `max_da_gas` (cap `gas_limits`; `teardown_gas_limits` must be zero), `max_fee_per_l2_gas`, `max_fee_per_da_gas`, `max_priority_fee_per_l2_gas`, `max_priority_fee_per_da_gas`.

The ticket digest is `sha256(tag ‖ fpc ‖ L1 chain id ‖ rollup version ‖ account ‖ ticket id ‖ expires at ‖ max l2 gas ‖ max da gas)`, nine 32-byte big-endian
words, `tag` = `"crisp-fpc-ticket-v2"`. `feeTicketDigest` / `signFeeTicket` in `@crisp-e3/aztec` (`sdk/src/fpc-ticket.ts`) compute and sign
it; `src/ticket.nr`'s tests pin the same value.

## Build and test

```bash
export PATH=$HOME/.aztec/versions/6.0.0/bin:$HOME/.aztec/bin:$PATH
cd extensions/aztec/contracts
aztec compile                                  # target/crisp_fpc-CrispFpc.json
aztec-nargo test --package crisp_fpc           # digest and nullifier unit tests
aztec test --package crisp_fpc_test            # TXE: tickets, gas caps, teardown, policy changes, two-step admin
pnpm -C ../sdk fpc-test-vectors                # after ANY change to crisp_fpc: the TXE tickets name the contract's address
pnpm -C ../sdk codegen:fpc                     # bindings (sdk/src/bindings/CrispFpc.ts)
pnpm -C ../sdk fpc-artifact <out.json>         # the 230 KB artifact the apps ship (same class id)
```

TXE runs every call as a revertible one, so it cannot run the last step of `sponsor` (electing the fee payer). The tests of a valid
ticket expect exactly that failure ("fee payer must be elected during the setup phase"): every check before it has passed. A ticket's
single use and the full flow are exercised on a real network by `pnpm fpc prove` (below), and on a local network by `pnpm fpc:local`
(`e2e/src/fpc-local.ts`: ticket reuse, expiry, a reverting app call that still spends the ticket and debits the FPC; not in CI).

## Operating it

`extensions/aztec/e2e/src/fpc.ts` (`pnpm -C extensions/aztec/e2e fpc <command>`; AZTEC_NODE_URL defaults to the Aztec testnet, and the
tool refuses to send to an Ethereum-mainnet rollup; `balance`, `policy` and `costs` only read and run there too). The mainnet deployment is
`pnpm -C extensions/aztec/e2e deploy:aztec-mainnet fpc` ([the driver](../README.md#the-deployment-driver)).

### Funding

Fee Juice reaches an Aztec address only by bridging it from L1 and claiming it. On the testnet:

```bash
pnpm fpc init                        # operations account and a testnet-only ticket key: .work/fpc-<chain>-<version>.json (gitignored)
pnpm fpc init-admin                  # the ADMIN account: .work/fpc-admin-<chain>-<version>.json, a file of its own (see "Keys" below)
pnpm fpc deploy                      # admin = ADMIN_ADDRESS or the admin file's address; SponsoredFPC pays the deployment
PRIVATE_KEY=0x… L1_RPC_URL=… pnpm fpc bridge   # mints 1000 FJ on Sepolia (free) and bridges it to the FPC
pnpm fpc claim                                 # waits for the L2 block with the message, then claims it onto the FPC (the ops account pays)
pnpm fpc balance                               # Fee Juice of the FPC
```

`claim` is a public `FeeJuice.claim(to, amount, secret, leaf_index)` that anyone can send for any `to`; any funded account can pay for it.
On mainnet the L1 side is the FeeJuicePortal with the real fee asset (no faucet); the first claim cannot be paid by a SponsoredFPC, so
the deployer account bridges to itself and claims inside its first transaction (`FeeJuicePaymentMethodWithClaim`: `claim_and_end_setup`),
then pays for the FPC's deployment and for claiming the FPC's own bridge deposit. **Fee Juice cannot be withdrawn from the FPC**: fund in
steps sized to a few weeks of traffic.

### Keys

| Key | Where | Powers |
| --- | --- | --- |
| **Ticket key** (`FEE_TICKET_KEY`, secp256k1) | **only the CRISP server's secret store.** On mainnet no copy exists anywhere else: the ops tool neither makes, reads nor accepts it (a state file that holds one is refused on a mainnet node) | signs tickets, i.e. can spend the float up to the server's budgets and no further than the policy's caps per ticket |
| Testnet ops key | the ops state file (`operatorKey`), **testnet only**, a key of its own that the testnet policy names as signer next to (or instead of) the testnet server's key | signs the tickets of `pnpm fpc prove` and `pnpm fpc ticket`; worthless on mainnet |
| **Admin account** | its own state file (`CRISP_FPC_ADMIN_STATE`), generated by `pnpm fpc init-admin` **on an offline machine**; on mainnet an ECDSA-K account whose secp256k1 key is held on another machine (`deploy:aztec-mainnet deploy-admin` / `admin-call`, see `../README.md`), whose address alone goes into `deploy` (`ADMIN_ADDRESS`) | `set_policy` (swap the signer key, raise or lower caps) and `propose_admin`. It can redirect sponsorship to a key it chooses (one hour later), but cannot withdraw anything: Fee Juice has no exit |
| Operations account | the ops state file | pays `claim` / the proofs; holds no powers over the FPC |

The ops tool never reads the admin keys unless it runs `set-policy`, `propose-admin` or `accept-admin`, and those read only the admin file. The
ticket machine must not hold it. **Admin handover** is two steps: `pnpm fpc propose-admin <new address>` (current admin's file), then
`pnpm fpc accept-admin` (the new admin's file); `get_pending_admin` shows a proposal, a proposal of the zero address is refused, and until
the new admin accepts the old one still rules (re-propose to replace a mistake).

### Runbook

- **Float.** Hold about **one round of expected transactions**: `(registrations + ballots) × ~1 Fee Juice × 1.5` plus the floor below
  (a round of 1,000 voters: ~2,000 Fee Juice; of 100: ~200 + floor). Fee Juice cannot leave the FPC, so never fund more than a few weeks
  of traffic; fund in small steps (a first 10-50 Fee Juice to smoke-test, then the rest). Set the server's `FEE_ROUND_BUDGET_FJ` to the float you
  are willing to lose to one round and `FEE_DAILY_BUDGET_FJ` to a day of expected traffic (a ticket is charged at its limits, which is more than the ~1 it costs;
  both must cover at least one maximal ticket, ~24 Fee Juice at the cap).
- **Top-up cadence.** Weekly while a round is open (check the balance on every deploy of a round and every Monday), by the same
  `bridge` + `claim`. After a spike or a large round, top up the same day.
- **Floor.** The node admits a transaction only if the fee payer can cover its *limits*: `gas limit × max fee per gas`. With the policy's
  6.5M L2 gas and a wallet bid of ~1.9e12 (1.5x of 1.25e12) that is ~12.2 Fee Juice (~24 at the cap), so a balance below it refuses every
  sponsored transaction although one costs ~1. Alert well above it.
- **Alerts** (page on these):
  1. balance < floor + 3 days of traffic (`pnpm fpc balance`, or `feeJuiceBalance`);
  2. drain rate: balance falling faster than the issued-ticket count × the signed ticket cost explains, or more than a day's budget in an hour
     (a leaking ticket key, or tickets spent on something other than votes);
  3. **base fee > max fee cap / 1.5** (`node.getCurrentMinFees()` against `get_policy`): wallets bid price + 50%, so past it the FPC refuses
     every sponsored transaction. Raise the caps with `set-policy` while the price is still below (it takes an hour);
  4. `get_policy` differing from the expected one (signer key, caps, `pnpm fpc policy`): an unexpected `set_policy`, or an admin handover
     you did not propose (`get_admin`, `get_pending_admin`);
  5. the issuer's refusal rate (403/429) and its 503s; a spike in tickets per hour.
- **Rotate the ticket key or change the caps:** `set_policy` (admin account); it takes effect an hour later, so stop the issuer first if the
  old key is compromised.

### Costs (testnet, measured)

Fees follow the network's L2 gas price (1.25e12 per L2 gas at the time of writing; DA gas is free on the testnet), so the figures
move with it; gas does not. From the receipts of the live testnet `CrispAztec` (`pnpm fpc costs <address>`):

| Action | L2 gas | Fee at 1.25e12 / gas |
| --- | --- | --- |
| registration (`register*`) | ~0.79M (up to ~1.06M when the census insert folds more nodes) | **~1.0 Fee Juice** |
| ballot (`cast`) | ~0.79M (up to ~1.07M) | **~1.0 Fee Juice** |

The `cast` row was measured on the first `CrispAztec`. The class that takes an explicit parent and a last-seen guard and keeps a replay set (`0x18936246…`) adds one public read and one public write to `_append_input` (the replay set: a new storage slot, like the census tree's new nodes at ~33k L2 gas per write, plus a read) and one calldata field; the guard reads the `slot_heads` entry the old head check read. That is an estimated **+35-45k L2 gas and +64 DA gas** per ballot (7 public writes instead of 6), **not measured on a network** (no local network was available): the issuer's `FIXED_L2` of 800,000 sits below the old measured 794,684 + this estimate, and the 20% margin (960,000 at no hashes) still covers it; raise `FIXED_L2` to 850,000 with the next server change and confirm with `pnpm fpc costs` after the first live ballot. The worst index keeps ~1.3M of headroom under the 6.5M cap.

`pnpm fpc costs <CrispAztec>` prints L2 gas (fee / price) and DA gas (the tx effect's blob fields × 32 + 96) per registration and ballot.

The public part dominates (a LeanIMT / LazyIMT insert, ~270k gas per Poseidon hash, up to 16 hashes: ~5.13M gas at the last leaf of a
65,536-voter round, ~6.4 Fee Juice). The ticket check itself is 67,162 gates in private (`aztec profile gates`; client side, a few seconds of proving) and adds negligible gas. One price spike to
3.8e12 tripled the fee of a ballot once; budget with a margin. A round of 1,000 voters (one registration and one ballot each) costs
~2,000 Fee Juice at today's price.

### The proof on the testnet

Deployed on the Aztec **testnet** (L1 Sepolia, rollup version 679261766); this contract (v4: per-ticket gas limits, teardown limits zero, two-step admin) was
deployed and run with `pnpm fpc prove` on 2026-12-15. The policy: 6,500,000 L2 gas, 2,560 DA gas, max fee 3.752e12 per L2 gas and 1e9 per DA gas (3x the
then-current price), priority fees 0. The tickets of the proof are signed by the ops key for the policy's caps (6.5M / 2,560); a real issuer signs smaller ones.

| | |
| --- | --- |
| `CrispFpc` | `0x23e66d96c5505dfecf1cb8f61414c9a6446c6d737a686a88d8734199f77f14da`, admin `0x2230bb95…530d` (its own key file, not the ticket key's), funded with 1000 Fee Juice (bridged from Sepolia through the FeeJuicePortal, claimed with `FeeJuice.claim`). It replaces v3 `0x148177342d85…f14c1c14` and v2 `0x1bf1c760…be76c`, whose balances are stranded (Fee Juice has no exit). |
| a throwaway `CrispAztec` | `0x21eebfc81f57b85e054372cea6f4b77da6c27d8808874c9bac7ae4e5f5abbd63` (the "program" is a Sepolia key, so the test can send the ROUND message) |

The policy took effect one hour after the deployment block (`get_policy` returned zeros until then, and `prove` waited for it: 05:32 UTC).

1. **Sponsored CrispAztec transaction.** `CrispAztec.open_round` (consumes a real L1→L2 ROUND message), sent by a fresh account with no Fee Juice,
   paid by the FPC: tx `0x20c73f72d56998037fb3cbf2860384f34010d5f45c51ef942fde2b7e5847c24a`, block 114617, fee 2.681 Fee Juice (FPC 998.82 → 996.14).
2. **A plain, non-CrispAztec transaction** (an empty call batch) with a valid ticket: tx `0x1fe73a16dbf89e1bc884f483d2ebcf09f33ef3edf88eaa53db6b3c71ff541861`,
   fee 0.590 Fee Juice, **also sponsored**. This is by design (see the decision above): the FPC cannot see the app call, so it sponsors what a valid
   ticket covers, whatever the call is.
3. **Refused** (nothing is charged to the FPC):
   - a ticket signed by another key: `Assertion failed: invalid ticket`;
   - a ticket made for another account: `Assertion failed: invalid ticket`;
   - an expired ticket: the PXE refuses to build it (`Include-by timestamp must be greater than the anchor block timestamp`);
   - a non-zero teardown gas limit: `Assertion failed: teardown gas limits must be zero`;
   - **gas limits above the ticket** (a 500k-gas ticket, 1M declared): `Assertion failed: l2 gas limit above the ticket`;
   - gas limits above the policy cap (a ticket signed for 13M, 13M declared): `Assertion failed: l2 gas limit above the policy`;
   - the same ticket a second time, after it was spent: the node rejects it (`Invalid tx: Existing nullifier`);
   - the same plain transaction with **no** valid ticket cannot be built at all, because the fee payer's `sponsor` call fails.
4. FPC balance: 998.82 when the run started (1.18 Fee Juice below the funded 1000: two 0.59 transactions sent by someone else's driver through the FPC of the
   ops state file once the policy was active, not by `prove`), 994.96 at its end (the two sponsored transactions above and the one that spent its ticket before the
   reuse was refused). The proof is a proof of the contract, not the issuer: `pnpm fpc prove` signs its own tickets with the ops key, and the CRISP server
   issues voters' tickets.

The first testnet run (v1 of the contract) failed in `sponsor` with `Phase change detected on function with phase check`: a function that calls
`end_setup` needs `#[allow_phase_change]`, which TXE cannot reveal (it never runs the account's setup). v2 fixed it; v3 tightened the gas rules and the admin;
v4 signs the gas limits into the ticket.

### The issuer is a single instance

The CRISP server keeps the ticket budgets (per round, per day), the per-pass tag counters and the per-identifier counters in its **sled** store, which
one process owns: run **one instance** of the server in Aztec mode with a fee configuration. Two instances would each hold their own counters and
double every limit (budgets, `FEE_REISSUES_PER_PASS`, `FEE_REISSUES_PER_IDENTIFIER`), and the one that stops and restarts must keep its data directory.
Run a second only as a cold standby (no `FEE_TICKET_KEY`: it answers 503) and move the data directory and the key together when switching. A
restart loses nothing (counters are persisted before a ticket is returned) but the tickets in flight (15-25 minutes) outlive it, and the 503
window is the emergency stop below. Back the store up with the rest of the server's data: losing it resets the counters, which is why the per-round
budget is sized to what the float can lose, not to what the counters would allow.

### The policy delay and emergencies

`policy` is a `DelayedPublicMutable` with the protocol's minimum delay, **one hour**: an **accepted risk**, since Aztec allows no shorter
delay. It means a compromised admin account (or a mistaken `set_policy`) cannot be undone for an hour, so the admin is offline or a
multisig, funds go in small steps, and the server's budgets, not the contract, bound what a stolen ticket key spends. Consequences on mainnet:

- A policy (signer, caps) takes effect one hour after the transaction that schedules it, and the first policy one hour after deployment.
- **There is no instant on-chain pause.** The emergency stop is off-chain: stop the ticket issuer (unset `FEE_TICKET_KEY`; it answers 503). Tickets already
  issued stay valid until their `expires_at` (15-25 minutes by default), so the exposure after the stop is at most 25 minutes of the tickets in flight.
  To make the stop permanent, schedule a policy whose signer is a key nobody holds (effective in an hour).
- A compromised signer key: stop the issuer, schedule a new signer with `set_policy`, and keep the old key's tickets in mind: they work until the new
  policy takes effect (one hour) **or** their own expiry, whichever is first, and the issuer's TTL bounds the latter. Keep the TTL short.
- Fee Juice is not withdrawable, so a bad FPC's balance is stranded; fund in steps.

## Mainnet checklist (for the deployers; `pnpm fpc` never sends to mainnet, `pnpm deploy:aztec-mainnet` does, behind `--send` and a typed confirmation)

1. Compile and verify `crisp_fpc-CrispFpc.json` is the one this commit builds (`aztec compile`), and note its class id.
2. Choose the ticket key (secp256k1; generated on and held only by the CRISP server: it never enters `pnpm fpc`, which makes no ticket key on a mainnet
   node, refuses a state file that has one, and signs nothing there) and the admin: an ECDSA-K account created offline whose signing key stays on another machine, whose address goes to `deploy`
   as `ADMIN_ADDRESS`. The deployers put the server key's **public** key in the policy (`signer_x/y`) with `pnpm deploy:aztec-mainnet fpc --ticket-signer-public-key`:
   `pnpm fpc` sends nothing to mainnet. They are different keys on different machines.
3. Deploy with `pnpm deploy:aztec-mainnet fpc`: the `policy` of `pnpm fpc deploy` (6.5M L2 gas, 2,560 DA gas, fees ~3x the current price; see "Sizing");
   the deployer pays with its own Fee Juice (`FeeJuicePaymentMethodWithClaim`). Note its class id and pass the reviewed build's as `--expect-class-id`.
4. Wait one hour for the policy, bridge a first small amount and claim it onto the FPC, check `get_policy` and `get_admin`; fund the float
   in steps (see the runbook).
5. Configure the CRISP server (`PROGRAM_KIND=aztec`; the reference is "Fee tickets" in `server/Readme.md`): `FEE_TICKET_KEY`, `FEE_FPC_ADDRESS`, `FEE_L1_CHAIN_ID=1`,
   `FEE_ROLLUP_VERSION=2070860440`, `FEE_ROUND_BUDGET_FJ`, `FEE_DAILY_BUDGET_FJ` (each must cover one maximal ticket), `FEE_ZKPASSPORT_DOMAIN`, the layout slots
   `FEE_CENSUS_COUNT_SLOT` / `FEE_INPUT_COUNT_SLOT` of the **deployed** `CrispAztec`, with `FEE_ALLOW_MOCK_DOCUMENTS` unset (it is refused at startup on chain 1); the
   others have defaults (`FEE_RESERVED_SHARE_PERCENT`, `FEE_MAX_FEE_PER_L2_GAS`, `FEE_MAX_FEE_PER_DA_GAS`, `FEE_REISSUES_PER_PASS`, `FEE_REISSUES_PER_IDENTIFIER`,
   `FEE_INDEX_SLACK`, `FEE_VERIFY_SLOTS`, `FEE_TICKET_TTL_SECONDS`, `FEE_ZKPASSPORT_REGISTRY`, `FEE_ZKPASSPORT_VALIDITY_SECONDS`). Give the apps the server URL and
   the FPC address (`VITE_MAINNET_FEE_FPC_ADDRESS` for the web app, `MAINNET_FEE_FPC` for the mobile app); the apps hold no ticket key and no
   issuer: a mainnet build without the FPC address refuses to start rather than fall back to a SponsoredFPC.
6. Set up the alerts above, smoke test with one registration and one ballot from a fresh account before announcing.

**What the testnet has not shown.** The ticket routes and the FPC were each exercised end to end (`pnpm fpc prove`, `pnpm fpc:local`, and the server's cast
route against the testnet), but the **register-ticket path end to end** (a real ZKPassport proof from the app, verified by the server, the ticket spent by the
registration) needs a ZKPassport **dev-mode proof** produced by the app and is done during the testnet rollout, before this checklist is run for mainnet.

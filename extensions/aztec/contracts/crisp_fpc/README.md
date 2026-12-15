# `CrispFpc`: the fee payer of CRISP voters

Aztec mainnet has no SponsoredFPC (the testnet one is a test contract that pays for anything). `CrispFpc` (crate `crisp_fpc`, aztec-nr
v6.0.0) is the fee payer CRISP deploys and funds itself. It pays a transaction's fee, in Fee Juice from its own balance, when the
transaction's account presents a **ticket**: a single-use voucher that the CRISP operator signs for that account.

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
| (a) **Our own `SponsoredFPC`** | Nothing. Pays for any transaction from anyone. | Anyone with a script drains it: a transaction that burns its 6.54M L2 gas costs the FPC ~8 Fee Juice at today's testnet price, and nothing limits how many are sent. Unacceptable with real Fee Juice. |
| (b1) **Wrap the call**: `fpc.sponsor_and_call(target, selector, args)` | The FPC makes the app call itself, so it can restrict target and selector. | `CrispAztec.register*` binds the ZKPassport proof to `msg_sender`, which would be the FPC, not the voter; `cast` carries ~900 field arguments the FPC would re-hash. Needs an authwit variant of every entry point, i.e. a change to the audited `CrispAztec` and slower proofs. |
| (b2) **Restrict the account class**: the FPC accepts only accounts of a custom class whose entrypoint can only call `CrispAztec` | The class id of `msg_sender` is provable (an address commits to its class). | A new account contract in both apps (new address for every existing voter, new audit surface). The FPC still pays for `CrispAztec` calls that revert in public (an already-registered slot, a closed round) as often as the sender likes. |
| (c) **Operator tickets** (this contract) | Account, network and expiry are signed by the operator; one use per ticket; gas settings within a policy. | Does not constrain *what* the transaction does, but constrains *who* gets sponsored and *how often*, and the operator can stop it instantly. |

### Recommendation: (c), operator tickets

- **The budget and the abuse policy live where they can change.** Per account, per round, per address, per day: whatever the issuer
  (the poll site's `api/fee-ticket`, or the CRISP server, which already knows registrations and staging passes) decides, without a
  contract change. A fee payer cannot keep such counters: it has no public state it can read and write in the setup phase.
- **The contract bounds one ticket's worth of damage.** The policy caps gas limits and fee bids, so a ticket cannot buy more than
  `max_l2_gas * max_fee_per_l2_gas + max_da_gas * max_fee_per_da_gas` (priority fees default to zero: a validator could otherwise
  collect a large tip from the FPC).
- **Instant off-switch, no stranded funds.** Fee Juice cannot be withdrawn from a contract, so migrating to a new FPC strands the
  balance. The signer is part of a policy that the admin replaces with `set_policy` (effective one hour later, the shortest delay
  Aztec's `DelayedPublicMutable` allows). Stopping the issuer stops sponsorship immediately; rotating the key makes outstanding tickets
  worthless after the delay.
- **Cost of being wrong is small and visible.** An attacker who can get tickets (a spammer behind many IPs) spends ~1 Fee Juice per
  ticket on registrations or ballots, the issuer sees every request, and the balance is the hard cap.

What (c) does not do: it will sponsor any transaction a ticket-holder builds, not only CRISP ones. The ticket is single-use and the
account-bound, and the issuer decides who holds tickets; that is the tradeoff against (b1)/(b2) and it is why the issuer, not the
contract, is where the limits belong. A restriction to CrispAztec calls would need `CrispAztec` itself to change (b1).

The keeper does not use the FPC: it pays its own Aztec transactions from the Fee Juice of its account (`AZTEC_FEE=account`,
`../../keeper/README.md`), so a stalled FPC never stalls round bookkeeping.

## Contract

| Function | Kind | What it does |
| --- | --- | --- |
| `constructor(admin, policy)` | public | Sets the admin and schedules the first policy. **Nothing is sponsored until the policy takes effect, one hour after the deployment block.** |
| `sponsor(ticket_id, expires_at, signature)` | private | Checks the gas settings against the policy, verifies the operator's secp256k1 signature of `ticket_digest(this, chain id, rollup version, msg_sender, ticket_id, expires_at)`, bounds the transaction's inclusion by `expires_at`, spends the ticket (a nullifier), becomes the fee payer and ends setup. |
| `set_policy(policy)` | public, admin | Schedules a new policy (signer key and caps). One change can be pending; a new one replaces it. |
| `set_admin(admin)` | public, admin | Hands the admin over. The admin is an Aztec account: use a multisig account on mainnet. |
| `get_admin`, `get_policy` | utility | The admin and the policy in effect. |

`Policy` (`src/types.nr`): `signer_x/y` (secp256k1 public key as 128-bit halves), `max_l2_gas`, `max_da_gas` (apply to `gas_limits` and
`teardown_gas_limits`), `max_fee_per_l2_gas`, `max_fee_per_da_gas`, `max_priority_fee_per_l2_gas`, `max_priority_fee_per_da_gas`.

The ticket digest is `sha256(tag ‖ fpc ‖ L1 chain id ‖ rollup version ‖ account ‖ ticket id ‖ expires at)`, seven 32-byte big-endian
words, `tag` = `"crisp-fpc-ticket-v1"`. `feeTicketDigest` / `signFeeTicket` in `@crisp-e3/aztec` (`sdk/src/fpc-ticket.ts`) compute and sign
it; `src/ticket.nr`'s tests pin the same value.

## Build and test

```bash
export PATH=$HOME/.aztec/versions/6.0.0/bin:$HOME/.aztec/bin:$PATH
cd extensions/aztec/contracts
aztec compile                                  # target/crisp_fpc-CrispFpc.json
aztec-nargo test --package crisp_fpc           # digest and nullifier unit tests
aztec test --package crisp_fpc_test            # TXE: tickets, gas caps, policy changes, admin
pnpm -C ../sdk fpc-test-vectors                # after ANY change to crisp_fpc: the TXE tickets name the contract's address
pnpm -C ../sdk codegen:fpc                     # bindings (sdk/src/bindings/CrispFpc.ts)
pnpm -C ../sdk fpc-artifact <out.json>         # the 230 KB artifact the apps ship (same class id)
```

TXE runs every call as a revertible one, so it cannot run the last step of `sponsor` (electing the fee payer). The tests of a valid
ticket expect exactly that failure ("fee payer must be elected during the setup phase"): every check before it has passed. A ticket's
single use and the full flow are exercised on a real network by `pnpm fpc prove` (below).

## Operating it

`extensions/aztec/e2e/src/fpc.ts` (`pnpm -C extensions/aztec/e2e fpc <command>`; AZTEC_NODE_URL defaults to the Aztec testnet, and the
tool refuses to send to an Ethereum-mainnet rollup).

### Funding

Fee Juice reaches an Aztec address only by bridging it from L1 and claiming it. On the testnet:

```bash
pnpm fpc init && pnpm fpc deploy     # deployer account and ticket key in .work/fpc-<chain>-<version>.json; SponsoredFPC pays the deployment
PRIVATE_KEY=0x… L1_RPC_URL=… pnpm fpc bridge   # mints 1000 FJ on Sepolia (free) and bridges it to the FPC
pnpm fpc claim                                 # waits for the L2 block with the message, then claims it onto the FPC
pnpm fpc balance                               # Fee Juice of the FPC
```

`claim` is a public `FeeJuice.claim(to, amount, secret, leaf_index)` that anyone can send for any `to`; any funded account can pay for it.
On mainnet the L1 side is the FeeJuicePortal with the real fee asset (no faucet); the first claim cannot be paid by a SponsoredFPC, so
the deployer account bridges to itself and claims inside its first transaction (`FeeJuicePaymentMethodWithClaim`: `claim_and_end_setup`),
then pays for the FPC's deployment and for claiming the FPC's own bridge deposit. **Fee Juice cannot be withdrawn from the FPC**: fund in
steps sized to a few weeks of traffic.

### Monitoring and top-ups

- Balance: `pnpm fpc balance <address>`, or `getFeeJuiceBalance(address, node)` (`feeJuiceBalance(session, address)` in the SDK): the
  public storage slot `deriveStorageSlotInMap(1, address)` of the FeeJuice protocol contract (address `0x…03`).
- **Floor.** The node admits a transaction only if the fee payer can cover its *limits*: `gas limit * max fee per gas`. With a
  voter's default limits (6.54M L2 gas) and a fee bid of ~1.9e12 per L2 gas that is ~12 Fee Juice, so a balance below it refuses every
  sponsored transaction even though one costs ~1. Alert well above it.
- Alert on: balance < floor + 3 days of traffic; the issuer's refusal rate; a spike in tickets per hour; `get_policy` differing from the
  expected signer.
- Top up: the same `bridge` + `claim` (`mint` exists on the testnet only). The claim is sent by any funded account.
- Rotate the ticket key or change the caps: `set_policy` (admin account); it takes effect an hour later, so stop the issuer first if the
  old key is compromised.

### Costs (testnet, measured)

Fees follow the network's L2 gas price (1.25e12 per L2 gas at the time of writing; DA gas is free on the testnet), so the figures
move with it; gas does not. From the receipts of the live testnet `CrispAztec` (`pnpm fpc costs <address>`):

| Action | L2 gas | Fee at 1.25e12 / gas |
| --- | --- | --- |
| registration (`register*`) | ~0.79M (up to ~1.06M when the census insert folds more nodes) | **~1.0 Fee Juice** |
| ballot (`cast`) | ~0.79M (up to ~1.07M) | **~1.0 Fee Juice** |

The public part dominates (a LeanIMT / LazyIMT insert, ~270k gas per Poseidon hash, up to 16 hashes: ~4.5M gas at the last leaf of a
65,536-voter round, ~5 Fee Juice). The ticket check itself is 67,162 gates in private (`aztec profile gates`; client side, a few seconds of proving) and adds negligible gas. One price spike to
3.8e12 tripled the fee of a ballot once; budget with a margin. A round of 1,000 voters (one registration and one ballot each) costs
~2,000 Fee Juice at today's price.

### The proof on the testnet

Deployed on the Aztec **testnet** (L1 Sepolia, rollup version 679261766), run on 2026-12-15 with `pnpm fpc prove`:

| | |
| --- | --- |
| `CrispFpc` | `0x1bf1c7602fae4741b4013b97e4fd742afdedcff882f8f9b877c143ea08bbe76c`, admin `0x01f236ba…b9e4`, funded with 1000 Fee Juice (bridged from Sepolia through the FeeJuicePortal, claimed with `FeeJuice.claim`) |
| a throwaway `CrispAztec` | `0x04aa4ceee4c9df201a20cb0606b39451eaac8aa1c41d98775f65de0f951852e7` (the "program" is a Sepolia key, so the test can send the ROUND message) |

1. **Sponsored CrispAztec transaction.** `CrispAztec.open_round` (consumes a real L1→L2 ROUND message), sent by a fresh account with no Fee Juice,
   paid by the FPC: tx `0x1a7ebef70197c05866f87cff196797b09b24bf4a1cac631bedd48b5ba48c7e52`, block 114444, fee 2.678 Fee Juice (FPC 1000 → 997.32).
2. **A plain, non-CrispAztec transaction** (an empty call batch) with a valid ticket: tx `0x040863fe5a66f335e5f43c2d90ef33bf4dce557ffcdc2b958bda799605c17443`,
   fee 0.590 Fee Juice, **also sponsored**. This is by design (see the decision above): the FPC cannot see the app call, so it sponsors what a valid
   ticket covers, whatever the call is.
3. **Refused** (nothing is charged to the FPC):
   - a ticket signed by another key: `Assertion failed: invalid ticket`;
   - a ticket made for another account: `Assertion failed: invalid ticket`;
   - an expired ticket: the PXE refuses to build it (`Include-by timestamp must be greater than the anchor block timestamp`);
   - the same ticket a second time, after it was spent: the node rejects it (`Invalid tx: Existing nullifier`);
   - the same plain transaction with **no** valid ticket cannot be built at all, because the fee payer's `sponsor` call fails.

So the FPC sponsors only holders of a fresh operator ticket, and "plain vs CrispAztec" is decided by the ticket issuer, not by the contract.

The first testnet run (v1 of the contract) failed in `sponsor` with `Phase change detected on function with phase check`: a function that calls
`end_setup` needs `#[allow_phase_change]`, which TXE cannot reveal (it never runs the account's setup). v2 (this commit) fixed it.

### The policy delay and emergencies

`policy` is a `DelayedPublicMutable` with the protocol's minimum delay, **one hour**. Consequences on mainnet:

- A policy (signer, caps) takes effect one hour after the transaction that schedules it, and the first policy one hour after deployment.
- **There is no instant on-chain pause.** The emergency stop is off-chain: stop the ticket issuer (unset `FEE_TICKET_KEY`; it answers 503). Tickets already
  issued stay valid until their `expires_at` (30 minutes by default), so the exposure after the stop is at most 30 minutes of the tickets in flight.
  To make the stop permanent, schedule a policy whose signer is a key nobody holds (effective in an hour).
- A compromised signer key: stop the issuer, schedule a new signer with `set_policy`, and keep the old key's tickets in mind: they work until the new
  policy takes effect (one hour) **or** their own expiry, whichever is first, and the issuer's TTL bounds the latter. Keep the TTL short.
- Fee Juice is not withdrawable, so a bad FPC's balance is stranded; fund in steps.

## Mainnet checklist (for the deployers; this repo's tooling never sends to mainnet)

1. Compile and verify `crisp_fpc-CrispFpc.json` is the one this commit builds (`aztec compile`), and note its class id.
2. Choose the operator signing key (secp256k1; held only by the ticket issuer) and an admin account (a multisig account).
3. Deploy with the `policy` of `pnpm fpc deploy` (caps from the node's `txsLimits.gas` and ~50x the current fee; see `policyFromEnv`);
   the deployer pays with its own Fee Juice (`FeeJuicePaymentMethodWithClaim`).
4. Wait one hour for the policy, bridge and claim the Fee Juice onto the FPC, and check `get_policy`.
5. Put `FEE_TICKET_KEY`, `FEE_FPC_ADDRESS`, `FEE_L1_CHAIN_ID=1`, `FEE_ROLLUP_VERSION=2070860440` in the issuer (`app/api/fee-ticket.ts` of
   crisp-signal) and `VITE_FEE_FPC_ADDRESS` in the apps' mainnet configuration.
6. Smoke test with one registration and one ballot from a fresh account before announcing.

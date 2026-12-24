# CRISP Server

This is a Rust-based server implementation for CRISP, which is built on top of the Interfold
Protocol, which handles E3 (Encrypted Execution Environment) rounds and voting processes.

## Features

- Create and manage voting rounds (E3 rounds)
- Secure vote casting using FHE
- Real-time blockchain event handling and processing
- OpenVM program-service integration and verified HTTP callbacks
- CLI for manual interaction

## Prerequisites

- Rust (latest stable version)
- Cargo (Rust's package manager)
- Foundry (for deploying contracts)
- Anvil (for local testnet)

## Setup

1. Install dependencies:

   ```
   cargo build --locked --release
   ```

2. Set up environment variables: Create a `.env` with the following content:

   ```
   PRIVATE_KEY=your_private_key
   HTTP_RPC_URL=your_http_rpc_url
   WS_RPC_URL=your_websocket_rpc_url
   INTERFOLD_ADDRESS=your_interfold_contract_address
   E3_PROGRAM_ADDRESS=your_e3_program_address
   CIPHERNODE_REGISTRY_ADDRESS=your_ciphernode_registry_address
   FEE_TOKEN_ADDRESS=free_token_address
   CHAIN_ID=your_chain_id
   INTERFOLD_SERVER_URL=https://your_crisp_server_url
   CRON_API_KEY=your_cron_api_key
   ```

   `CRON_API_KEY` must be nonempty when you run the cron client or expose `POST /rounds/request`.
   Both paths fail closed when the secret is absent or blank. Do not embed this key in a browser
   bundle. The cron client and SDK round-request method require HTTPS for remote servers and reject
   redirects. Plain HTTP is accepted only for `localhost`, `127.0.0.0/8`, and `[::1]` development
   endpoints.

   In Avail mode, the server schedules the input window after `CRISPProgram.earliestVotingStart()`.
   `VOTING_START_BUFFER_SECONDS` adds mining time before that fixed start. `E3_DURATION` then covers
   the voting interval and the Avail finalization interval; it does not include VRF, ticket
   submission, or DKG.

## Running the Server

1. Start the crisp server:

   ```
   cargo run --bin server
   ```

2. To start the E3 cron job that requests new rounds every 24 hours, run:
   ```
   cargo run --bin cron
   ```

## Using the CLI

To interact with the CRISP system using the CLI:

```
cargo run --bin cli
```

Follow the prompts to initialize new E3 rounds, activate rounds, participate in voting, or decrypt
and publish results.

## API Endpoints

The server exposes several RESTful API endpoints:

- `GET /rounds/current`: Get the current round information
- `POST /rounds/public-key`: Get the public key for a specific round
- `POST /rounds/ciphertext`: Get the ciphertext for a specific round
- `POST /rounds/request`: Request a new E3 round (protected by API key). The server key is the
  requester, so it pays the E3 fee in the Interfold fee token. Before each request the server quotes
  the fee and, if its allowance to Interfold is short, approves exactly the quoted fee. The key
  needs a fee-token balance, but no manual `approve`.
- `POST /state/result`: Get the result for a specific round
- `GET /state/all`: Get results for all rounds
- `POST /state/lite`: Get a lite version of the state for a specific round
- `POST /voting/broadcast`: Broadcast an encrypted vote
- `POST /voting/remote-input`, `GET /voting/remote-input/config`: only with an Aztec `PROGRAM_KIND`; they stage a ciphertext against
  a staging pass and sign an availability attestation. The server needs `STAGING_PASS_VK_PATH` and `BB_BINARY_PATH` (`bb` 6.0.0;
  the Docker image ships both). In that mode `/voting/broadcast` and `/rounds/request` refuse. See `../extensions/aztec/README.md`.
- `POST /voting/remote-input/enroll` `{round_id, slots}`: only with `PROGRAM_KIND=aztec-votes` (404 otherwise; the other
  `/voting/remote-input` routes also serve it, with `STAGING_PASS_VK_PATH` at `staging_pass_votes.vk`). It keeps the slots that
  `isEnrolled`/`weightOf` on the L1 votes program say still need it, sends one `enroll(e3Id, slots)` from `PRIVATE_KEY` and answers
  `{tx_hash, enrolled, skipped: [{slot, reason}]}` with `reason` one of `enrolled`, `no_weight`, `in_flight`. At most 32 slots; 429
  past 6 requests a minute per caller or 60 per round; 503 when L1 cannot be read or the send fails (the voter then calls `enroll`
  from their wallet).
- `GET /availability/coordinates/{e3_id}?from=&limit=`: only with a remote program. Where each input of a round sits on Avail
  (`index`, `ct_hash`, Avail block hash and number, extrinsic index) and, once the post is proven, its ABI-encoded bridge proof; a
  page of 200 (at most 500) from input `from`, `next` when there is more. A page costs 1 unit of the caller's read window plus 1
  for each 10 records asked for. Public data only: a voter or a replacement operator
  can post a missing ciphertext, or rebuild the availability cover, without this database.
- `GET /availability/objects/{content_hash}?e3_id=`: the bytes behind a hash: an output this server holds, and with `e3_id` the
  ciphertext staged for that round, served as soon as the server attested it, not only after the Aztec epoch that holds its input is
  proven. A client uses it to read a slot's head (for a parent) that it did not stage itself. It costs 2 units of the read window.
- `GET /voting/remote-input/config` names a node only if `AZTEC_PUBLIC_NODE_URL` is set; `AZTEC_NODE_URL`, which can carry a paid
  plan's key, is never served.
- `POST /state/add-result` is the program server's callback and is for the tunnel: through the reverse proxy (any request with
  `X-Forwarded-For` or `Forwarded`) it answers 404 unless `CALLBACK_LOOPBACK_ONLY=false`, which a program server that calls back
  through the public URL needs; from the tunnel it is charged to its caller before its body is read. Its failure text is logged as a bounded, escaped excerpt.
- Every route that reads a request body of megabytes charges the caller's window first (`/voting/remote-input`,
  `/voting/broadcast`, `/state/add-result`); bodies are capped at what the route needs (2 MiB plus a pass for the staging routes,
  16 KiB for the read routes). `/chain/read` and `/chain/rpc` give a node error as a fixed message (a revert's reason is kept), and
  `/chain/read` holds a Multicall3 call to the same allowlist as a direct call; an `eth_getLogs` over `/chain/rpc` is charged for
  the upstream windows it opens (as `/chain/logs` is; one unit when the index answers or the range is one window), at most 4 go in a
  batch, and an answer holds at most 20,000 logs.
- `GET /availability/cover/{e3_id}`: only when the program enforces an availability cover (see below; 404 otherwise). The state of
  the round's cover (`tracking`, `awaiting_seal`, `proving`, `ready`, `halted`, `not_required`) and, once the cover and the compute guest's output
  both exist, `output.proof` (the compute proof with the cover appended), `ciphertext_hash` and `ciphertext_commitment`: what
  `publishCiphertextOutput` takes, so anyone can publish the round if this server does not.
- `GET /availability/cover-input/{e3_id}` (JSON) and `GET /availability/cover-input/{e3_id}/input` (the bytes): what the party
  that proves a round's cover proves, public like the posts it comes from. The JSON has the journal and its SHA-256, the `ranges`
  L1 will be given, the `exe_commit` the executable must have, and the size and SHA-256 of the input; the second route is the input
  as the OpenVM worker reads it. 425 with `missing` (the first indices without a bridge proof) while the round is not ready, 409
  when it cannot be covered (`reason`), 404 when this server proves no cover for the round. Building it hashes every leaf: it is
  cached for two minutes and counts 200 against the caller's read window.
- `POST /availability/cover-seal/{e3_id}`: the seal (at most 16 KiB, `application/octet-stream`) of a round's cover, from anyone. The
  server rebuilds the journal of the round as it stands and keeps the seal only if the program's `availReceiptVerifier.verify(seal,
  availImageId, sha256(journal))` accepts it; then the cover is ready and a held output is staged. 200 `{already_ready, staged}`,
  422 for a seal the verifier refuses (a seal for another input, round or guest), 409 when the round's root changed (fetch the
  input again), 425 while the round is not ready, 429 while other seals are being checked, 503 when the node cannot be asked.
- `POST /voting/remote-input/fee-ticket`, `GET /voting/remote-input/fee-ticket/config`: only with `FEE_TICKET_KEY` (503 without it).
  They issue the fee tickets that `CrispFpc` sponsors, against a staging pass tag (cast) or a ZKPassport proof (register). See
  "Fee tickets" below.

## Fee tickets (`CrispFpc`, `PROGRAM_KIND=aztec` only)

An Aztec network without a SponsoredFPC pays for the transactions of a round through `CrispFpc`
(`../extensions/aztec/contracts/crisp_fpc`), which sponsors any transaction that carries a
**ticket**: a single-use voucher, signed by this server, for one account and for exact gas limits. A
ticket is money, so the server gives one only against a credential that CRISP already makes scarce, and
keeps hard budgets. There is no ticket for a caller without a credential and no budget such a caller can
use up.

| Route | |
| --- | --- |
| `POST /voting/remote-input/fee-ticket` | `{"kind":"cast","e3Id":"<decimal>","tag":"0x<32 bytes>","account":"0x<32 bytes>"}` or `{"kind":"register","e3Id":"<decimal>","proof":"0x<capsule>","account":"0x<32 bytes>"}` |
| `GET /voting/remote-input/fee-ticket/config` | `{"fpc":"0x…","chainId":n,"rollupVersion":n}`: what sponsors, for a client to check |

`200` answers `{"ticketId":"<decimal>","expiresAt":"<decimal unix seconds>","maxL2Gas":"<decimal>","maxDaGas":"<decimal>","signature":"0x<64 bytes r‖s, low s>"}`.
The transaction must declare **exactly** `maxL2Gas` and `maxDaGas` as its gas limits (and no teardown): the
contract checks them against the signature. `400` is a request that is not well formed, `403` a refused
credential, `429` a per-credential, per-caller or budget limit, `503` a server without `FEE_TICKET_KEY` or
one whose Aztec node, Interfold or database cannot be read. Every error is `{"error": message}`; the message
names the rule, never the value.

**What a ticket is bound to.** The digest is `sha256(tag ‖ fpc ‖ L1 chain id ‖ rollup version ‖ account ‖
ticket id ‖ expires at ‖ max L2 gas ‖ max DA gas)`, nine 32-byte big-endian words, `tag` the ASCII
`crisp-fpc-ticket-v2` (`crisp_fpc/src/ticket.nr`, `sdk/src/fpc-ticket.ts`; a unit test pins the same vector).
`ticketId` is 31 random bytes and is not kept; `account` is 32 bytes below the BN254 scalar field modulus
and not zero; `expiresAt` is `now + FEE_TICKET_TTL_SECONDS` rounded **down** to a multiple of 600 seconds, so
tickets issued in the same window share an expiry (the contract makes it the transaction's expiry, which is
public). The real lifetime is the TTL less up to ten minutes: the default of 1500 s leaves at least 15 minutes
to prove.

**Gas limits sized to the action.** The limits are those of the action, from how full the round's tree is,
which the server reads from the Aztec node (`CrispAztec`'s `census_count` and `input_count`), and capped at the
fee payer's policy (`CrispFpc`'s `policy`, read through the node and kept for five minutes). The model is
measured on the live testnet (`../extensions/aztec/contracts/crisp_fpc/README.md`, "Sizing"): a registration
costs `787 793 + 271 251·h` L2 gas with `h` the one bits of the census index, a cast `794 684 + 275 580 +
270 834·(h − 1)` with `h` the trailing ones of the input index. The server signs `(850 000 + 276 000·h) × 1.2`
(the fixed part carries 50 000 for the replay set of #68, whose cost is not measured yet), which bounds both, and a registration adds `33 140` L2 gas for each zero bit of its census index below the
tree's depth (the `lean_insert` stores of new nodes). The limit covers the dearest *total* among the next
`FEE_INDEX_SLACK` leaves (default 32, at least 8: the server refuses to start with less), because others add
leaves between the issue and the inclusion and a transaction that finds more than the limit covers runs out of gas
in its public part (it is still paid for, and its ticket is spent). DA gas is `1 200 + 64` per zero bit of the
census index for a registration, `1 200` for a cast. The model for a single index is 0.96 M L2 gas for an empty
input tree, 1.6 M for an empty census and 6.26 M at the last leaf of a 65 536-voter round, but a ticket covers the
whole window, so **with the default slack no ticket is below about 2.6 M L2 gas (a cast) or 3.05 M (a
registration)**: budget with those, not with the empty-tree figures. A test pins the model at census indices 32 767, 32 768, 32 769,
32 771 and 65 535 and at the extremes of a cast.

**The counts are checked twice.** The index a ticket is sized by is the larger of two counts: the node's
(`census_count` / `input_count` read at their storage slots) and the server's own (the census from the
`MEMBER_REGISTERED` logs, read with their unproven tail, and the inputs the ingest has paired, which follow the
proven blocks). The slots belong to the deployed contract version and can move with a new one, in which case a
slot reads too little and tickets would be sized too small, so: a request is refused with a 503, and an
`ALERT fee tickets: round <id>` line is logged (the round only, no credential), when the two disagree by more than
the slack: the census either way, the inputs when the index is *ahead* of the node (the index may lag a whole
epoch behind it, which is not a disagreement). At startup the server also compares them on a known round, and a
tree counts as *verifying* its slot only with more than `FEE_INDEX_SLACK` leaves on both sides: a slot that reads
0, or the wrong thing, would pass a smaller count within the tolerance. The two trees (the census and the inputs)
are verified **separately**, each by the counts of its own slot, and both are always compared: a disagreement in
either is a failure whatever the other says. So **name a round with more than `FEE_INDEX_SLACK` leaves in both
trees for `FEE_SELFCHECK_E3_ID`**: the start is refused if the round cannot be read, if neither tree has enough
leaves to verify anything, or if the counts disagree; if only one tree is large enough the server starts and logs
which tree was verified and which could not be (`the count slot of the inputs could not be verified`). Without it a
background check takes the newest stored rounds and verifies each tree on the first round that has enough leaves
in it (the census and the inputs may be verified by different rounds), logging each tree it verified and, if it
ends (after twenty minutes) with one unverified, which; it logs an `ALERT` and
suspends the issuance until the server is restarted on a *disagreement* only, and only when **two passes in a row** (thirty seconds apart) see one: the census index is read through a short cache and the chain moves, so a burst can show in one pass and not the next. A pass without a disagreement that compared something resets the count; a pass that could only not read neither counts nor resets, so disagreement, unread, disagreement is two in a row. (The per-ticket check is unchanged: a ticket whose round disagrees is a 503 at once.) Also: a read that fails (the node, the
index) is retried and suspends nothing, and a census that was never read is unread, not empty. Set the slots right
(`FEE_CENSUS_COUNT_SLOT`, `FEE_INPUT_COUNT_SLOT`) after every redeploy of `CrispAztec`.

**`kind: cast`** (a vote, a re-vote or a mask). The `tag` is the one-time tag of a staging pass this
server accepted for the round (`POST /voting/remote-input`: the proof verified and the tag was taken). A
pass proves, without revealing the slot, that its sender holds the key of some registered slot, and a slot key
has `STAGING_MAX_REQUESTS_PER_SLOT` passes a round, so a tag is a credential that costs a registration. A tag
gets **one ticket**, and another only when the last one has **expired** (see below), was **not used** (its nullifier, which the
ledger keeps, is not in the node's nullifier tree) and the input it staged is **not committed**
(`FEE_REISSUES_PER_PASS`, default 2, at most). "Committed" is what the server's ingest has read:
it follows the proven blocks of the node, so it lags a cast by an epoch. The round must still take inputs, and
a round that accepts mock documents gets cast tickets only with `FEE_ALLOW_MOCK_DOCUMENTS=true` and never on
Ethereum mainnet (the census of such a round is free, so its passes prove nothing about a person).

"Expired" is judged by the chain's clock as well as the server's. A ticket is spendable until a block is stamped
past its `expires_at`, and a block's timestamp is not the wall clock: it can be behind it, and the sequencer stamps
it, so it can be ahead of it too. The server therefore asks the node for its newest block's timestamp
(`node_getBlock`) and judges the expiry by `min(server now, that timestamp)`: a ticket has lapsed, and the absence
of its nullifier is conclusive, only once that minimum is **strictly past** `expires_at`. A block stamped ahead of
the wall clock cannot make a ticket lapse early (the server's own clock holds it), and a chain that is behind it
delays the lapse until the chain catches up; until then the answer is 429 "still valid". A re-issue therefore
needs a node that serves `node_getBlock`.

**`kind: register`** (`PROGRAM_KIND=aztec` with `FEE_ZKPASSPORT_DOMAIN`). The `proof` is the capsule the
registration transaction will load: the fields `vk(115) ‖ proof(458) ‖ public inputs(K + 6) ‖
circuit version`, each as 32 big-endian bytes, `0x` hex (about 38 KiB; `sdk/src/zkpassport.ts`
`assembleProofCapsule`). The server repeats what `CrispAztec.register*` checks, in this order, cheapest
first, and refuses the first failure with a 403 (a malformed capsule is a 400):

1. the capsule's shape: field count, every value below the field modulus, and as many parameter
   commitments as the round's rules need (the bind, plus one for an age rule, plus one for a
   nationality rule);
2. the **domain** is `FEE_ZKPASSPORT_DOMAIN`'s and the **scope** is the round's
   (`sha256("crisp-aztec:<L1 chain id>:<lowercase program address>:<e3Id>") >> 8`, what
   `CRISPAztecProgram.scopeHashOf` gives);
3. the **nullifier type** is that of a real document with a non-salted identifier (`0`), and the
   identifier is not zero. A mock document (`2`) passes only if the round was opened with
   `allowMockDocuments` **and** `FEE_ALLOW_MOCK_DOCUMENTS=true`; the latter is refused at startup when
   `FEE_L1_CHAIN_ID=1`. Salted and hidden identifiers pass never, as the contract also refuses them;
4. the **verification method** is the eMRTD chip (`100`);
5. the proof is **fresh**: dated no more than an hour ahead, and younger than
   `FEE_ZKPASSPORT_VALIDITY_SECONDS` (default 7 days, the contract's maximum: set the deployment's);
6. the parameter commitments, recomputed with Aztec's Poseidon2, are the **bind** to this `account` and
   to the rollup version (`FEE_ROLLUP_VERSION`, the chain id of the bind), the round's **age** rule and
   the round's **nationality** commitment, each matched once;
7. the **verification key** is the registry's: the Poseidon2 hash of the capsule's 115 key fields is
   looked up in ZKPassport's registry on Aztec, with the circuits release enabled and the key
   accepted, and the registry not paused. This is what makes the proof mean something: the key is
   the caller's own, and anyone can build a circuit that accepts what it likes;
8. the **certificate root** and the **circuit root** the proof names are valid in the registry at the
   proof's date, by the registry's own rule (`latest`, `latest and previous`, `valid at timestamp`
   or `valid within window`, and not revoked). Without this, anyone can prove a made-up passport
   against a tree of their own;
9. the **proof verifies**: `bb verify -t noir-recursive` with the key of the capsule (bb 6.0.0, the
   same `BB_BINARY_PATH` as the staging passes). `FEE_VERIFY_SLOTS` (default 4) run at once, and one
   caller bucket holds at most half of them, so a single address range cannot keep the others out; a
   proof that waits more than two seconds for a slot is a 429.

The registry is read through `AZTEC_NODE_URL` (`node_getPublicStorageAt`) from the newest block: its
values are `DelayedPublicMutable`s, read as the contract reads them (`pre` before the change's timestamp,
`post` from it), and cached for a minute (at most 1 024 values: a caller naming roots that do not exist cannot
grow it). A document gets **one ticket** a round, and one more once it expired (`FEE_REISSUES_PER_IDENTIFIER`, default 1),
and not when its uniqueness nullifier (`Poseidon2(UNIQUENESS_NULLIFIER_DOMAIN, identifier)` silo'd by `CrispAztec`)
is already on chain: the document registered, the contract would refuse it and the ticket would pay for nothing.
Only that nullifier decides, not whether the first ticket was spent: a registration that was included and reverted
(it ran out of gas in its public part) spent its ticket without registering, and the document must get its second. The ticket is counted under the document's scoped nullifier, which is its
identifier for this round and reveals nothing across rounds. The cap is the document's, not the account's: a throwaway account does not renew it.

*What this does not verify.* The contract's minimum circuits release (`zkpassport_version`; the
registry's enabled releases decide which keys exist); whether the document's nullifier is already
registered in `CrispAztec` (the first ticket of a document that registered elsewhere is issued, and its
transaction fails at the nullifier; the nullifier is checked only when a *second* ticket is asked for, where it
refuses it); the OPRF key, which only salted identifiers
carry; and the contract's own domain and validity period, which are configuration here
(`FEE_ZKPASSPORT_DOMAIN`, `FEE_ZKPASSPORT_VALIDITY_SECONDS`) and must equal the deployment's. The registry is
read from the newest block while the contract reads it from the transaction's anchor block, so a change
scheduled between the two (the registry delays its changes by a day) can make them disagree for a moment.
**Residual risk:** one real document buys one ticket a round (two if the first lapses), so a person with
many documents (or a market for proofs of real documents) is paid for a few transactions each, bounded by the
round budget; mock documents, where a round allows them, are free to mint and bound only by the budgets,
which is why they are testnet only.

**Budgets.** What a ticket costs is **computed**: `maxL2Gas × max_fee_per_l2_gas + maxDaGas ×
max_fee_per_da_gas` of the limits it signs, with the fee caps of the fee payer's policy (read through the node),
or `FEE_MAX_FEE_PER_L2_GAS` / `FEE_MAX_FEE_PER_DA_GAS` (wei per unit of gas) when set, so that an operator
can count at the prices it expects rather than at the cap. `FEE_ROUND_BUDGET_FJ` caps the Fee Juice of one
round's tickets and `FEE_DAILY_BUDGET_FJ` those of one UTC day across rounds, each a decimal number of whole
Fee Juice (`300`, `12.5`) and both required; at the limit the route answers 429. The server **refuses to
start** if either cannot cover one ticket at the policy's ceiling. A share of each round's budget,
`FEE_RESERVED_SHARE_PERCENT` (default 30), is kept for **registrations alone**: every cast stops at the rest. It
is not for first ballots, because a mask looks like one (the slot is public, the sender is not), so a mask could
claim it; what the reserve protects is the people who still have to join. The budget is the operator's cap on what the FPC can lose to
this issuer. Size it from the round, in Fee Juice: roughly `registrations × the cost of a registration + voters
× the cost of a cast`, plus margin for masks and re-issues, at most; a ticket counts what it *can* cost, not what
the transaction does cost, so the real spend is lower. The counters live in the server database (`fee-ticket-*`
trees) and survive restarts. For a credential the ledger keeps how many tickets it has had, when the last
expires and **the nullifier that last ticket spends** (Poseidon2 of the ticket id, silo'd by the fee payer): a
hash of the id, which is all that is needed to ask the chain whether it was used, and not the id itself. The
issuer can therefore see, for a pass tag or a document, whether and when its ticket was spent. The staging
request already tells it the slot and the ciphertext hash, and the registration proof the document's
identifier, so it learns no new pair from this, but it is one more thing in the database: protect it like the
staging tags. A spent budget is logged at `warn` once per round and day (`Fee ticket budget
spent`): alert on it. The counters of a round are dropped with its staging tags, and day counters after 30 days.

**Single instance.** The staging tags, the ticket counters and the budgets are sled trees in one process's
database. Run **one** instance per database. Two instances behind one name would each have the whole budget
(they would hand out twice what is configured), and a pass tag taken by one is unknown to the other. Scale by
making the budgets of each instance a share of the total, with each instance serving its own rounds, not by
adding instances to a round.

**Privacy.** The server logs no account, no caller address, no ticket id, no tag and no proof for these
routes. The access log holds only the route template (`access_log.rs`), the handlers log nothing per
request (only failures of the server itself and the spent budgets, without the request), and the ledger stores
counts under a credential and, for the credential's last ticket, the siloed **nullifier** that ticket spends (a
hash of its id; the ledger never holds an id, an account or an address). The nullifier is what lets the issuer ask
the chain whether a ticket was used before it issues another, and it means the issuer *can* find the transaction
that used a given tag's or document's last ticket; it cannot link it to an address or an account, which it does not
keep. A test (`access_log_lines_hold_the_route_and_not_the_caller_or_the_path`)
asserts that no line of any log holds the account, tag, ticket id or caller of a request served through the
real routes. Callers are held in memory only, as a rate-limit bucket (an IPv4 address, or the /64 of an IPv6
one) for a minute (30 requests a minute, a registration counts three) and in the queue for a verification slot.
The client should send the **account of the transaction only** and use a fresh throwaway account for each
sponsored transaction (the apps do).

**Trust assumption.** A ticket request and a staging request are two requests to the same server, and the
credential of the first (a pass tag, a ZKPassport proof) comes from the same person as the second. The
operator of the server, or anyone who controls its reverse proxy or can read its network traffic, can join
the **IP addresses** of a registration-ticket request and a staging request in the same round and so tell
ballots cast from a voter's own slot from masks, which CRISP otherwise keeps indistinguishable (a voter who
registered from an address and then stages from it is the slot's owner). The server uses addresses only for
the in-memory rate-limit buckets and the verification queue, never persists or logs them; it cannot prove
that a proxy in front of it does the same. Where this matters, serve the routes from a proxy that does not
log, or have voters reach them through an **Oblivious HTTP relay** (RFC 9458), which hides the address from the
server and the request from the relay; that is the mitigation to move to, and the routes take plain JSON
bodies that fit it.

**Configuration.** The issuer is off, and the routes answer 503, unless `FEE_TICKET_KEY` is set. The server **refuses to start** with `FEE_TICKET_KEY` and `PROGRAM_KIND=aztec-votes`: `CrispAztecVotes` keeps its counts in one packed map entry, which the sizing here does not read, and it registers without a proof.

| Variable | |
| --- | --- |
| `FEE_TICKET_KEY` | secp256k1 secret of the ticket signer: its public key is the signer in the `CrispFpc` policy. Must not be `PRIVATE_KEY`, the attestation key. A hot key: it can sign tickets, which the budgets bound; keep the FPC admin key elsewhere |
| `FEE_FPC_ADDRESS` | the `CrispFpc`, a 32-byte Aztec address |
| `FEE_L1_CHAIN_ID`, `FEE_ROLLUP_VERSION` | the L1 chain the network settles on and its rollup version (`node.getChainId()`, `node.getVersion()`): 11155111 and 679261766 on the Aztec testnet. A mismatch makes every ticket invalid |
| `FEE_ROUND_BUDGET_FJ`, `FEE_DAILY_BUDGET_FJ` | the hard budgets, in whole Fee Juice (`300`, `12.5`). Required; each must cover one ticket at the policy's ceiling |
| `FEE_RESERVED_SHARE_PERCENT` | the part of a round budget kept for registrations alone, default `30` (1 to 90) |
| `FEE_MAX_FEE_PER_L2_GAS`, `FEE_MAX_FEE_PER_DA_GAS` | wei per unit of gas to count a ticket at; default: the fee payer's policy's caps |
| `FEE_REISSUES_PER_PASS` | tickets a pass tag may have after its first, default `2` |
| `FEE_REISSUES_PER_IDENTIFIER` | tickets a document may have after its first, default `1` |
| `FEE_CENSUS_COUNT_SLOT`, `FEE_INPUT_COUNT_SLOT` | the storage slots of `CrispAztec`'s `census_count` and `input_count`, which the issuer reads to size a ticket. They follow the layout of the **deployed** version (`STORAGE_LAYOUT_CrispAztec` in its compiled artifact, `contracts/target/crisp_aztec-CrispAztec.json`); defaults `22` and `26`, those of the contract as it stands. A deployment from an older version has others (the Aztec testnet one of December: `21` and `25`): check them against a round with leaves before issuing |
| `FEE_INDEX_SLACK` | leaves a tree may gain between a ticket's issue and its use, which its gas limits cover, default `32`, at least `8`. Larger is safer for a busy round and dearer; it is also the tolerance when the node's count and the server's index are compared |
| `FEE_SELFCHECK_E3_ID` | a round (decimal) with leaves in its trees to check the count slots against at startup; the start is refused if they disagree. Optional, see above |
| `FEE_VERIFY_SLOTS` | registration proofs verified at once, default `4` (a bucket holds at most half) |
| `FEE_TICKET_TTL_SECONDS` | default `1500`; between 900 and 21600 |
| `FEE_ZKPASSPORT_DOMAIN` | the deployment's ZKPassport domain: a hostname (`example.com`) or the `0x` hash `CrispAztec` holds. Without it, no registration tickets. `PROGRAM_KIND=aztec` only |
| `FEE_ZKPASSPORT_REGISTRY` | ZKPassport's registry on Aztec; defaults to the testnet's and mainnet's. Required elsewhere |
| `FEE_ZKPASSPORT_VALIDITY_SECONDS` | the contract's `zkpassport_validity_period`, default `604800` |
| `FEE_ALLOW_MOCK_DOCUMENTS` | default `false`; refused at startup with `FEE_L1_CHAIN_ID=1`. Mock documents and cast tickets on rounds that accept them, testnet only |

`AZTEC_NODE_URL`, `AZTEC_CONTRACT_ADDRESS`, `BB_BINARY_PATH` and `BB_CRS_PATH` are those of the staging passes.
Tests: `cargo test -p crisp fee_ticket`; the checks that need `bb` 6.0.0 or the Aztec testnet are `#[ignore]`d
(`cargo test -p crisp -- --ignored bb_verifies_the_fixture`, and `AZTEC_NODE_URL=… FEE_FPC_ADDRESS=…
AZTEC_CONTRACT_ADDRESS=… cargo test -p crisp -- --ignored registry_reads_the_testnet chain_reads_the_testnet`).

## Handing a round to the program server

When a remote round's root has arrived and every input is posted, the server sends the program server (`program-runner openvm`) the
whole round in one `POST /run_compute`. The body is written an input at a time (the server holds the inputs, not a second copy as
JSON) with its `Content-Length` known, but the prover reads all of it, and refuses a body over `OPENVM_MAX_REQUEST_BYTES`
(128 MiB when unset: 182 secure-8192 inputs, found by an audit, nothing in this repository set it before).

| | per input | 1,000 inputs | 3,000 inputs | 4,000 inputs |
| --- | --- | --- | --- | --- |
| JSON body (secure-8192, ciphertext 368,666 B) | 737,457 B | 0.69 GiB | 2.06 GiB | 2.75 GiB |

For rounds of up to 4,000 inputs set, **on the prover (the program-runner's environment)**:

```
OPENVM_MAX_REQUEST_BYTES=3221225472     # 3 GiB; the body of 4,000 inputs is 2.75 GiB
OPENVM_BODY_TIMEOUT_SECS=1800           # the default is 120 s, which 3,000 inputs need 147 Mbit/s to meet through the tunnel
```

and **on this server**, the same two numbers, so a round that does not fit is refused here, with an alert, and not after the vote:

```
PROGRAM_SERVER_MAX_REQUEST_BYTES=3221225472
PROGRAM_SERVER_TIMEOUT_SECONDS=1800
```

The prover host needs memory for the body and its parse (about twice the body). A request over `PROGRAM_SERVER_MAX_REQUEST_BYTES`
raises `compute_request_too_large` (page) every 15 minutes and is retried every minute until the limits are raised. A computation
that has been submitted for `COMPUTE_RETRY_SECONDS` (30 h, above the prover's `OPENVM_PROVE_TIMEOUT_SECS` of 24 h, so a
proof within its budget is never proved twice) with no output from the program server is submitted again (`compute_retried`); a
program server that answers 429 to that (its one proof slot is taken) is taken to be still computing: the round keeps its
status and is asked about again in 30 minutes, not after the whole interval. An output already held, or a round found too large a moment ago, is not read and built again. Not done: a cap on the number of leaves a round takes (it needs the size a rehearsal has actually computed),
and the prover fetching inputs by hash instead of one body.

## Alerts

Alerts a monitor can act on are written to the journal as one line, `CRISP_ALERT ` and a JSON object
`{"severity":"warning|critical|page","code":...,"e3_id":...,"message":...}` (the message is JSON-escaped, so what it quotes cannot
start a line of its own). Codes: `cover_waits_for_seal` and `cover_output_not_staged` (the output is not staged and the compute
deadline is near; `page` when late), `cover_halted` (the cover cannot be built now), `cover_prove_failed`, `cover_ranges` (the
VectorX range count of a round; severity by level), `compute_retried`, `compute_request_too_large`, `compute_failed_callback`
(the unauthenticated callback says the proof failed), `posting_gate_late` (inputs not on Avail and the deadline near),
`input_accepted_without_bytes`, `avail_post_capped`, `fee_budget_spent`, `fee_count_slots_disagree`, `fee_tickets_suspended`.
The line is `[timestamp] [file:line] - CRISP_ALERT {...}`: search for the marker, and read `code`, `severity` and `e3_id` only
(`message` can quote text of a worker or a caller; keys may be added). The lines written before stay.

Large values (a staged ciphertext, the ingest's copy of an input, a held output) are files that sled does not sync. The server syncs
the files written since its last sync after each of those writes, one scan at a time. A staged ciphertext and a held output sync
outside the storage locks (a staged one is checked to be still there before it is attested); the ingest's copy syncs under the
store's write lock, once for each input the ingest stores. sled does not say which file it wrote, so a scan costs the size of
`blobs/`.

## Availability cover (programs that enforce Avail availability on L1)

A remote program whose `availImageId()` is not zero accepts a compute proof only with a second proof appended: the availability
guest ("guest B", `crates/avail-cover`) proves that every one of the round's `n` leaves has its ciphertext hash under a VectorX
data-root commitment. The server builds that guest's input from the durable posts and bridge proofs, predicts the guest's journal
with the same crate, proves it with the OpenVM worker, and publishes `A || B`:

- A round is **Tracking** from the moment L1 holds its root, until every leaf has a bridge proof. The compute guest's output
  (`/state/add-result`) is checked by the program and kept durably (`avail-cover-pending-output`, answer 202) until the cover is
  **Ready** (`avail-cover`), then staged. A leaf that was never posted or proven keeps the round from publishing; there is no
  fallback, and `AVAIL_GATE_RELEASE_AT_DEADLINE=true` is refused at startup for such a program.
- Proving needs about 37 GB, so by default nothing is proved on the server host: the cover waits (**AwaitingSeal**) until whoever has
  the memory and the keys, typically the prover machine that proves the compute guest, proves `cover-input` and submits the seal
  (`scripts/prove-cover.sh`; what that operator installs is in `../extensions/aztec/README.md`). A seal is stored only after the
  program's receipt verifier accepts it for the journal of the round as it stands, so a bad or stale seal cannot become the cover. A round with a re-post still awaiting its bridge proof stays in Tracking (its ranges, and so its journal, can still change), and a ready cover is never replaced. A
  held output that waits for a seal is logged hourly and, inside 48 hours of the compute deadline, alerted. `COVER_PROVER_BIN` and
  `COVER_PROVER_CONFIG` make this host prove it itself instead (one proof at a time; a failed proof is retried with a backoff and
  alerts); the seal of such a worker is checked the same way. The start needs `COVER_EXE_COMMIT` (see `.env.example`), and the
  worker configuration, if any, and the program's receipt verifier must carry the commitment this release pins.
- A cover is refused (state **Halted**, a `FATAL` log, retried every ten minutes; also while a round waits for a seal, which is
  checked again every ten minutes and before it starts waiting) when the inputs are not a tree of the L1 root,
  VectorX does not hold a proof's commitment, or the round names more than 1,024 VectorX ranges, which L1 does not accept. The
  range count warns at 50%, turns critical at 80% and pages at 100% of that cap (`AVAIL_RANGE_ALERT_PERCENT`). With
  `AVAIL_CONSOLIDATE_RANGES=true` the server then re-posts the leaves of the sparsest ranges in one burst (each re-post pays an
  Avail fee again) and uses, per leaf, the inclusion that keeps the distinct ranges fewest.
- An output that is not staged yet is alerted against the compute deadline: a warning inside 48 hours, an error once the time left
  no longer covers `AVAIL_PROOF_LEAD_SECONDS` and `AVAIL_GATE_COMPUTE_MARGIN_SECONDS`.
- Guest B's proving key material is large (about 14 GB of setup) and a CUDA proof needs about 25 GB of GPU memory; production proving
  times are not measured. Tests use a stub worker, so they do not show that the real guest accepts these inputs.

## Sharing aggregate ciphertexts between servers (mock data availability)

With `DATA_AVAILABILITY_MODE=mock`, ciphernodes with `mode: mock_http` read every E3 output from one
CRISP server's `/availability` route. A server whose program that route's server does not run must
get its output there too:

- The receiving server sets `EXTERNAL_OUTPUTS_MAX_BYTES` (at least one object, 1 MiB). It then accepts
  `PUT /availability/objects/<0x keccak256>?e3_id=<decimal id>` with the raw bytes as the body, and stores them only if Interfold
  holds that hash as the output of an E3 in `CiphertextReady`, before its decryption deadline. It answers 200 when it stored the
  object or already holds it.
- The sending server (any `PROGRAM_KIND`, including `aztec` and `aztec-votes`) sets `EXTERNAL_OUTPUT_UPLOAD_URL` to the receiver's
  route, for example `https://private-crisp.theinterfold.com/availability`. The URL must be http(s) and the mode `mock`, or the
  server does not start. Once Interfold references the output of a round, the server sends the exact bytes to
  `{url}/objects/0x<keccak256>?e3_id=<id>`.

The upload is a durable obligation of the output job: every published output without a finished upload is sent again after a
restart. A transient failure (a connection error, a 5xx, 408, 409, 425 or 429) retries after 30 s, doubling to at most 10 min,
until the E3's decryption deadline passes, which the server reads from Interfold as the receiver does. A final refusal (any other
status, including a redirect, which is never followed) is logged as an error and not retried. An unset variable uploads nothing.
The result of each upload is kept in the `data-availability-output-uploads` tree of the server database.

## Upgrading across an input-format change

`InputPublished` and the durable round record both carry per-input fields, and both have changed. A
deployment that adds one cannot be rolled forward over a round that is already taking inputs:

- the event's topic hash changes with its signature, so the indexer no longer matches the logs an
  already-deployed `CRISPProgram` emits;
- the new per-input vectors default to empty when an existing round is loaded, and the Secure
  Process needs one entry per ciphertext.

`CrispE3Repository::get_input_snapshot` refuses such a round rather than computing over it, with an
error naming the field and the count. The refusal is the guard, not the fix.

**Procedure.** Deploy a new `CRISPProgram`, point `E3_PROGRAM_ADDRESS` at it, and let existing
rounds finish against the old deployment before retiring its indexer. Rounds do not migrate: an
in-flight one has inputs whose leaves were built under the old layout, so its root can only be
reproduced by the code that built it.

## Architecture

The project is structured into several modules:

- `cli`: Command-line interface for interacting with the system
- `server`: Main server implementation
- `blockchain`: Handlers for blockchain events and interactions
- `models`: Data structures used throughout the application
- `routes`: API endpoint implementations
- `database`: Database operations for storing and retrieving E3 round data

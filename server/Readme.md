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
- `POST /voting/remote-input`, `GET /voting/remote-input/config`: only with `PROGRAM_KIND=aztec`; they stage a ciphertext against
  a staging pass and sign an availability attestation. The server needs `STAGING_PASS_VK_PATH` and `BB_BINARY_PATH` (`bb` 6.0.0;
  the Docker image ships both). In that mode `/voting/broadcast` and `/rounds/request` refuse. See `../extensions/aztec/README.md`.
- `POST /voting/remote-input/enroll` `{round_id, slots}`: only with `PROGRAM_KIND=aztec-votes` (404 otherwise; the other
  `/voting/remote-input` routes also serve it, with `STAGING_PASS_VK_PATH` at `staging_pass_votes.vk`). It keeps the slots that
  `isEnrolled`/`weightOf` on the L1 votes program say still need it, sends one `enroll(e3Id, slots)` from `PRIVATE_KEY` and answers
  `{tx_hash, enrolled, skipped: [{slot, reason}]}` with `reason` one of `enrolled`, `no_weight`, `in_flight`. At most 32 slots; 429
  past 6 requests a minute per caller or 60 per round; 503 when L1 cannot be read or the send fails (the voter then calls `enroll`
  from their wallet).
- `POST /voting/remote-input/fee-ticket`, `GET /voting/remote-input/fee-ticket/config`: only with `FEE_TICKET_KEY` (503 without it).
  They issue the fee tickets that `CrispFpc` sponsors, against a staging pass tag (cast) or a ZKPassport proof (register). See
  "Fee tickets" below.

## Fee tickets (`CrispFpc`, `PROGRAM_KIND=aztec` or `aztec-votes`)

An Aztec network without a SponsoredFPC pays for the transactions of a round through `CrispFpc`
(`../extensions/aztec/contracts/crisp_fpc`), which sponsors any transaction that carries a
**ticket**: a single-use voucher, signed by this server, for one account. A ticket is money, so the
server gives one only against a credential that CRISP already makes scarce, and keeps hard budgets.
There is no ticket for a caller without a credential and no budget such a caller can use up.

| Route | |
| --- | --- |
| `POST /voting/remote-input/fee-ticket` | `{"kind":"cast","e3Id":"<decimal>","tag":"0x<32 bytes>","account":"0x<32 bytes>"}` or `{"kind":"register","e3Id":"<decimal>","proof":"0x<capsule>","account":"0x<32 bytes>"}` |
| `GET /voting/remote-input/fee-ticket/config` | `{"fpc":"0x…","chainId":n,"rollupVersion":n}`: what sponsors, for a client to check |

`200` answers `{"ticketId":"<decimal>","expiresAt":"<decimal unix seconds>","signature":"0x<64 bytes r‖s, low s>"}`.
`400` is a request that is not well formed, `403` a refused credential, `429` a per-credential,
per-caller or budget limit, `503` a server without `FEE_TICKET_KEY` or one whose Aztec node, Interfold
or database cannot be read. Every error is `{"error": message}`; the message names the rule, never the
value.

**What a ticket is bound to.** The digest is `sha256(tag ‖ fpc ‖ L1 chain id ‖ rollup version ‖ account ‖
ticket id ‖ expires at)`, seven 32-byte big-endian words, as in `crisp_fpc/src/ticket.nr` and
`sdk/src/fpc-ticket.ts` (a unit test pins the same vector). `ticketId` is 31 random bytes;
`account` must be 32 bytes below the BN254 scalar field modulus and not zero; `expiresAt` is `now +
FEE_TICKET_TTL_SECONDS` rounded **down** to a multiple of 600 seconds, so tickets issued in the same
window share an expiry (the contract makes it the transaction's expiry, which is public). The real
lifetime is the TTL less up to ten minutes: the default of 1500 s leaves at least 15 minutes to prove.

**`kind: cast`** (a vote, a re-vote or a mask). The `tag` is the one-time tag of a staging pass this
server accepted for the round (`POST /voting/remote-input`: the proof verified and the tag was taken).
A pass proves, without revealing the slot, that its sender holds the key of some registered slot, and
a slot key has `STAGING_MAX_REQUESTS_PER_SLOT` passes a round, so a tag is a credential that costs a
registration. A tag gets `FEE_TICKETS_PER_PASS` tickets (default 3: one for the cast and a few for
retries). The round must still take inputs.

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
   same `BB_BINARY_PATH` as the staging passes). At most two run at once; one that waits more than
   two seconds for a slot is a 429.

The registry is read through `AZTEC_NODE_URL` (`node_getPublicStorageAt`) from the newest block: its
values are `DelayedPublicMutable`s, read as the contract reads them (`pre` before the change's timestamp,
`post` from it), and cached for a minute. A document gets `FEE_TICKETS_PER_IDENTIFIER` tickets (default 2)
per round, counted under its scoped nullifier, which is the document's identifier for this round and
reveals nothing across rounds. The cap is the document's, not the account's: a throwaway account does
not renew it.

*What this does not verify.* The contract's minimum circuits release (`zkpassport_version`; the
registry's enabled releases decide which keys exist); whether the document's nullifier is already
registered in `CrispAztec` (a document that registered gets its tickets, and its transaction fails at
the nullifier, which the per-identifier cap bounds); the OPRF key, which only salted identifiers
carry; and the contract's own domain and validity period, which are configuration here
(`FEE_ZKPASSPORT_DOMAIN`, `FEE_ZKPASSPORT_VALIDITY_SECONDS`) and must equal the deployment's. The registry is read from the newest block while
the contract reads it from the transaction's anchor block, so a change scheduled between the two (the
registry delays its changes by a day) can make them disagree for a moment. **Residual risk:** one real
document buys two tickets a round, so a person with many documents (or a market for proofs of real
documents) is paid for a few transactions each, bounded by the round budget; mock documents, where a
round allows them, are free to mint and bound only by the budgets, which is why they are testnet only.

**Budgets.** `FEE_TICKET_COST_FJ` (default 3) budget units are counted per ticket: the Fee Juice a
sponsored transaction may cost, rounded up. `FEE_ROUND_BUDGET_FJ` caps the units of one round and
`FEE_DAILY_BUDGET_FJ` those of one UTC day across rounds; both are required and hard: at the limit the
route answers 429. The budget is the operator's cap on what the FPC can lose to this issuer. Size it
from the round: `registrations × FEE_TICKETS_PER_IDENTIFIER + passes × FEE_TICKETS_PER_PASS`, times the
cost, at most (a staged pass is rarely cast three times). The counters live in the server database
(`fee-ticket-*` trees) and survive restarts. A spent budget is logged at `warn` once per refusal
(`Fee ticket budget spent`): alert on it. The counters of a round are dropped with its staging tags,
and day counters after 30 days.

**Privacy.** The server logs no account, no caller address, no ticket id, no tag and no proof for these
routes. The access log holds only the route template (`access_log.rs`), the handlers log nothing per
request (only failures of the server itself and the spent budgets, without the request), and the
ledger stores counts under a credential, never a ticket id, so the issuer cannot compute the
nullifiers its tickets spend and find the transactions it sponsored. The caller's address is held in
memory for the rate window (30 requests a minute, a registration counts three) and nowhere else. A test
(`access_log_lines_hold_the_route_and_not_the_caller_or_the_path`) asserts that no line of any log holds
the account, tag, ticket id or caller of a request served through the real routes. The credential does
reach the server: a pass tag is not an account, and a document identifier is scoped to the round, but the
client should still send the **account of the transaction only** and use a fresh throwaway account
for each sponsored transaction (the apps do).

**Configuration.** The issuer is off, and the routes answer 503, unless `FEE_TICKET_KEY` is set.

| Variable | |
| --- | --- |
| `FEE_TICKET_KEY` | secp256k1 secret of the ticket signer: its public key is the signer in the `CrispFpc` policy. Must not be `PRIVATE_KEY`, the attestation key. A hot key: it can sign tickets, which the budgets bound; keep the FPC admin key elsewhere |
| `FEE_FPC_ADDRESS` | the `CrispFpc`, a 32-byte Aztec address |
| `FEE_L1_CHAIN_ID`, `FEE_ROLLUP_VERSION` | the L1 chain the network settles on and its rollup version (`node.getChainId()`, `node.getVersion()`): 11155111 and 679261766 on the Aztec testnet. A mismatch makes every ticket invalid |
| `FEE_ROUND_BUDGET_FJ`, `FEE_DAILY_BUDGET_FJ` | the hard budgets, in units of `FEE_TICKET_COST_FJ`. Required |
| `FEE_TICKET_COST_FJ` | units per ticket, default `3` |
| `FEE_TICKET_TTL_SECONDS` | default `1500`; between 900 and 21600 |
| `FEE_TICKETS_PER_PASS` | default `3` |
| `FEE_TICKETS_PER_IDENTIFIER` | default `2` |
| `FEE_ZKPASSPORT_DOMAIN` | the deployment's ZKPassport domain: a hostname (`example.com`) or the `0x` hash `CrispAztec` holds. Without it, no registration tickets. `PROGRAM_KIND=aztec` only |
| `FEE_ZKPASSPORT_REGISTRY` | ZKPassport's registry on Aztec; defaults to the testnet's and mainnet's. Required elsewhere |
| `FEE_ZKPASSPORT_VALIDITY_SECONDS` | the contract's `zkpassport_validity_period`, default `604800` |
| `FEE_ALLOW_MOCK_DOCUMENTS` | default `false`; refused at startup with `FEE_L1_CHAIN_ID=1` |

`AZTEC_NODE_URL`, `BB_BINARY_PATH` and `BB_CRS_PATH` are those of the staging passes. Tests:
`cargo test -p crisp fee_ticket`; the checks that need `bb` 6.0.0 or the Aztec testnet are `#[ignore]`d
(`cargo test -p crisp -- --ignored bb_verifies_the_fixture`, and `AZTEC_NODE_URL=… cargo test -p crisp --
--ignored registry_reads_the_testnet`).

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

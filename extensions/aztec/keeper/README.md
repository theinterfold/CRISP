# CRISP Aztec keeper

A service that takes the steps of an Aztec round nobody else has a reason to take. All are permissionless; the keeper only needs an
L1 account with gas and an Aztec node. Its own Aztec transactions are paid by the SponsoredFPC (testnet), or, with `AZTEC_FEE=account`, from the Fee Juice of its
account (below; mainnet has no SponsoredFPC). For every round the L1 program announced
(`RoundConfigSent`), it does what is due, read from chain state:

| Step         | When                                                         | Effect                                            |
| ------------ | ------------------------------------------------------------ | ------------------------------------------------- |
| `openRound`  | the round is not open on Aztec                               | consumes the ROUND message (`open_round`)         |
| `relayKey`   | Interfold published the key, the program has not relayed it  | L1 `publishCommitteeKey`                          |
| `publishKey` | the key was relayed, Aztec has not consumed it               | consumes the KEY message (`publish_key`)          |
| `closeRound` | the input window has ended on Aztec, the round is not closed | `close_round`, which sends the root to the Outbox |
| `submitRoot` | the round is closed, L1 has no root                          | L1 `submitInputRoot` with the Outbox witness      |

With `CRISP_AZTEC_KIND=votes` (default `zkpassport`) the keeper serves `CRISPAztecVotesProgram` and `crisp_aztec_votes`: `openRound`
consumes the 6-word ROUND message, and one more step runs:

| Step     | When                                                                                   | Effect                                                       |
| -------- | -------------------------------------------------------------------------------------- | ------------------------------------------------------------ |
| `enroll` | an L1 `Enrolled` event of an open round has no matching slot in Aztec's census, window open | consumes each pending ENROLL message (`enroll`), permissionless |

State is never kept on disk: every pass re-reads L1 and the Aztec logs, so a restart or a second keeper repeats nothing. A failed
step is retried on the next pass.

## Run

```bash
pnpm -C extensions/aztec/sdk build && pnpm -C extensions/aztec/keeper build

AZTEC_NODE_URL=http://localhost:8080 \
L1_RPC_URL=http://localhost:8545 \
KEEPER_L1_PRIVATE_KEY=0x… \
CRISP_AZTEC_PROGRAM=0x… \
CRISP_AZTEC_CONTRACT=0x… \
pnpm -C extensions/aztec/keeper start
```

`CRISP_AZTEC_PROGRAM` is `CRISPAztecProgram` (`CRISPAztecVotesProgram` for `CRISP_AZTEC_KIND=votes`) on L1 and `CRISP_AZTEC_CONTRACT`
is `crisp_aztec` (`crisp_aztec_votes`) on Aztec. `KEEPER_START_BLOCK` (default `0`) is the first L1 block to look for rounds in: set it to the
program's deployment block on a public network. `KEEPER_POLL_INTERVAL_MS` defaults to `10000`.

### Fees on a network without a SponsoredFPC

`AZTEC_FEE=account` makes the keeper send as a fixed account and pay every fee from that account's Fee Juice balance. Set
`AZTEC_ACCOUNT_SECRET`, `AZTEC_ACCOUNT_SALT` and `AZTEC_ACCOUNT_SIGNING_KEY` (hex; keep them: they are the account, which needs no
deployment) and fund the address the keeper logs at start: bridge Fee Juice to it from L1 and claim it (`../contracts/crisp_fpc/README.md`,
"Funding"). The keeper refuses to start with an empty balance. A round costs it a handful of small transactions (`open_round`,
`publish_key`, `close_round`); see the FPC README for what they cost. Keep a margin: an empty account stalls every round.

## Things that are not obvious

- **The keeper works with full e3Ids** (what L1 events carry) and lets the SDK convert them to the
  96-bit round ids the Aztec contract and the bridge messages use.
- **An idle local network never includes L1→L2 messages.** It builds a block only when there is a
  transaction, so `openRound` and `publishKey` time out until something else is sent to the network.
- **`submitRoot` waits for the rollup.** The Outbox has the root only after the epoch containing
  `close_round` is proven on L1; the keeper logs that it is waiting and tries again.
- **The Aztec clock decides when a round can close,** not the L1 one: `close_round` reverts until an
  Aztec block's timestamp reaches `inputEnd`.

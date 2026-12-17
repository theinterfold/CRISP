# Running CRISP Signal on a host

Units, secrets loader, env templates, proxy site, checks and backup for the **mainnet** server (`PROGRAM_KIND=aztec`) and keeper on one
Linux host with systemd and Docker. Nothing here starts by itself: install, fill the placeholders, then follow "Start". The files are
what runs on the governance host (`ubuntu@34.192.43.255`) beside CRISP governance, under separate unit names, user, data directory and
port.

| Piece | File | Notes |
| --- | --- | --- |
| Server | `systemd/crisp-signal-server.service` | The published `ghcr.io/theinterfold/crisp-server` image, pinned by digest: it carries `bb` 6.0.0, the staging-pass key and the reference string. Runs read-only as uid 10420, no capabilities, host network, `127.0.0.1:4400`. |
| Keeper | `systemd/crisp-signal-keeper.service` | Built from a checkout of the release (below), run with its own Node as `crisp-signal`. There is no keeper image. |
| Secrets | `bin/crisp-signal-secrets` | Fetches `/crisp-signal/mainnet/*` from SSM at every start into a 0600 file in the unit's runtime directory (tmpfs). |
| Env | `env/*.env.example` | Non-secret settings for `/etc/crisp-signal/{server,keeper,monitor}.env`, with `PLACEHOLDER_*` for what a deployment fills. |
| Proxy | `caddy/crisp-signal-api.caddy` | `signal-api.theinterfold.com` to the server; CORS is the server's; no access log. |
| Checks | `bin/crisp-signal-monitor`, `systemd/crisp-signal-monitor.*` | Every five minutes. |
| Backup | `bin/crisp-signal-backup`, `systemd/crisp-signal-backup.*` | Hourly, with a copy that is proven to open. |

## Layout on the host

```
/opt/crisp-signal/{bin,node,src,.pnpm-store}   root-owned: scripts, Node 22.23.1, the release checkout, pnpm's store
/etc/crisp-signal/{server,keeper,monitor}.env  root, 0644 (no secrets)
/run/crisp-signal-{server,keeper,monitor}/     tmpfs, 0700, per unit: the rendered secrets, gone when the unit stops
/var/lib/crisp-signal/server                   the sled database (the container's /database), owned by uid 10420
/var/backups/crisp-signal                      archives, root, 0700
```

The keeper's runtime directory belongs to it alone, so a compromised keeper cannot rewrite the server's secrets.

## Secrets

The host has no AWS CLI. It has an instance profile that reads `/crisp-signal/mainnet/*`, so `crisp-signal-secrets` signs one
`GetParametersByPath` request (SigV4, IMDSv2, Python standard library). That is the smallest dependency: the AWS CLI v2 is a 60 MB zip
from the internet that needs `unzip`, and `boto3` is on the host only as an automatic apt dependency. The script prints names, never
values, and refuses to run a unit whose static env file still has a `PLACEHOLDER`.

| SSM parameter | Server | Keeper |
| --- | --- | --- |
| `availability-signer` | `PRIVATE_KEY` | |
| `fee-ticket-key` | `FEE_TICKET_KEY` | |
| `avail-seed` (and optional `avail-seeds`, comma-separated) | `AVAIL_SEED`, `AVAIL_SEEDS` | |
| `drpc-aztec-url` | `AZTEC_NODE_URL` | `AZTEC_NODE_URL` |
| `l1-rpc-http-url`, `l1-rpc-ws-url` (paid, you create them) | `HTTP_RPC_URL`, `WS_RPC_URL` | `L1_RPC_URL` (http) |
| `relayer-l1-key` | | `KEEPER_L1_PRIVATE_KEY` (it only pays L1 gas) |
| `keeper-aztec-{secret,salt,signing-key}` | | `AZTEC_ACCOUNT_*` |
| `alert-webhook-url` (optional) | | monitor |

`crisp-signal-secrets <server|keeper|monitor> --check` reports which parameters are missing.

## Install

```sh
sudo useradd --system --uid 10420 --user-group --home-dir /var/lib/crisp-signal --no-create-home --shell /usr/sbin/nologin crisp-signal
sudo install -d -m 0755 /opt/crisp-signal /opt/crisp-signal/bin && sudo install -d -m 0750 -g crisp-signal /etc/crisp-signal
sudo install -d -m 0750 -o crisp-signal -g crisp-signal /var/lib/crisp-signal && sudo install -d -m 0700 -o crisp-signal -g crisp-signal /var/lib/crisp-signal/server
sudo install -d -m 0700 /var/backups/crisp-signal
sudo install -m 0755 bin/crisp-signal-{secrets,monitor,backup} /opt/crisp-signal/bin/ && sudo install -m 0644 bin/fee-juice-balance.mjs /opt/crisp-signal/bin/
for f in server keeper monitor; do sudo install -m 0644 env/$f.env.example /etc/crisp-signal/$f.env; done
sudo install -m 0644 systemd/* /etc/systemd/system/ && sudo systemctl daemon-reload   # nothing is enabled
sudo docker pull ghcr.io/theinterfold/crisp-server@sha256:<the digest in the unit>
```

The keeper is built from the release the server image comes from (`git archive <commit>` unpacked in `/opt/crisp-signal/src`), as the
`crisp-signal` user, with the Node from nodejs.org (checksum-verified) and `pnpm@10.7.1`:

```sh
pnpm install --frozen-lockfile --store-dir /opt/crisp-signal/.pnpm-store --filter @crisp-e3/aztec-keeper...
# The SDK needs `packages/crisp-sdk/dist` and `packages/crisp-zk-inputs/dist` (wasm-pack) and the compiled contracts
# (`extensions/aztec/contracts/target/*.json`); build them where the toolchain is and unpack them in the checkout.
pnpm -C extensions/aztec/sdk build && pnpm -C extensions/aztec/keeper build
```

**The SDK inlines the contract artifact, and a client can use a contract only if its class is the artifact's.** If the deployed
`CrispAztec` class is not the one compiled into the checkout, put the deployed artifact in `contracts/target` and rebuild the SDK and
the keeper before the first start.

## Program server

`/state/add-result` receives the tally from the program server on the OpenVM prover machine, and the server sends `run_compute` to it.
Governance does the same on loopback (`PROGRAM_SERVER_URL=http://127.0.0.1:13151`, a local container). Signal's prover is another
machine, so the template uses loopback on both ends of an SSH tunnel that the prover machine opens, which also keeps `run_compute`
off the internet. Signal takes 13251 because governance's own program container binds 13151 when it runs:

```sh
ssh -N -R 127.0.0.1:13251:127.0.0.1:13151 -L 127.0.0.1:4400:127.0.0.1:4400 ubuntu@<host>
```

If the program server has a stable HTTPS address instead, set `PROGRAM_SERVER_URL` to it and `INTERFOLD_SERVER_URL` to
`https://signal-api.theinterfold.com` (the callback URL the server sends is `INTERFOLD_SERVER_URL/state/add-result`; the handler
verifies the proof on L1, so it needs no other caller identity). The availability cover is proved on the same machine
(`scripts/prove-cover.sh https://signal-api.theinterfold.com <e3-id>`); the server proves nothing itself (no `COVER_PROVER_*`).

## Sizing

- **Staged ciphertexts.** secure-8192 stages 368,666 bytes each. A 1,000-voter round with a vote, a re-vote and a mask per voter stages
  about 3,000, 1.1 GB. `DATA_AVAILABILITY_MAX_PENDING_BYTES` is 8 GiB (about 23,300 ciphertexts, shared by all rounds and the Avail
  jobs in flight), `STAGING_ROUND_SHARE_PERCENT` 50 (one round: 4 GiB, about 11 ciphertexts per voter of a 1,000-voter round).
- **Disk.** sled keeps old page copies until it rewrites them, so plan 2 to 3 times the bytes held: about 5 GB for that round, 25 GB with
  the pool full. Backups add `BACKUP_KEEP` (4) archives of the compacted copy. The root volume has 80 GiB free; the monitor warns at
  75% and pages at 90%. Before a second concurrent poll or a larger pool, grow the EBS volume (`growpart`, `resize2fs`, no downtime).
- **Memory.** The container is capped at 6 GB and the keeper at 6 GB on a 16 GB host without swap that also runs governance.
- **Fee budgets** are in `env/server.env.example`: counted at 4.0e12 wei per L2 gas, 30,000 Fee Juice per round and 35,000 per day. A
  ticket counts about 5 times what it really costs, so a leaked ticket key costs at most about 6,000 real Fee Juice. The `CrispFpc` float
  for such a round is about 6,600.
- **Avail.** One signer posts one ciphertext at a time and waits for finality. For rounds of a thousand voters add funded accounts as
  `avail-seeds` (4 to 12 cover several thousand leaves); the monitor watches only `AVAIL_ADDRESS`, the first.

## Checks and alerts

`crisp-signal-monitor` prints one line per check (`OK|WARN|CRIT name detail`) to the journal and exits 0, 1 or 2. It covers both units
(active, restart count), `GET /voting/remote-input/config`, the Avail posting account, the relayer's ETH and AZTEC, the Fee Juice of the
keeper's account and of `CrispFpc`, and the disk. Thresholds are in `env/monitor.env.example`. The keeper's Fee Juice and the FPC
balance are read from the Aztec node with the SDK's own `getFeeJuiceBalance` (`bin/fee-juice-balance.mjs`).

Alerts: with a webhook in SSM (`alert-webhook-url`, Slack or Discord incoming webhook; the body carries both `text` and `content`) the
monitor posts every change of level and repeats a standing alert every six hours. The host cannot report its own death: add an external
probe on `https://signal-api.theinterfold.com/voting/remote-input/config`. Not covered: Aztec proven-block lag, VRF subscription,
ciphernodes; the server logs its own alerts (`ALERT`, `FATAL`, `Fee ticket budget spent`) to the journal.

## Backup

`crisp-signal-backup` copies the database while it runs, opens the copy with the server's own `compact-database` (sled recovery and a
checksum compare against the source), and archives the clean copy only if that succeeded; a copy that does not open is discarded.
To restore, stop the server and untar an archive into `/var/lib/crisp-signal/` (it holds `server/`). It protects against corruption
and operator error on the host, not the loss of the disk: the archives are on it. For that, either:

1. **EBS snapshots** of the root volume with an AWS Data Lifecycle Manager policy (every 4 hours while a poll is open, daily
   otherwise, keep 7 days). Crash-consistent, and sled recovers from that; the volume also holds governance, which restores with it.
2. **S3**: a versioned bucket with SSE-KMS and a lifecycle rule, and `s3:PutObject` on one prefix for the instance role (no read, no
   delete). Set `BACKUP_UPLOAD_CMD` in `/etc/crisp-signal/backup.env`, for example
   `python3 -c 'import boto3,sys; boto3.client("s3").upload_file(sys.argv[1], "<bucket>", "signal/" + sys.argv[1].rsplit("/", 1)[1])'`
   (boto3 is on the host today; install the AWS CLI if you prefer it).

## Start

After the contracts exist and the placeholders in the three env files are filled (and the SSM RPC parameters exist):

```sh
sudo /opt/crisp-signal/bin/crisp-signal-secrets server --check     # and keeper: nothing missing
sudo systemctl start crisp-signal-server && journalctl -fu crisp-signal-server
curl -s http://127.0.0.1:4400/voting/remote-input/config           # signer public key = the one inside CrispAztec
sudo systemctl start crisp-signal-keeper && journalctl -fu crisp-signal-keeper
# DNS record, then: add `import /etc/caddy/crisp-signal-api.caddy` to the Caddyfile, `caddy validate`, `systemctl reload caddy`
sudo systemctl enable crisp-signal-server crisp-signal-keeper
sudo systemctl enable --now crisp-signal-monitor.timer crisp-signal-backup.timer
```

The server refuses to start while the Aztec node, `CrispFpc` policy, the fee slots or `bb` are wrong; the keeper while its account has no
Fee Juice. After the first round has more than 32 leaves in both trees, set `FEE_SELFCHECK_E3_ID` and restart the server.

## Tests

```sh
python3 -m unittest discover -s extensions/aztec/ops/tests
```

They check that every name in the env templates is one the server or keeper reads (the config loader ignores the rest silently), that
the cover commitment is the pinned `guest-avail` one, and the loader's parsing rules.

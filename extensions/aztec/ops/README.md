# Running CRISP Signal on a host

Units, secrets loader, env templates, proxy site and checks for the **mainnet** server (`PROGRAM_KIND=aztec`) and keeper on one Linux
host with systemd. Nothing here starts by itself: install, fill the placeholders, then follow "Start". The files are what runs on the
governance host (`ubuntu@34.192.43.255`) beside CRISP governance, under separate unit names, users, data directory and port.

| Piece | File | Notes |
| --- | --- | --- |
| Server | `systemd/crisp-signal-server.service` | The binary, `bb` 6.0.0, the staging-pass key and the reference string unpacked from the published image (pinned by digest) by `bin/crisp-signal-install-server`. Plain systemd service, uid 10420, `127.0.0.1:4400`. |
| Keeper | `systemd/crisp-signal-keeper.service` | Built from a checkout of the release (below), run with its own Node as uid 10421. There is no keeper image. |
| Secrets | `bin/crisp-signal-secrets` | Fetches the profile's `/crisp-signal/mainnet/*` parameters from SSM at every start into a 0600 file in the unit's runtime directory (tmpfs). |
| Log filter | `bin/crisp-signal-redact` | Wraps both services: replaces provider URLs and keys in their output. |
| Firewall | `systemd/crisp-signal-firewall.service`, `firewall.nft` | Keeps the service uids away from the instance metadata service. |
| Env | `env/*.env.example` | Non-secret settings for `/etc/crisp-signal/{server,keeper,monitor}.env`, with `PLACEHOLDER_*` for what a deployment fills. |
| Proxy | `caddy/crisp-signal-api.caddy` | `poll-api.theinterfold.com` to the server; CORS is the server's; no access log. |
| Tunnel | `ssh/crisp-signal-tunnel.authorized_keys.example` | The prover machine's restricted SSH key. |
| Checks | `bin/crisp-signal-monitor`, `systemd/crisp-signal-monitor.*` | Every five minutes. |

## Layout on the host

```
/opt/crisp-signal/bin                          root: the scripts above
/opt/crisp-signal/node                         root: Node 22.23.1 (nodejs.org tarball, checksum-verified)
/opt/crisp-signal/server/<digest>, current     root: the unpacked image
/opt/crisp-signal/src, .pnpm-store             root: the release checkout the keeper is built from
/etc/crisp-signal/{server,keeper,monitor}.env, firewall.nft    root, 0644 (no secrets)
/run/crisp-signal-{server,keeper,monitor}/     tmpfs, 0700 per unit: the rendered secrets, gone when the unit stops
/var/cache/crisp-signal-keeper                 the keeper's Barretenberg reference string
/var/lib/crisp-signal/database/server          the server's sled database (the server's working directory is /var/lib/crisp-signal)
/var/lib/crisp-signal-monitor                  the monitor's state
/var/lib/crisp-signal-tunnel/.ssh              the prover's key (root-owned)
```

Users: `crisp-signal` (10420: server and monitor), `crisp-signal-keeper` (10421), `crisp-signal-tunnel` (10422, nologin).

## Secrets

The host has no AWS CLI. It has an instance profile that reads `/crisp-signal/mainnet/*`, so `crisp-signal-secrets` signs one
`GetParameters` request for the profile's own names (SigV4, IMDSv2, Python standard library). That is the smallest dependency: the AWS
CLI v2 is a 60 MB zip from the internet that needs `unzip`, and `boto3` is on the host only as an automatic apt dependency. The script
prints names, never values, and refuses to run a unit whose static env file still has a `PLACEHOLDER`.

| SSM parameter | Server | Keeper |
| --- | --- | --- |
| `fee-ticket-key` | `FEE_TICKET_KEY` | |
| `avail-seed` (and optional `avail-seeds`, comma-separated) | `AVAIL_SEED`, `AVAIL_SEEDS` | |
| `drpc-aztec-url` | `AZTEC_NODE_URL` | `AZTEC_NODE_URL` |
| `l1-rpc-http-url`, `l1-rpc-ws-url` (paid, you create them) | `HTTP_RPC_URL`, `WS_RPC_URL` | `L1_RPC_URL` (http) |
| `relayer-l1-key` (`0x1b97…B8b2`) | `PRIVATE_KEY` | `KEEPER_L1_PRIVATE_KEY` |
| `keeper-aztec-{secret,salt,signing-key}` | | `AZTEC_ACCOUNT_*` |
| `alert-webhook-url` (optional) | | monitor |

`crisp-signal-secrets <server|keeper|monitor> --check` reports which parameters are missing.

**Where a secret can be read.** In the unit's tmpfs file (root, 0600) and in the environment of the one process that uses it, which
only its own uid and root can read. The server is not a container, so nothing is written under `/var/lib/docker` (a container
would keep every `--env-file` value in `config.v2.json`, readable by the docker group and copied into volume snapshots). The
IMDS is closed to the service uids by the firewall unit, so a compromised service cannot ask for the other services' parameters.
The loader runs as root in `ExecStartPre` and is the only user of the IMDS. Output of both services passes through
`crisp-signal-redact` (`REDACT_ENV` names the variables), which replaces a secret, and for a URL its key, with `<NAME>`: provider
URLs end up in error text (reqwest, viem and aztec.js all print them).

## Install

```sh
for u in crisp-signal:10420 crisp-signal-keeper:10421 crisp-signal-tunnel:10422; do
  sudo useradd --system --uid "${u#*:}" --user-group --no-create-home --shell /usr/sbin/nologin "${u%:*}"
done
sudo install -d -m 0755 /opt/crisp-signal /opt/crisp-signal/bin /opt/crisp-signal/server && sudo install -d -m 0755 /etc/crisp-signal
sudo install -d -m 0750 -o crisp-signal -g crisp-signal /var/lib/crisp-signal && sudo install -d -m 0700 -o crisp-signal -g crisp-signal /var/lib/crisp-signal/database
sudo install -m 0755 bin/crisp-signal-{secrets,redact,monitor,install-server} /opt/crisp-signal/bin/ && sudo install -m 0644 bin/fee-juice-balance.mjs /opt/crisp-signal/bin/
for f in server keeper monitor; do sudo install -m 0644 env/$f.env.example /etc/crisp-signal/$f.env; done
sudo install -m 0644 firewall.nft /etc/crisp-signal/ && sudo install -m 0644 systemd/* /etc/systemd/system/ && sudo systemctl daemon-reload
sudo /opt/crisp-signal/bin/crisp-signal-install-server ghcr.io/theinterfold/crisp-server@sha256:<digest>
sudo systemctl enable --now crisp-signal-firewall    # a rule, not a service: see "Firewall"
```

The keeper is built from the release the server image comes from (`git archive <commit>` unpacked in `/opt/crisp-signal/src`), with the
Node from nodejs.org (checksum-verified) and `pnpm@10.7.1`, as an unprivileged user, then `chown -R root:root /opt/crisp-signal`:

```sh
pnpm install --frozen-lockfile --store-dir /opt/crisp-signal/.pnpm-store --filter @crisp-e3/aztec-keeper...
# The SDK needs `packages/crisp-sdk/dist` and `packages/crisp-zk-inputs/dist` (wasm-pack) and the compiled contracts
# (`extensions/aztec/contracts/target/*.json`); build them where the toolchain is and unpack them in the checkout.
pnpm -C extensions/aztec/sdk build && pnpm -C extensions/aztec/keeper build
```

**The SDK inlines the contract artifact, and a client can use a contract only if its class is the artifact's.** If the deployed
`CrispAztec` class is not the one compiled into the checkout, put the deployed artifact in `contracts/target` and rebuild the SDK and
the keeper before the first start.

## Firewall

`firewall.nft` is its own table (`inet crisp_signal`) with one chain that rejects traffic from uids 10420 and 10421 to
`169.254.169.254` (and the IPv6 address of the IMDS). It never touches Docker's or any other table, so it is safe beside governance.
`crisp-signal-firewall.service` loads it at boot, before the network is up and before the services, and the services `Require=` it: they do not start
without it. Check with `sudo nft list table inet crisp_signal` and `sudo -u crisp-signal curl -m3 http://169.254.169.254/` (must fail).
Add a service uid to the sets if one is added.

## Program server

`/state/add-result` receives the tally from the program server on the OpenVM prover machine, and the server sends `run_compute` to it.
Governance does the same on loopback (`PROGRAM_SERVER_URL=http://127.0.0.1:13151`, a local container). Signal's prover is another
machine, so the template uses loopback on both ends of an SSH tunnel that the prover machine opens, which also keeps `run_compute`
off the internet. Signal takes 13251 because governance's own program container binds 13151 when it runs.

The prover logs in as `crisp-signal-tunnel`, not `ubuntu` (which has passwordless sudo): no shell, no home it can write, and a key line
that allows only the two forwards (`ssh/crisp-signal-tunnel.authorized_keys.example`, installed as root:root 0644 in
`/var/lib/crisp-signal-tunnel/.ssh/authorized_keys`):

```sh
ssh -N -o ExitOnForwardFailure=yes -o ServerAliveInterval=30 -i <key> \
  -R 127.0.0.1:13251:127.0.0.1:13151 -L 127.0.0.1:4400:127.0.0.1:4400 crisp-signal-tunnel@<host>
```

Keep it up with `autossh` or a systemd unit on the prover machine. If the program server has a stable HTTPS address instead, set
`PROGRAM_SERVER_URL` to it and `INTERFOLD_SERVER_URL` to `https://poll-api.theinterfold.com` (the callback URL the server sends is
`INTERFOLD_SERVER_URL/state/add-result`; the handler verifies the proof on L1, so it needs no other caller identity). The availability
cover is proved on the same machine (`scripts/prove-cover.sh <server URL> <e3-id>`); the server proves nothing itself (no `COVER_PROVER_*`).

## Sizing

- **Staged ciphertexts.** secure-8192 stages 368,666 bytes each. A 1,000-voter round with a vote, a re-vote and a mask per voter stages
  3,000, 1.1 GB. `DATA_AVAILABILITY_MAX_PENDING_BYTES` is 8 GiB (about 23,300 ciphertexts, shared by all rounds and the Avail jobs in
  flight), `STAGING_ROUND_SHARE_PERCENT` 50 (one round: 4 GiB).
- **Disk.** sled keeps old page copies until it rewrites them, so plan 2 to 3 times the bytes held: about 5 GB for that round, 25 GB with
  the pool full. The root volume has 80 GiB free and is shared with governance; the monitor warns at 75% and pages at 90%. Grow the
  EBS volume online (`growpart`, `resize2fs`) before a second concurrent poll or a larger pool.
- **Memory.** The server and the keeper are each capped at 6 GB on a 16 GB host without swap that also runs governance.
- **CPU.** t2.xlarge: 4 vCPUs, baseline 90% of one vCPU in `standard` credit mode. Measured on the host: `bb verify` of a staging
  pass takes under 10 ms, so the 600 passes a minute that the server allows cost about 6 CPU-seconds a minute (10% of one vCPU);
  Avail posting and signing are network-bound. Each service has `CPUQuota=200%`. A sustained load above the baseline drains CPU
  credits and throttles governance too: watch `CPUCreditBalance`, and switch the instance to `unlimited` or a fixed-performance type
  if a poll runs hot.
- **Fee budgets** are in `env/server.env.example`: counted at 4.0e12 wei per L2 gas, 45,000 Fee Juice per round (a registration and
  two casts for each of 1,000 voters, about 14 per ticket) and 50,000 per day. A ticket counts about 5 times what it really costs, so
  a leaked ticket key costs at most about 9,000 real Fee Juice. The `CrispFpc` float should match what you accept to spend: about
  9,000 for a full round, 6,600 for the planned 2,000 transactions.
- **Avail.** One signer posts one ciphertext at a time and waits for finality. For rounds of a thousand voters add funded accounts as
  `avail-seeds` (4 to 12 cover several thousand leaves); the monitor watches only `AVAIL_ADDRESS`, the first.
- **One L1 wallet.** The server's `PRIVATE_KEY` and the keeper's `KEEPER_L1_PRIVATE_KEY` are the same key, SSM `relayer-l1-key`
  (`0x1b97…B8b2`), which is also the availability signer that `CrispAztec` stores: `GET /voting/remote-input/config` must show its
  public key. (`availability-signer`, `0x7594…754c`, is no longer used by any unit.) In Aztec mode the server's L1 transactions are
  `publishCiphertextOutput` only: the broadcast and relay routes answer 400, so it sends no input commitments. The keeper sends
  `publishCommitteeKey` and `submitInputRoot`. In one round these are sequential (the output needs the input root and the 10,800 s Avail
  finality), so a nonce is contended only by concurrent rounds. Both processes take the chain's pending count for each send (the
  server's `send_with_next_nonce`, the keeper's `getTransactionCount(pending)`); a send that still collides fails and is retried: the
  keeper on its next pass (10 s), the server's output job back to waiting for a bridge proof and re-sending at its next 30 s step. One
  wallet means one balance to watch (the monitor's `relayer-eth`, warn 0.08, critical 0.04): a round costs it three transactions, and
  the proof-carrying `publishCiphertextOutput` is the dearest, so keep a few tenths of an ETH in it rather than the 0.1 it was funded with.

## Checks and alerts

`crisp-signal-monitor` prints one line per check (`OK|WARN|CRIT name detail`) to the journal and exits 0, 1 or 2. It covers both units
(active; a restart since the last run is a WARN), `GET /voting/remote-input/config` (CRIT when the unit is active and the route does
not answer), the Avail posting account, the ETH and AZTEC of the L1 wallet, the Fee Juice of the
keeper's account and of `CrispFpc`, and the disk. Thresholds are in `env/monitor.env.example`. Fee Juice is read from the Aztec node
with the SDK's own `getFeeJuiceBalance` (`bin/fee-juice-balance.mjs`). The monitor runs as `crisp-signal` and starts working while
`FPC_ADDRESS` is still a placeholder (reported as a WARN).

Alerts: with a webhook in SSM (`alert-webhook-url`, Slack or Discord incoming webhook; the body carries both `text` and `content`) the
monitor posts every change of level and repeats a standing alert every six hours. The host cannot report its own death: add an external
probe on `https://poll-api.theinterfold.com/voting/remote-input/config`. Not covered: Aztec proven-block lag, VRF subscription,
ciphernodes, snapshot age; the server logs its own alerts (`ALERT`, `FATAL`, `Fee ticket budget spent`) to the journal.

## Backup

**EBS snapshots only.** A copy of a running sled database is not consistent: the files are written while they are copied, and sled
recovery silently drops a log entry whose blob file is missing, which would lose staged ciphertexts (the only copy of an input until the
round is computed) without any error. The server has no online export, and `compact-database` needs the server stopped (sled locks
the directory), which is not acceptable during a poll. A snapshot of the volume is a point in time of every file at once, which is what
sled recovers from after a power cut.

Run an AWS Data Lifecycle Manager policy on the instance's volumes: every 4 hours while a poll is open and daily otherwise, kept 7 days.
It also captures governance's data and `.env`, which is why Signal's data directory should be a **volume of its own** before the first
poll: create an EBS volume, mount it at `/var/lib/crisp-signal`, and snapshot it alone (restore and growth are then independent of
governance). Not done: it is an AWS change.

To restore: stop the server, create a volume from the snapshot, mount it elsewhere, move `/var/lib/crisp-signal/database` aside and
copy `<mount>/database` (the directory that holds `server/`) to `/var/lib/crisp-signal/database`, `chown -R crisp-signal:crisp-signal`,
start the server. A cold copy for an upgrade (server stopped, no poll open): `crisp-signal-install-server` keeps the old release in
`/opt/crisp-signal/server/<digest>`, so rolling back is moving `current`; for the data, stop the server, `cp -a` the database directory,
start.

## Start

After the contracts exist and the placeholders in the three env files are filled (and the SSM RPC parameters exist):

```sh
sudo systemctl status crisp-signal-firewall                      # active (exited)
sudo /opt/crisp-signal/bin/crisp-signal-secrets server --check   # and keeper: nothing missing
# Fund the L1 wallet 0x1b97…B8b2 (server PRIVATE_KEY and keeper key are the same): a few tenths of an ETH before the first round.
sudo systemctl start crisp-signal-server && journalctl -fu crisp-signal-server
curl -s http://127.0.0.1:4400/voting/remote-input/config         # signer public key = 0x1b97's, the one baked into CrispAztec
sudo systemctl start crisp-signal-keeper && journalctl -fu crisp-signal-keeper
# DNS is live (A record poll-api.theinterfold.com -> 34.192.43.255, an Elastic IP). Only now add `import /etc/caddy/crisp-signal-api.caddy`
# to the Caddyfile (back it up), `caddy validate`, `systemctl reload caddy`: Caddy requests the certificate at that first reload.
sudo systemctl enable crisp-signal-server crisp-signal-keeper
sudo systemctl enable --now crisp-signal-monitor.timer
```

The server refuses to start while the Aztec node, the `CrispFpc` policy, the fee slots or `bb` are wrong; the keeper while its account has no
Fee Juice. The first keeper proof downloads the reference string into `/var/cache/crisp-signal-keeper` (about 50 MB, more for a larger circuit): the keeper can
start without it, so check its journal at the first `open_round`. After the first round has more than 32 leaves in both trees, set
`FEE_SELFCHECK_E3_ID` and restart the server.

## Tests

```sh
python3 -B -m unittest discover -s extensions/aztec/ops/tests
```

They check that every name in the env templates is one the server or keeper reads (the config loader ignores the rest silently), that
the cover commitment is the pinned `guest-avail` one, that the units load their secrets file as optional (systemd reads it before the
loader has written it) and the loader's, monitor's and log filter's rules.

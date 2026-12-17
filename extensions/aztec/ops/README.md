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
| Proxy | `caddy/crisp-signal-api.caddy` | `poll-api.theinterfold.com` to the server, public routes only (the table under "Public routes"; everything else 404, `/state/add-result` included); 2 MB body cap; CORS is the server's; no access log. |
| Tunnel | `ssh/crisp-signal-tunnel.authorized_keys.example` | The prover machine's restricted SSH key. |
| Checks | `bin/crisp-signal-monitor`, `systemd/crisp-signal-monitor.*` | Every five minutes. |

## Layout on the host

```
/opt/crisp-signal/bin                          root: the scripts above
/opt/crisp-signal/node                         root: Node 22.23.1 (nodejs.org tarball, checksum-verified)
/opt/crisp-signal/server/<digest12>, current    root: the unpacked image
/opt/crisp-signal/src, .pnpm-store             root: the release checkout the keeper is built from
/etc/crisp-signal                              root, 0750; {server,keeper,monitor}.env and firewall.nft inside, 0644 (no secrets)
/run/crisp-signal-{server,keeper,monitor}/     tmpfs, 0700 per unit: the rendered secrets, gone when the unit stops
/var/cache/crisp-signal-keeper                 the keeper's Barretenberg reference string
/var/lib/crisp-signal-keeper/state.json        the keeper's spend ledger (its bounds survive a restart)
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

**Where a secret can be read.** In the unit's tmpfs file (root, 0600) and in the environment of the process that uses it, which only
its own uid and root can read. The server is not a container, so nothing is written under `/var/lib/docker` (a container would keep every
`--env-file` value in `config.v2.json`, readable by the docker group and copied into volume snapshots). The loader runs as root in
`ExecStartPre` and is the only user of the IMDS; the firewall unit closes it to every uid but root, ubuntu and ec2-instance-connect, so a compromised service cannot ask SSM for the other services' parameters. Limits of that
separation: the wallet is one key, so the **keeper's uid holds the key that signs input attestations** (and pays the server's L1 transactions
too), and the **monitor shares uid 10420 with the server**, so it could read the server's environment (it is our code and reads nothing
but public data; it gets only the Aztec node URL and the webhook from SSM). Output of the services and of the monitor passes through
`crisp-signal-redact` (`REDACT_ENV` names the variables), which replaces a secret, and for a URL its key, with `<NAME>`: provider URLs end up
in error text (reqwest, viem and aztec.js all print them). The alert webhook receives our own messages (`CheckError`), an exception's type name (never a library's error text), the server's
alert lines from its journal (already redacted by the wrapper) and the cover's `detail`, which the server also serves publicly.

## Install

The server release pinned here is CRISP `4e299f6` (release 0.31.0; the server code is the same at `b6ea70e`), image tag `20261217-4e299f6f`, digest
`ghcr.io/theinterfold/crisp-server@sha256:184041084540380a3331b5ef6ad7e7eaa7d49bf6abc189d4ca2f8dbb3b85182e`. A new release changes this line
and the keeper checkout together.

```sh
for u in crisp-signal:10420 crisp-signal-keeper:10421 crisp-signal-tunnel:10422; do
  sudo useradd --system --uid "${u#*:}" --user-group --no-create-home --shell /usr/sbin/nologin "${u%:*}"
done
sudo install -d -m 0755 /opt/crisp-signal /opt/crisp-signal/bin /opt/crisp-signal/server && sudo install -d -m 0750 /etc/crisp-signal
sudo install -d -m 0750 -o crisp-signal -g crisp-signal /var/lib/crisp-signal && sudo install -d -m 0700 -o crisp-signal -g crisp-signal /var/lib/crisp-signal/database
sudo install -m 0755 bin/crisp-signal-{secrets,redact,monitor,install-server} /opt/crisp-signal/bin/ && sudo install -m 0644 bin/fee-juice-balance.mjs /opt/crisp-signal/bin/
for f in server keeper monitor; do sudo install -m 0644 env/$f.env.example /etc/crisp-signal/$f.env; done
sudo install -m 0644 firewall.nft /etc/crisp-signal/ && sudo install -m 0644 systemd/* /etc/systemd/system/ && sudo systemctl daemon-reload
sudo /opt/crisp-signal/bin/crisp-signal-install-server ghcr.io/theinterfold/crisp-server@sha256:184041084540380a3331b5ef6ad7e7eaa7d49bf6abc189d4ca2f8dbb3b85182e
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

### What the keeper checkout contains, and where it came from

The keeper loads `@crisp-e3/aztec` (the SDK, built on the host), which imports `@crisp-e3/sdk` (`packages/crisp-sdk`) and its wasm
(`packages/crisp-zk-inputs`) at load time. It uses none of their preset-bound code: it builds no ballot, and the ballot circuits live
in `dist/presets/*`, which are imported only by the voter flows. The two `dist` directories are still shipped as the repo defines
them for production, built from a clean tree of the release commit (the checkout has `preset.nr` at its committed insecure-64; the
`build:prod` script stages both presets itself and leaves the tree as it found it):

```sh
git worktree add --detach <dir> b6ea70e && cd <dir> && pnpm install --frozen-lockfile    # wasm-pack and nargo 1.0.0-rc.3 on PATH
pnpm -C packages/crisp-sdk build:prod
```

The checkout on the host is the bundle `crisp-keeper-b6ea70e41ba7.tgz` (sha256 `c0254c33a574b6e6c9bbe725cc1c68198c1dfed35d26282e4f2162f480753180`),
built from CRISP `b6ea70e` on 2026-12-17 (`git status` clean afterwards). Its file lists, `sha256sum` of each file under the directory, sorted by
path, hashed again as one manifest: `crisp-sdk/dist` `cab4617172f86f1f0abdf95d7472497ff9b9dc3b7f7a356dabc388c5d2563d76` (17 files) and
`crisp-zk-inputs/dist` `82181e2646572cb81004b9759319e320d092dcd5d3fe82a31541a08ef2eb8833` (3 files; the wasm package is the same bytes with
either preset, and the same bytes as in the first build). The compiled Aztec contracts that the SDK inlines
(`extensions/aztec/contracts/target`, built with aztec 6.0.0 at a neutral path by the 0.31.0 release build, whose artifact has the deployed class
`0x18936246…`): `crisp_aztec-CrispAztec.json` `c3e93aa7…`, `crisp_aztec_votes-CrispAztecVotes.json` `6bb3db4c…`, `crisp_fpc-CrispFpc.json`
`4ced5efd…`, `zkpassport_registry_contract-ZKPassportRegistry.json` `0efe6963…`. Replace them with the deployed artifact if its class differs
(`bin/crisp-signal-install-keeper` refuses a checkout whose class differs).

### Updating the keeper checkout (a new release, a new `CrispAztec` class)

The keeper can use only the `CrispAztec` class the SDK inlines. The deployment is made from class `0x18936246e58e0ac4a650fe817eb35f3e481deed84782697bf29ebffe397385fc`
(`crispAztec.classId` in `extensions/aztec/e2e/mainnet-inputs.json`); the checkout the host started with held `0x167b…7d3d`, which the keeper would
have refused every round of; the bundle above holds the deployed class. To replace it again, in two steps, the first on a machine with the toolchain (pnpm, nargo 1.0.0-rc.3, bb 6.0.0,
wasm-pack, Aztec CLI 6.0.0) and a clone of this repository:

```sh
extensions/aztec/ops/bin/crisp-signal-make-keeper-bundle <release tag or commit> .       # prints the bundle's path and SHA-256
# without the Aztec CLI: CRISP_CONTRACTS_TARGET=<dir with a release build's compiled contracts> in front of it
scp crisp-keeper-<commit>.tgz ubuntu@<host>:/tmp/
```

and on the host, with the keeper stopped (`systemctl stop crisp-signal-keeper`):

```sh
sudo install -m 0755 bin/crisp-signal-{install-keeper,make-keeper-bundle} bin/crisp-signal-class-id.mjs /opt/crisp-signal/bin/
sudo /opt/crisp-signal/bin/crisp-signal-install-keeper /tmp/crisp-keeper-<commit>.tgz <sha256>
sudo systemctl start crisp-signal-keeper
```

The installer unpacks the bundle (as root, into a root-owned 0700 directory, with no owner or permissions from the archive, setuid bits and
group/world write stripped), hands it to the `crisp-signal-keeper` user and installs and builds it as that user, never as `crisp-signal`
(the server's uid, which holds the server's secrets and database, and keeps running during the install), **computes the class id of the
CrispAztec artifact it inlines (`bin/crisp-signal-class-id.mjs`) and refuses to install unless it equals `crispAztec.classId` of the bundle's own
`mainnet-inputs.json`**, then swaps the directories and keeps the old one as `/opt/crisp-signal/src.old-<time>`. Tested on the host in a
scratch root with a bundle of the current checkout: a wrong expected class refuses and leaves the old checkout in place, a matching one installs.

## Public routes

The public site (`caddy/crisp-signal-api.caddy`) proxies an allow-list; every other path answers 404 from the proxy. It comes from grepping what
the clients call, not from what the server has:

| Route | Method | Called by |
| --- | --- | --- |
| `/chain/rpc` (and `/chain/head`, `/read`, `/logs`, `/block-at-timestamp`, `/stats`) | POST | `@crisp-e3/sdk` 0.30.0 `api.ts` (`chainRpcUrl`, `readContracts`, `getLogs`, ...); the Signal app's viem transport (`config.ts` `${crispServerUrl}/chain/rpc`) |
| `/voting/remote-input` | POST | `stageInput` (`@crisp-e3/aztec` `server.ts`), `app/src/lib/vote.ts` |
| `/voting/remote-input/config` | GET | `getRemoteInputConfig`, `app/src/lib/aztec.ts`; the monitor |
| `/voting/remote-input/fee-ticket`, `/fee-ticket/config` | POST, GET | `requestFeeTicket` (`fpc-ticket.ts`), `app/src/lib/fee.ts` (`FEE_TICKET_URL`) |
| `/voting/remote-input/enroll` | POST | `server.ts` (an `aztec-votes` server only; 404 on this one) |
| `/rounds/public-key` | POST | `CrispSDK.getRoundPublicKey`, `app/src/lib/vote.ts:26`: every cast |
| `/state/previous-ciphertext` | POST | `CrispSDK.getPreviousCiphertext`, `app/src/lib/vote.ts:84`: a re-vote or mask without a local copy |
| `/availability/cover-input/*`, `/availability/cover-seal/*`, `/availability/cover/*`, `/availability/coordinates/*`, `/availability/objects/*` | GET, POST | `scripts/prove-cover.sh` (the prover machine), `da.ts`, voters checking where their input sits on Avail |

Checked against `crisp-signal` `origin/main`, `fix/audit-webapp-board` and `feat/mainnet-prep-web` (`app/src/lib/vote.ts`, `aztec.ts`, `fee.ts`,
`config.ts`) and `packages/crisp-sdk/src/{api,state,token,sdk}.ts` and `extensions/aztec/sdk/src/{server,fpc-ticket}.ts` of this repository.
Not called by any of them on this server and therefore refused: `/rounds/current|ciphertext|request|inputs`, `/state/result|all|lite|token-holders|eligible-addresses|add-result`,
`/voting/broadcast|status|selection|availability`, `/members/*`, `/proposals*` (the CRISP-on-L1 routes, which an Aztec instance refuses or has no
use for, and the prover's callback). A new client call fails closed with a 404: add the path to the site and to this table.

## Firewall

`firewall.nft` is its own table (`inet crisp_signal`) with one chain that rejects traffic to `169.254.169.254` (and the IPv6 address of the
IMDS) from **every uid except root, ubuntu (1000) and ec2-instance-connect (109)**: default deny, so the Signal services, the tunnel user, `caddy` and
any service added later cannot ask the instance profile for the parameters of the others. Root is the secrets loader, cloud-init and the
SSM agent; ubuntu is the operator and governance; uid 109 is EC2 Instance Connect's `AuthorizedKeysCommand`, which Ubuntu's sshd unit
starts on the command line (so `sshd -T` does not list it) and which reads pushed keys from the IMDS: blocking it ends that way in. It never touches Docker's or any other table, so it is safe beside governance. Traffic that
no local socket owns (a container's, forwarded by the host) is not matched: lower the instance's metadata hop limit to 1 to close that
path. `crisp-signal-firewall.service` loads it at boot, before the network is up and before the services, and the services `Require=` it:
they do not start without it. Check with `sudo nft list table inet crisp_signal` and `sudo -u crisp-signal curl -m3
http://169.254.169.254/` (must fail). A service that must use the IMDS is added to the set in `firewall.nft`. The monitor probes the address
as uid 10420 and goes CRIT if the connection succeeds, which catches a flushed ruleset (the unit would still read active).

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

**The program-runner (the prover machine) needs three settings** to take what this server sends:

| On the prover | Value | Why |
| --- | --- | --- |
| `OPENVM_MAX_REQUEST_BYTES` | `3221225472` (3 GiB) | The compute request is 737,457 bytes of JSON per secure-8192 input: 3,000 inputs are 2.06 GiB, and the runner's default of 128 MiB takes 182. The server's `PROGRAM_SERVER_MAX_REQUEST_BYTES` is the same number: a round over it is not sent and raises `compute_request_too_large` (page), instead of failing after the vote. |
| `OPENVM_BODY_TIMEOUT_SECS` | `1800` | The upload through the tunnel may take 30 minutes (`PROGRAM_SERVER_TIMEOUT_SECONDS`, the same). 2 GiB in 120 s would need 147 Mbit/s. |
| `ALLOW_PRIVATE_CALLBACKS` | `1` | The callback URL is `http://127.0.0.1:4400/state/add-result`, loopback by the tunnel; the runner refuses a private address without it. |

The server answers `404` to `POST /state/add-result` when it arrives through the reverse proxy (it carries `X-Forwarded-For` or `Forwarded`), so only
the tunnel's loopback callback gets in (`CALLBACK_LOOPBACK_ONLY=true`, the default). The server's compute memory is bounded: the request is
streamed, an input at a time, inside the unit's 6 GB.

Keep it up with `autossh` or a systemd unit on the prover machine. The public site does not proxy `/state/add-result`: the callback URL the
server sends is `INTERFOLD_SERVER_URL/state/add-result`, so it must reach the server by the tunnel (`INTERFOLD_SERVER_URL` stays
`http://127.0.0.1:4400`). A program server on a stable HTTPS address instead would need the route opened again, with a reason: the
handler verifies the proof on L1 and needs no caller identity, but from the internet it is also a way to write 4 MiB of text into the
server's log. The availability cover is proved on the prover machine (`scripts/prove-cover.sh <server URL> <e3-id>`, with the public
`https://poll-api.theinterfold.com` or the tunnel's `http://127.0.0.1:4400`; `/availability/*` is public); the server proves nothing itself
(no `COVER_PROVER_*`).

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
  `publishCiphertextOutput` only: the broadcast and relay routes answer 400, so it sends no input commitments (`routes/voting.rs`: "stage them at /voting/remote-input"). The keeper sends
  `publishCommitteeKey` and `submitInputRoot`. In one round these are sequential (the output needs the input root and the 10,800 s Avail
  finality), so a nonce is contended only by concurrent rounds. Both processes take the chain's pending count for each send (the
  server's `send_with_next_nonce`, the keeper's `getTransactionCount(pending)`); a send that still collides fails and is retried: the
  keeper on its next pass (10 s), the server's output job through `recover_rejected_proof` (it asks the Avail bridge once for a fresh proof, falls back to its last candidate, then sends again on a following 30 s queue pass: about a minute, no second Avail post, no extra cost). One
  wallet means one balance to watch (the monitor's `relayer-eth`, warn 0.08, critical 0.04): a round costs it three transactions, and
  the proof-carrying `publishCiphertextOutput` is the dearest, so keep a few tenths of an ETH in it rather than the 0.1 it was funded with.

## Checks and alerts

`crisp-signal-monitor` prints one line per check (`OK|WARN|CRIT name detail`) to the journal and exits 0, 1 or 2. It covers:

- both units (active; a restart since the last run is a WARN), `GET /voting/remote-input/config` (CRIT when the unit is active and the
  route does not answer), the Avail posting account, the ETH and AZTEC of the L1 wallet, the Fee Juice of the keeper's account and of
  `CrispFpc` (`bin/fee-juice-balance.mjs`), the disk, and that the metadata service is closed to its own uid;
- **the server's alerts**, forwarded from its journal. The server writes a `CRISP_ALERT {json}` line for each alert a monitor can act on (codes in
  `server/Readme.md`, "Alerts"); the monitor reads `code`, `severity` (`warning` is WARN, `critical` and `page` are CRIT) and `e3_id` only, and
  never the `message`, which can quote a worker's or a caller's text. Only a marker that follows the logger's header counts, so text that
  merely contains it is not an alert, and a line that cannot be read is dropped alone (never the batch). journald splits a line longer than
  its `LineMax` (48 KiB by default, and the server does not bound every `message`): the first piece of a split alert cannot be parsed, so it
  is forwarded as a generic WARN ("unparsed CRISP_ALERT line"), without its content, and the human line beside it still reaches the word
  patterns. For what has no code yet, an urgent line is recognised by its words, and no text alert is dropped because a structured one names
  the same round (a caller of the loopback callback can make the server raise one for any round id); an event logged both ways is two
  alerts, each held to its repeat window (`ALERT_LINE` in `bin/crisp-signal-monitor`): the severity words `ALERT`, `PAGE`, `CRITICAL` and `FATAL` anywhere in the line, the
  compute-deadline lines ("N s remain to the compute deadline and the output is not staged", "The round is lost unless ..."), the cover's
  range alerts, a post that Avail keeps refusing, "cannot compute until", a failed cover job or refused seal, a crashed worker task
  ("restarting in") and a spent fee budget. `tests/test_ops.py` renders the server's own `error!`, `warn!` and `format!` strings from
  `server/src` and runs them through the pattern, and fails if an `error!` of the operations code matches nothing and is not listed as
  not urgent, so a new urgent message cannot go unseen. A line is CRIT when a round is or is about to be lost (`PAGE`, `FATAL`,
  `CRITICAL`, "The round is lost", failed posts, "cannot compute"), WARN otherwise. A distinct line (the round id is part of what makes it
  distinct) repeats at most every hour if critical and every six hours otherwise; a line the webhook did not take is found again on the
  next run;
- **the keeper's alerts**: its `ALERT` lines (a step overdue for 30 minutes, a spend bound reached), WARN;
- **the Avail bridge**: `bridge.vectorx()` is the pinned address, VectorX is not frozen, neither proxy's EIP-1967 implementation changed from
  its pin (a new one can change the proof format), and VectorX is not far behind Avail's finalized head (warn past 540 blocks, 3 h, the
  `AVAIL_PROOF_LEAD_SECONDS`);
- **Aztec proving**: the blocks between the proposed and the proven tip (`node_getChainTips`), because unproven epochs are pruned and the
  server reads proven blocks only;
- **the cover of each recent round**, from the server's own routes (`POST /state/all`, `GET /availability/cover/<id>`): `halted` is CRIT. Any
  cover that is not ready is judged by the **time left to the round's compute deadline** (the end of its input window plus the 7-day compute
  window, estimated): WARN under 48 hours, the server's own warning, CRIT under 5 hours (Avail's finalization and the guest's margin), and
  CRIT while past it until a day after. `awaiting_seal` also escalates with how long it has waited (6 h WARN, 24 h CRIT: the prover machine
  must run `scripts/prove-cover.sh`). The reads take at most 5 seconds each and a minute together.

Thresholds and pins are in `env/monitor.env.example`. Not covered: the format canary, the cover's range count and the posting queue depth (the
server logs the range count as `PAGE`/alert lines, which are forwarded), the VRF subscription, the ciphernodes, snapshot age. The monitor runs as
`crisp-signal`, in the `systemd-journal` group, and starts working while `FPC_ADDRESS` is still a placeholder (reported as a WARN).

Alerts: with a webhook in SSM (`alert-webhook-url`, Slack or Discord incoming webhook; the body carries both `text` and `content`) the
monitor posts every change of level and repeats a standing alert every six hours. The host cannot report its own death: add an external
probe on `https://poll-api.theinterfold.com/voting/remote-input/config`.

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
`/opt/crisp-signal/server/<first 12 digits of the digest>`, so rolling back is moving `current`; for the data, stop the server, `cp -a` the database directory,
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
# The prover machine: the SSH tunnel ("Program server") and Hamza's program-runner with OPENVM_MAX_REQUEST_BYTES=3221225472,
# OPENVM_BODY_TIMEOUT_SECS=1800 and ALLOW_PRIVATE_CALLBACKS=1 (its callback goes to http://127.0.0.1:4400 through the tunnel).
# DNS is live (A record poll-api.theinterfold.com -> 34.192.43.255, an Elastic IP). Only now add `import /etc/caddy/crisp-signal-api.caddy`
# to the Caddyfile (back it up), `caddy validate`, `systemctl reload caddy`: Caddy requests the certificate at that first reload.
sudo systemctl enable crisp-signal-server crisp-signal-keeper
sudo systemctl enable --now crisp-signal-monitor.timer
```

The server refuses to start while the Aztec node, the `CrispFpc` policy, the fee slots or `bb` are wrong; the keeper while its account has no
Fee Juice. The keeper's spend ledger is `/var/lib/crisp-signal-keeper/state.json` (the unit's `StateDirectory`): delete it only to reset the
per-round and per-day bounds on purpose. The first keeper proof downloads the reference string into `/var/cache/crisp-signal-keeper` (about 50 MB, more for a larger circuit): the keeper can
start without it, so check its journal at the first `open_round`. After the first round has more than 32 leaves in both trees, set
`FEE_SELFCHECK_E3_ID` and restart the server.

## Tests

```sh
python3 -B -m unittest discover -s extensions/aztec/ops/tests
```

They check that every name in the env templates is one the server or keeper reads (the config loader ignores the rest silently), that
the cover commitment is the pinned `guest-avail` one, that the units load their secrets file as optional (systemd reads it before the
loader has written it) and the loader's, monitor's and log filter's rules.

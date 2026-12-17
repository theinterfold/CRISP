// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

// The deployment of `CrispAztec` and `CrispFpc` to an Aztec network, the one path that sends to the Aztec mainnet.
//
//   pnpm deploy:aztec-mainnet init              the deployer account's keys (state file, gitignored); prints the address to fund
//   pnpm deploy:aztec-mainnet status            node, deployer, Fee Juice balance and the claims
//   pnpm deploy:aztec-mainnet bridge <amount>   L1 -> Fee Juice portal -> the deployer (or --to <address>, e.g. the FPC); an L1 transaction. The claim secret is made here and
//                                               saved BEFORE the deposit is sent, so a crash cannot strand it; the next command finds the deposit again
//   pnpm deploy:aztec-mainnet forget <hash>     drop a bridge whose deposit never reached L1 (frees `bridge`); only after L1 was read to the end (--l1-rpc)
//   pnpm deploy:aztec-mainnet claim             claim a bridge made to another address (e.g. the FPC), paid by the deployer's Fee Juice
//   pnpm deploy:aztec-mainnet crisp             deploy CrispAztec
//   pnpm deploy:aztec-mainnet fpc               deploy CrispFpc
//   pnpm deploy:aztec-mainnet admin-call <set-policy|propose-admin <address>|accept-admin>   a call of the FPC admin account, signed OUTSIDE (see below); the admin pays
//   pnpm deploy:aztec-mainnet check-signer (--key-env VAR | --ssm-parameter NAME)   offline: the server key derives the pinned availability signer (nothing printed but the match)
//   pnpm deploy:aztec-mainnet deploy-admin      deploy the FPC admin's ECDSA-K account (class and instance published; the deployer pays; only the signer's PUBLIC key is needed)
//
// `crisp`, `fpc` and `deploy-admin` print the hash of their transaction and the block it was included in, and record both in the state file (`status` lists them):
// the block of `crisp` is the server's AZTEC_START_BLOCK. The verification-key hashes `crisp` checks are derived by compiling the circuits (10 to 15 minutes); the result
// is kept in `.work/vk-cache.json` under the digest of the circuit sources, the preset and the compilers and reused while all three are the same (`--fresh-vk` derives
// again). The compile rewrites tracked files; they are put back however the derivation ends.
// Every command that sends (`bridge`, `claim`, `crisp`, `fpc`, `deploy-admin`, `admin-call`) is a dry run unless `--send` is given: it checks, computes the class id and the
// address, simulates, and prints what a send would cost. On an Aztec mainnet node (L1 chain 1) `--send` also needs a typed confirmation of the network:
// the phrase the command prints (it names what is sent: the address a deployment will have, the recipient and amount of a bridge), typed at the prompt
// or given as `--confirm <phrase>`. Nothing here sends to the Ethereum or Aztec mainnet without both.
//
// `admin-call` builds the transaction from the admin account (the account contract of `deploy-admin`), prints the outer hash and the digest sha256(outer hash) the
// account verifies, and waits for the signer's `r ‖ s` (typed at the prompt, or in the file `--signature-file` names; `pnpm sign-admin-hash <outer hash>` makes it on the
// machine that holds the key). The signature is checked against the signer's public key before anything is sent. The admin pays with its own Fee Juice
// (a claim to its address, `bridge --to`, or a balance): an Aztec transaction has one entrypoint and the deployer's account cannot pay for another account's.
//
// On the Aztec mainnet `crisp` asserts, before anything is sent: mock documents off, ZKPassport's mainnet registry, circuits 0.23.0, the secure-8192
// verification-key hashes (derived by `pnpm base-vk-hashes secure-8192` and compared with the documented ones), the poll.theinterfold.com domain hash, EIP-712
// separators of (chain 1, the L1 program), the mainnet Interfold, an L1 program that has code, is wired to this rollup and has no `l2Program`
// yet, and the contract class of the artifact equal to the one the apps vendor. The mainnet-only values cannot be overridden by a flag. What a program does
// not answer on L1 fails there too, unless it is named in `--waive-l1-program-checks`; the confirmation prompt lists what was waived.
//
// On the mainnet the deployment's own values (the availability signer, the validity period, the verification-key hashes, the contract classes, the salt, the deployer,
// the FPC admin, ticket signer and policy, and the addresses they give) come from `mainnet-inputs.json`, a reviewed file: a flag or variable that differs from it is
// refused ("change the file in a reviewed commit"), one that equals it is a cross-check. The L1 program and the two expected addresses are empty until the L1 deployment
// exists; a mainnet dry run takes the program from `--l1-program`, a send needs all three pinned.
//
// Inputs are flags or the environment variables named in `OPTIONS`. Imports go to the SDK's source, not its build.

import { execFileSync, spawn } from 'node:child_process'
import {
  closeSync,
  existsSync,
  fsyncSync,
  linkSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  rmSync,
  writeFileSync,
  writeSync,
} from 'node:fs'
import { hostname } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { createInterface } from 'node:readline/promises'
import { parseArgs } from 'node:util'
import { AztecAddress } from '@aztec-labs/aztec.js/addresses'
import { EcdsaKAccountContractArtifact } from '@aztec-labs/accounts/ecdsa'
import { getContractClassFromArtifact } from '@aztec-labs/aztec.js/contracts'
import { FeeJuicePaymentMethodWithClaim } from '@aztec-labs/aztec.js/fee'
import { waitForL1ToL2MessageReady } from '@aztec-labs/aztec.js/messaging'
import { createAztecNodeClient } from '@aztec-labs/aztec.js/node'
import { AccountManager } from '@aztec-labs/aztec.js/wallet'
import { FeeJuiceContract } from '@aztec-labs/aztec.js/protocol'
import { getFeeJuiceBalance } from '@aztec-labs/aztec.js/utils'
import { Fq, Fr } from '@aztec-labs/foundation/curves/bn254'
import type { NodeInfo } from '@aztec-labs/stdlib/contract'
import { computeSecretHash } from '@aztec-labs/stdlib/hash'
import type { AztecNode } from '@aztec-labs/stdlib/interfaces/client'
import {
  type Address,
  type Hex,
  bytesToHex,
  createPublicClient,
  createWalletClient,
  defineChain,
  erc20Abi,
  formatUnits,
  getAddress,
  hexToBytes,
  http,
  isHex,
  keccak256,
  parseAbi,
  parseEventLogs,
  type PublicClient,
  publicActions,
  toHex,
} from 'viem'
import { mnemonicToAccount, privateKeyToAccount, publicKeyToAddress } from 'viem/accounts'
import { foundry, mainnet, sepolia } from 'viem/chains'

import { domainSeparator } from '../../sdk/src/ballot'
import { CrispAztecContractArtifact } from '../../sdk/src/bindings/CrispAztec'
import { CrispFpcContract, CrispFpcContractArtifact } from '../../sdk/src/bindings/CrispFpc'
import { type DeployParams, crispAztecDeployMethod } from '../../sdk/src/client'
import { FPC_POLICY_CAPS } from '../../sdk/src/fpc'
import { policySignerHalves } from '../../sdk/src/fpc-ticket'
import { sharedDeployArguments } from '../../sdk/src/roundClient'
import { getRemoteInputConfig } from '../../sdk/src/server'
import { type AztecSession, accountKeysFromHex, connectAztec } from '../../sdk/src/session'
import { packCircuitVersion } from '../../sdk/src/zkpassport'
import {
  SIGNER_CHECK_MAX_AGE_DAYS,
  cachedVkHashes,
  completeSignatureText,
  newlyModifiedFiles,
  reviewedValue,
  sameNumber,
  signerCheckEvidence,
  signerCheckMessage,
  utcDate,
  verifySignerCheckEvidence,
} from './driver-checks'
import { AdminWallet, type ExternalSign, ExternalEcdsaKAccountContract, readAdminAccountFile, signingKeyXY } from './fpc-admin-account'
import { E2E_DIR, REPO, ZKPASSPORT_DOMAIN, ZKPASSPORT_VALIDITY_SECONDS, paths } from './config'
import { LOCAL_NETWORK_REGISTRY_ADDRESS, domainHash } from '../zkpassport/src/index'

// -------------------------------------------------------------------------------------------------------------------------------
// What the Aztec mainnet is: the protocol facts of the rollup and of ZKPassport, each checked against the node or the vendored verifier. What the deployment is made of
// (signers, keys, class ids, policy) is `mainnet-inputs.json`; a change to either is a change of the deployment, so it goes through review.
// -------------------------------------------------------------------------------------------------------------------------------

export const MAINNET = {
  l1ChainId: 1,
  rollupVersion: 2070860440,
  interfold: '0x28cF63B459e6218C69EA97ea7D90541cf648c715',
  inbox: '0x603B06cEcC1d537Aad83f1d46651e32014c5B6aD',
  outbox: '0xFD2a12658A82d7156DA56c7A8d49A69fC966c8D1',
  /** ZKPassport's registry on the Aztec mainnet (`MAINNET_REGISTRY_ADDRESS` of the vendored verifier). */
  registry: '0x1478d06759c62f151751aa08e2ce8950dd49e9891c40b9a93774a4686000e8fc',
  zkpassportDomain: 'poll.theinterfold.com',
  circuitsVersion: '0.23.0',
  preset: 'secure-8192',
  /** `keccak256(paramSetRegistry(3))` of the mainnet Interfold: what `CRISPAztecProgram.expectedParamsHash` must be. */
  paramsHash: '0x4f4025982214c2149028270dccc0ad45c24c2441a3496cdf1a29f5d1e1b908c3',
  maxValiditySeconds: 7n * 24n * 3600n,
} as const

/** `mainnet-inputs.json`: what this deployment is made of. `''` is a value that does not exist yet (see the header). */
type MainnetInputs = {
  deployer: string
  crispAztec: {
    l1Program: string
    expectedAddress: string
    classId: string
    salt: string
    zkpassportValiditySeconds: string
    availabilitySignerAddress: string
    availabilitySignerPublicKey: string
    vkHashes: { preset: string; encryption: string; crisp: string }
    zkpassportDomain: string
    zkpassportRegistry: string
    zkpassportCircuitsVersion: string
    interfold: string
  }
  crispFpc: {
    expectedAddress: string
    classId: string
    salt: string
    admin: string
    ticketSignerAddress: string
    ticketSignerPublicKey: string
    maxL2Gas: string
    maxDaGas: string
    maxFeePerL2Gas: string
    maxFeePerDaGas: string
    maxPriorityFeePerL2Gas: string
    maxPriorityFeePerDaGas: string
    /** The admin is an ECDSA-K account whose signing key is held outside: its class, and the signer's address and public key. */
    adminAccountClassId: string
    adminSignerAddress: string
    adminSigningPublicKey: string
  }
}
const INPUTS = JSON.parse(readFileSync(join(E2E_DIR, 'mainnet-inputs.json'), 'utf8')) as MainnetInputs

/** `CrispFpc`'s documented policy caps (`contracts/crisp_fpc/README.md`, "Sizing"); on the mainnet the gas caps are exactly these. */
const FPC_GAS_CAPS = FPC_POLICY_CAPS

const FJ = 10n ** 18n
const fj = (value: bigint) => `${formatUnits(value, 18)} FJ`
const json = (value: unknown) => JSON.stringify(value, (_, v) => (typeof v === 'bigint' ? v.toString() : v), 2)

// -------------------------------------------------------------------------------------------------------------------------------
// Options
// -------------------------------------------------------------------------------------------------------------------------------

/** The L1 program reads `crisp` checks; on the mainnet each must answer, or be waived by name. */
const L1_READS = ['l2Program', 'interfold', 'rollupVersion', 'inbox', 'outbox', 'allowMockDocuments', 'expectedParamsHash'] as const
type L1Read = (typeof L1_READS)[number]

/** `flag` is the command-line name, `env` the variable it falls back to. Mainnet-fixed values have no entry on purpose. */
const OPTIONS = {
  node: { env: 'AZTEC_NODE_URL', help: 'Aztec node URL (required)' },
  'l1-rpc': { env: 'L1_RPC_URL', help: 'RPC of the L1 the rollup settles on (read: the L1 program checks; send: `bridge`)' },
  state: { env: 'CRISP_DEPLOY_STATE', help: 'state file (default .work/deploy-<l1 chain>-<rollup version>.json)' },
  'l1-program': { env: 'L1_PROGRAM', help: 'CRISPAztecProgram address' },
  interfold: { env: 'INTERFOLD_ADDRESS', help: 'Interfold address (mainnet: fixed)' },
  'signer-public-key': { env: 'AVAILABILITY_SIGNER_PUBLIC_KEY', help: 'availability signer public key, x || y' },
  'server-url': { env: 'CRISP_SERVER_URL', help: 'CRISP server whose GET /voting/remote-input/config names the signer' },
  'validity-seconds': {
    env: 'ZKPASSPORT_VALIDITY_SECONDS',
    help: 'ZKPassport proof validity, at most 7 days (the server FEE_ZKPASSPORT_VALIDITY_SECONDS must equal it)',
  },
  'zkpassport-domain': { env: 'ZKPASSPORT_DOMAIN', help: 'non-mainnet only (mainnet: poll.theinterfold.com)' },
  registry: { env: 'ZKPASSPORT_REGISTRY', help: 'non-mainnet only (mainnet: ZKPassport registry)' },
  preset: { env: 'CRISP_PRESET', help: 'non-mainnet only: insecure-64 (default) or secure-8192 (mainnet: secure-8192)' },
  'vk-hashes': { env: 'CRISP_VK_HASHES', help: 'non-mainnet only: <encryption>,<crisp> instead of deriving them' },
  salt: { env: 'DEPLOY_SALT', help: 'address salt (default 0): fixes the address a dry run prints' },
  admin: { env: 'ADMIN_ADDRESS', help: 'fpc: the CrispFpc admin address' },
  'ticket-signer-public-key': { env: 'FPC_TICKET_SIGNER_PUBLIC_KEY', help: 'fpc: the CRISP server ticket signer PUBLIC key, x || y' },
  'max-fee-per-l2-gas': { env: 'MAX_FEE_PER_L2_GAS', help: 'fpc: default 3x the current price' },
  'max-fee-per-da-gas': { env: 'MAX_FEE_PER_DA_GAS', help: 'fpc: default 3x the current price + 1e9' },
  'expect-class-id': {
    env: 'EXPECT_CLASS_ID',
    help: 'refuse unless the artifact has this class id (crisp: default the vendored class 0x18936246…, the override for a deliberate new class; fpc: no default)',
  },
  'key-env': {
    env: undefined,
    help: 'check-signer: the name of the environment variable that holds the server key (the server loader exports PRIVATE_KEY)',
  },
  'ssm-parameter': { env: undefined, help: 'check-signer: an SSM SecureString holding the key, read with the aws CLI (never printed)' },
  'signer-checked-offline': { env: undefined, help: 'crisp --send: the token `check-signer` printed on a match, instead of --server-url' },
  'signer-check-record': {
    env: undefined,
    help: `check-signer / crisp: where the match is recorded (default .work/signer-check.json under e2e)`,
  },
  fpc: { env: 'FPC_ADDRESS', help: 'admin-call: the CrispFpc to call (default: the one this state deployed; mainnet: the reviewed one)' },
  'signature-file': {
    env: undefined,
    help: 'admin-call: instead of the prompt, write the request to <file>.request and wait for the signature (r ‖ s hex) in <file>',
  },
  'admin-account-file': {
    env: 'FPC_ADMIN_ACCOUNT_FILE',
    help: 'deploy-admin: the admin account env file (AZTEC_ACCOUNT_SECRET, _SALT, _SIGNING_PUBKEY, _TYPE): its secret and salt fix the address; keep it private',
  },
  'claim-file': {
    env: 'CLAIM_FILE',
    help: 'a claim from a bridge made elsewhere: {claimAmount, claimSecret, messageLeafIndex, messageHash, to?} (read only; never removed)',
  },
  claim: { env: undefined, help: 'which claim to spend, by its message hash or secret hash, when several are eligible' },
  'waive-l1-program-checks': {
    env: undefined,
    help: `crisp, mainnet: comma list of L1 program reads allowed to go unanswered (${L1_READS.join(', ')}); the confirmation prompt lists the ones used`,
  },
  to: { env: undefined, help: 'bridge: the Aztec address to bridge to (default the deployer)' },
  'l1-private-key': { env: 'L1_PRIVATE_KEY', help: 'bridge: the L1 key that pays (never printed)' },
  'log-range': {
    env: 'L1_LOG_RANGE',
    help: 'blocks per eth_getLogs when looking for a deposit (default 2000; halved when the provider refuses the range)',
  },
  confirm: { env: undefined, help: 'the confirmation phrase a mainnet send prints' },
} as const satisfies Record<string, { env?: string; help: string }>

const { values: flags, positionals } = parseArgs({
  args: process.argv.slice(2),
  allowPositionals: true,
  options: {
    ...Object.fromEntries(Object.keys(OPTIONS).map((name) => [name, { type: 'string' as const }])),
    send: { type: 'boolean' },
    'allow-mock-documents': { type: 'boolean' },
    mint: { type: 'boolean' },
    'fresh-vk': { type: 'boolean' },
    force: { type: 'boolean' },
  },
})
const option = (name: keyof typeof OPTIONS): string | undefined => {
  const given = (flags as Record<string, unknown>)[name] as string | undefined
  const env = OPTIONS[name].env
  return given ?? (env ? process.env[env] || undefined : undefined)
}
const required = (name: keyof typeof OPTIONS): string => {
  const value = option(name)
  if (!value) throw new Error(`--${name} (${OPTIONS[name].env ?? 'no variable'}) is required: ${OPTIONS[name].help}`)
  return value
}
const send = flags.send === true

/** `reviewedValue` (see `driver-checks.ts`) for the flag or variable `name`. */
const reviewed = (mainnetChain: boolean, name: keyof typeof OPTIONS, pin: string, same?: (a: string, b: string) => boolean) =>
  reviewedValue(mainnetChain, name, option(name), pin, same)

// -------------------------------------------------------------------------------------------------------------------------------
// Checks
// -------------------------------------------------------------------------------------------------------------------------------

/** Why a call failed, with the provider's own words (viem keeps them in `details`): the first line of each, short. */
const reason = (error: unknown): string => {
  const e = error as { shortMessage?: string; message?: string; details?: string }
  const lines = [e.shortMessage ?? (error instanceof Error ? error.message : String(error)), e.details]
  return lines
    .filter((line): line is string => !!line)
    .map((line) => line.split('\n')[0]!)
    .join(': ')
    .slice(0, 300)
}

const failures: string[] = []
const check = (ok: boolean, what: string, detail = '') => {
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${what}${detail ? `: ${detail}` : ''}`)
  if (!ok) failures.push(what)
}
const note = (what: string, detail = '') => console.log(`info ${what}${detail ? `: ${detail}` : ''}`)
const warn = (what: string, detail = '') => console.log(`warn ${what}${detail ? `: ${detail}` : ''}`)
/** Stop before anything is sent when a check failed; a dry run has printed every check by then. */
const requireChecks = () => {
  if (failures.length > 0) throw new Error(`${failures.length} check(s) failed: ${failures.join('; ')}`)
}

// -------------------------------------------------------------------------------------------------------------------------------
// Network and state
// -------------------------------------------------------------------------------------------------------------------------------

type Network = {
  node: AztecNode
  url: string
  l1ChainId: number
  rollupVersion: number
  mainnet: boolean
  nodeVersion: string
  info: NodeInfo
}

const connectNetwork = async (): Promise<Network> => {
  const url = required('node')
  const node = createAztecNodeClient(url)
  const info = await node.getNodeInfo()
  const mainnetChain = info.l1ChainId === MAINNET.l1ChainId
  if (mainnetChain && info.rollupVersion !== MAINNET.rollupVersion) {
    throw new Error(
      `The node settles on Ethereum mainnet but serves rollup version ${info.rollupVersion}, not ${MAINNET.rollupVersion}: the pinned mainnet values do not apply`,
    )
  }
  return {
    node,
    url,
    l1ChainId: info.l1ChainId,
    rollupVersion: info.rollupVersion,
    mainnet: mainnetChain,
    nodeVersion: info.nodeVersion,
    info,
  }
}

type Keys = { secret: string; salt: string; signingKey: string }
/**
 * A Fee Juice bridge. It is saved with its secret BEFORE the L1 deposit is sent; `messageLeafIndex` and `messageHash` are filled from the portal's event once the
 * deposit is mined (or found later by `settleClaims` after a crash). `to` is who the bridge paid: only a claim to the deployer pays for a deployment.
 */
type Claim = {
  secretHash: string
  claimSecret: string
  claimAmount: string
  to: string
  /** The L1 block before the deposit was sent: where `settleClaims` starts looking for it. */
  fromBlock?: string
  l1TxHash?: string
  messageLeafIndex?: string
  messageHash?: string
  /** Read from `--claim-file`: never saved, never removed. */
  fromFile?: boolean
}
type DepositedClaim = Claim & { messageLeafIndex: string; messageHash: string }
/** `txHash`, `blockNumber` and `blockHash` are those of the deploying transaction as the wallet saw it when it was included (the server's `AZTEC_START_BLOCK` is that block). */
type Deployed = {
  address: string
  classId: string
  salt: string
  txHash?: string
  blockNumber?: number
  blockHash?: string
  deployedAt: string
}
type DeployState = { account: Keys; claims?: Claim[]; crisp?: Deployed; fpc?: Deployed; fpcAdmin?: Deployed }

const statePath = (network: Network) =>
  option('state') ?? join(E2E_DIR, '.work', `deploy-${network.l1ChainId}-${network.rollupVersion}.json`)
const loadState = (network: Network): DeployState => {
  const path = statePath(network)
  if (!existsSync(path)) throw new Error(`No state at ${path}: run \`pnpm deploy:aztec-mainnet init\` first`)
  return JSON.parse(readFileSync(path, 'utf8'))
}

/** Written through a temporary file and a rename: a crash leaves the old state or the new one, never half of it. */
const writeState = (network: Network, state: DeployState) => {
  const path = statePath(network)
  mkdirSync(dirname(path), { recursive: true })
  const temporary = `${path}.${process.pid}.tmp`
  const file = openSync(temporary, 'w', 0o600)
  try {
    writeSync(file, json(state))
    fsyncSync(file)
  } finally {
    closeSync(file)
  }
  renameSync(temporary, path)
  // The rename itself must survive a crash too: it is what makes the new claim durable before a deposit is sent.
  const directory = openSync(dirname(path), 'r')
  try {
    fsyncSync(directory)
  } finally {
    closeSync(directory)
  }
}

/**
 * Changes the state on disk as it is NOW (another command may have written since this one read it) and brings the caller's copy up to date. Every
 * mutation goes through here, so a command never writes back an old copy of the claims.
 */
const updateState = (network: Network, state: DeployState, change: (fresh: DeployState) => void) => {
  const fresh = loadState(network)
  change(fresh)
  writeState(network, fresh)
  for (const key of Object.keys(state)) delete (state as Record<string, unknown>)[key]
  Object.assign(state, fresh)
}

/**
 * An exclusive lock for a command that sends: two sends at once would race on the claims and the deployer's nonce-less account state. A lock file holds the
 * holder's pid; one whose process is gone is stale and taken over. Released when the process exits.
 */
const lockState = (network: Network) => {
  const path = `${statePath(network)}.lock`
  mkdirSync(dirname(path), { recursive: true })
  // Created with its pid already in it: the pid goes to a private file that is hard-linked into place, and the link fails if the lock exists.
  const mine = `${path}.${process.pid}.tmp`
  writeFileSync(mine, `${process.pid}`, { mode: 0o600 })
  try {
    for (let attempt = 0; ; attempt++) {
      try {
        linkSync(mine, path)
        break
      } catch (error) {
        if ((error as { code?: string }).code !== 'EEXIST') throw error
        const holder = Number(readFileSync(path, 'utf8')) || 0
        let alive = holder > 0
        if (alive) {
          try {
            process.kill(holder, 0)
          } catch (killError) {
            alive = (killError as { code?: string }).code === 'EPERM'
          }
        }
        if (alive || attempt > 0)
          throw new Error(`Another command is using ${statePath(network)} (pid ${holder}; lock ${path}): wait for it`)
        // A dead holder's lock: take it over, unless somebody else just did.
        if ((Number(readFileSync(path, 'utf8')) || 0) === holder) rmSync(path, { force: true })
      }
    }
  } finally {
    rmSync(mine, { force: true })
  }
  const release = () => rmSync(path, { force: true })
  process.on('exit', release)
  process.on('SIGINT', () => process.exit(130))
  process.on('SIGTERM', () => process.exit(143))
}

const connect = (network: Network, state: DeployState, prove: boolean) =>
  connectAztec(network.url, { account: accountKeysFromHex(state.account), feeFromAccount: true, prove })

/**
 * The phrase that confirms a send to the mainnet: the network, its rollup version and what is sent (the address a deployment will have, the
 * recipient and amount of a bridge), so a phrase that confirmed one command does not confirm another.
 */
const confirmation = (what: string, network: Network, target: string) => `${what} aztec-mainnet ${network.rollupVersion} ${target}`

/** What the checks let pass on the mainnet by waiver: shown where the operator confirms. */
const usedWaivers: string[] = []

/** A send on the Aztec mainnet needs `--send` and this phrase, typed or given. Elsewhere `--send` is enough. */
const confirmSend = async (phrase: string, network: Network, l1Chain = network.l1ChainId) => {
  if (!send) return
  if (l1Chain !== MAINNET.l1ChainId) return
  if (usedWaivers.length > 0) console.log(`NOT CHECKED BY THE SERVER / WAIVED: ${usedWaivers.join('; ')}`)
  const given = option('confirm')
  if (given !== undefined) {
    if (given !== phrase) throw new Error(`--confirm does not match: expected "${phrase}"`)
    return
  }
  if (!process.stdin.isTTY)
    throw new Error(`A mainnet send needs a typed confirmation: run it in a terminal, or pass --confirm "${phrase}"`)
  const rl = createInterface({ input: process.stdin, output: process.stdout })
  try {
    const answer = await rl.question(`This SENDS to the mainnet. Type "${phrase}" to continue: `)
    if (answer.trim() !== phrase) throw new Error('Not confirmed; nothing was sent')
  } finally {
    rl.close()
  }
}

const dryRunNote = () => {
  if (!send) note('dry run', 'nothing is sent; add --send to send (on the mainnet also the typed confirmation)')
}

// -------------------------------------------------------------------------------------------------------------------------------
// Fee Juice: the deployer's own balance, or a claim from a bridge
// -------------------------------------------------------------------------------------------------------------------------------

const isDeposited = (claim: Claim): claim is DepositedClaim => claim.messageHash !== undefined && claim.messageLeafIndex !== undefined

const portalEvent = parseAbi([
  'event DepositToAztecPublic(bytes32 indexed to, uint256 amount, bytes32 secretHash, bytes32 key, uint256 index)',
])

/** Every claim: the state's and the one in `--claim-file`. */
const claimsOf = (state: DeployState, deployer: AztecAddress): Claim[] => {
  const claims = [...(state.claims ?? [])]
  const file = option('claim-file')
  if (file) {
    const given = JSON.parse(readFileSync(file, 'utf8')) as Partial<Claim>
    for (const field of ['claimAmount', 'claimSecret', 'messageLeafIndex', 'messageHash'] as const) {
      if (given[field] === undefined) throw new Error(`${file} has no ${field}`)
    }
    claims.push({
      ...(given as DepositedClaim),
      secretHash: `file:${given.messageHash}`,
      to: given.to ?? deployer.toString(),
      fromFile: true,
    })
  }
  return claims
}

/** The `DepositToAztecPublic` of `claim` among logs, matched by its secret hash and amount. */
const depositOf = (logs: Parameters<typeof parseEventLogs>[0]['logs'], claim: Claim) =>
  parseEventLogs({ abi: portalEvent, logs }).find(
    (log) => log.args.secretHash?.toLowerCase() === claim.secretHash.toLowerCase() && log.args.amount === BigInt(claim.claimAmount),
  )

/** Blocks per `eth_getLogs` to start with (`--log-range`): public RPCs cap the range, and a refusal halves it. */
const DEFAULT_LOG_RANGE = 2_000n
const MAX_LOG_CALLS = 2_000

/**
 * What `settleClaims` learned about a claim without a recorded deposit.
 * `deposited`: found (and recorded). `absent`: no transaction was recorded and a complete scan from the bridge's block to the head found none.
 * `absent-but-sent`: a transaction hash was recorded, has no receipt, and a complete scan found no deposit. `reverted`: its receipt is a revert.
 * `unknown`: the L1 could not be read to the end, or the receipt has no matching event.
 */
type Outcome = 'deposited' | 'absent' | 'absent-but-sent' | 'reverted' | 'unknown'

/** A provider refusing the size of a log range, as the common providers word it. */
const isRangeError = (error: unknown) => /range|limit|too many|exceed|more than|10000|max.*block|block.*max/i.test(reason(error))

/** Every `DepositToAztecPublic` of `claim` from its block to the head, in ranges the provider accepts. Throws when it cannot read to the end. */
const scanForDeposit = async (client: PublicClient, portal: Address, claim: Claim) => {
  const latest = await client.getBlockNumber()
  const start = BigInt(option('log-range') ?? DEFAULT_LOG_RANGE)
  let size = start > 0n ? start : DEFAULT_LOG_RANGE
  let from = BigInt(claim.fromBlock ?? 0)
  for (let calls = 0; from <= latest; ) {
    if (++calls > MAX_LOG_CALLS)
      throw new Error(`more than ${MAX_LOG_CALLS} log requests since block ${claim.fromBlock}: raise --log-range`)
    const to = from + size - 1n < latest ? from + size - 1n : latest
    try {
      const found = depositOf(
        await client.getLogs({ address: portal, event: portalEvent[0], args: { to: claim.to as Hex }, fromBlock: from, toBlock: to }),
        claim,
      )
      if (found) return found
      from = to + 1n
    } catch (error) {
      if (!isRangeError(error) || size === 1n) throw error
      size = size / 2n
    }
  }
  return undefined
}

/**
 * Finds the L1 deposit of every claim that has none recorded (a crash or a timeout between sending it and reading its receipt) and fills the
 * message in: by the transaction receipt when the hash was recorded, otherwise (or when the receipt cannot be found) by scanning the portal's events from where
 * the bridge began. Needs the L1 RPC; without it, or when it fails, a claim stays pending and its outcome is `unknown`. Never aborts.
 */
const settleClaims = async (network: Network, state: DeployState): Promise<Map<string, Outcome>> => {
  const outcomes = new Map<string, Outcome>()
  const pending = (state.claims ?? []).filter((claim) => !isDeposited(claim))
  if (pending.length === 0) return outcomes
  if (!option('l1-rpc')) {
    for (const claim of pending) {
      outcomes.set(claim.secretHash, 'unknown')
      warn(
        'a bridge has no recorded deposit',
        `secret hash ${claim.secretHash}: pass --l1-rpc to look for it on L1 (do not bridge again before it is resolved)`,
      )
    }
    return outcomes
  }
  const client = l1Client()
  const portal = getAddress(network.info.l1ContractAddresses.feeJuicePortalAddress.toString())
  for (const claim of pending) {
    const outcome = (value: Outcome) => outcomes.set(claim.secretHash, value)
    try {
      let found: ReturnType<typeof depositOf>
      let sentButNoReceipt = false
      if (claim.l1TxHash) {
        const receipt = await attempt(() => client.getTransactionReceipt({ hash: claim.l1TxHash as Hex }))
        if ('value' in receipt) {
          if (receipt.value.status !== 'success') {
            outcome('reverted')
            warn(
              'the deposit of a bridge reverted',
              `${claim.l1TxHash}: nothing was deposited; \`forget ${claim.secretHash}\` drops the entry`,
            )
            continue
          }
          found = depositOf(
            receipt.value.logs.filter((log) => log.address.toLowerCase() === portal.toLowerCase()),
            claim,
          )
          if (!found) {
            outcome('unknown')
            warn('the receipt of a bridge has no matching deposit', `secret hash ${claim.secretHash}, ${claim.l1TxHash}`)
            continue
          }
        } else {
          sentButNoReceipt = true
          warn(
            'no receipt for the recorded deposit of a bridge',
            `${claim.l1TxHash}: ${receipt.error}; scanning the portal's events instead`,
          )
        }
      }
      if (!found) found = await scanForDeposit(client, portal, claim)
      if (!found) {
        outcome(sentButNoReceipt ? 'absent-but-sent' : 'absent')
        warn(
          'the deposit of a bridge is not on L1',
          `secret hash ${claim.secretHash}${claim.l1TxHash ? `, sent as ${claim.l1TxHash}` : ''}: not mined (yet?)`,
        )
        continue
      }
      updateState(network, state, (fresh) => {
        const entry = fresh.claims?.find((c) => c.secretHash === claim.secretHash)
        if (!entry) return
        entry.messageHash = found!.args.key
        entry.messageLeafIndex = found!.args.index!.toString()
        entry.l1TxHash = found!.transactionHash
      })
      outcome('deposited')
      note('found the deposit of a bridge', `${fj(BigInt(claim.claimAmount))} to ${claim.to}, message ${found.args.key}`)
    } catch (error) {
      outcome('unknown')
      warn('could not look for the deposit of a bridge on L1', `secret hash ${claim.secretHash}: ${reason(error)}`)
    }
  }
  return outcomes
}

/**
 * The claim to spend among the deposited ones that `eligible` accepts: the one `--claim` names, the only one, or none. Several without `--claim` is an error: a
 * deployment must not guess which of the operator's deposits to use.
 */
const selectClaim = (claims: Claim[], eligible: (claim: DepositedClaim) => boolean, what: string): DepositedClaim | undefined => {
  const named = option('claim')?.toLowerCase()
  const candidates = claims.filter(isDeposited).filter(eligible)
  if (named) {
    const found = candidates.find((claim) => claim.messageHash.toLowerCase() === named || claim.secretHash.toLowerCase() === named)
    if (!found) throw new Error(`--claim ${named} is not a deposited claim ${what}`)
    return found
  }
  if (candidates.length > 1)
    throw new Error(
      `${candidates.length} claims ${what}: name one with --claim <message hash>:\n${candidates.map((c) => `  ${c.messageHash} ${fj(BigInt(c.claimAmount))} to ${c.to}`).join('\n')}`,
    )
  return candidates[0]
}

/** Drops a spent claim from the state (a claim from `--claim-file` is not the state's). */
const spendClaim = (network: Network, state: DeployState, claim: Claim) => {
  if (claim.fromFile) return
  updateState(network, state, (fresh) => {
    fresh.claims = (fresh.claims ?? []).filter((c) => c.secretHash !== claim.secretHash)
  })
}

const claimPayment = (session: Pick<AztecSession, 'address'>, claim: DepositedClaim) =>
  new FeeJuicePaymentMethodWithClaim(session.address, {
    claimAmount: BigInt(claim.claimAmount),
    claimSecret: Fr.fromHexString(claim.claimSecret),
    messageLeafIndex: BigInt(claim.messageLeafIndex),
  })

const waitForClaimMessage = async (network: Network, claim: DepositedClaim) => {
  const ready = await waitForL1ToL2MessageReady(network.node, Fr.fromHexString(claim.messageHash), { timeoutSeconds: 30 * 60 })
  if (!ready) throw new Error('the bridge message did not reach an L2 block in time')
}

/** The message is in a block the node has, but the wallet reads the chain a little behind it: retry until it sees it. */
const retryUntilMessageSeen = async <T>(sendTx: () => Promise<T>): Promise<T> => {
  for (const deadline = Date.now() + 40 * 60_000; ; ) {
    try {
      return await sendTx()
    } catch (error) {
      if (!String(error).includes('No L1 to L2 message found') || Date.now() > deadline) throw error
      console.log('the wallet does not see the message yet; trying again in a minute')
      await new Promise((resolve) => setTimeout(resolve, 60_000))
    }
  }
}

type Estimate = {
  gas: { daGas: bigint; l2Gas: bigint }
  fee: bigint
  feeWithMargin: bigint
  maxFees: { feePerDaGas: bigint; feePerL2Gas: bigint }
}

/** What the transaction costs at the current price, as the wallet would bid it (min fee + 50%), and twice that as the amount to hold. */
const estimateFee = async (network: Network, gas: { daGas: number | bigint; l2Gas: number | bigint }): Promise<Estimate> => {
  const min = await network.node.getCurrentMinFees()
  const bid = (price: bigint) => (price * 3n + 1n) / 2n
  const maxFees = { feePerDaGas: bid(BigInt(min.feePerDaGas)), feePerL2Gas: bid(BigInt(min.feePerL2Gas)) }
  const fee = BigInt(gas.daGas) * maxFees.feePerDaGas + BigInt(gas.l2Gas) * maxFees.feePerL2Gas
  return { gas: { daGas: BigInt(gas.daGas), l2Gas: BigInt(gas.l2Gas) }, fee, feeWithMargin: fee * 2n, maxFees }
}

type Simulated = { gas: { daGas: number; l2Gas: number } } | { error: string }

/** Simulates the deployment without a fee payer's balance. A node that blocks what the simulation reads is reported, not hidden. */
const simulate = async (
  deploy: { simulate: (options: never) => Promise<{ gasUsed?: { totalGas: { daGas: number; l2Gas: number } } }> },
  from: AztecAddress,
  extra: Record<string, unknown> = {},
): Promise<Simulated> => {
  try {
    const result = await deploy.simulate({
      from,
      fee: {},
      skipFeeEnforcement: true,
      skipTxValidation: true,
      includeMetadata: true,
      ...extra,
    } as never)
    if (!result.gasUsed) return { error: 'the simulation returned no gas figure' }
    return { gas: { daGas: Number(result.gasUsed.totalGas.daGas), l2Gas: Number(result.gasUsed.totalGas.l2Gas) } }
  } catch (error) {
    return {
      error: String(error instanceof Error ? error.message : error)
        .split('\n')[0]!
        .slice(0, 300),
    }
  }
}

/**
 * Prints what the deployment costs and what the deployer holds, and decides how it pays: the pending claim (its first transaction
 * claims it) or the balance. Returns the fee options of the first transaction.
 */
const planFee = async (
  network: Network,
  session: Pick<AztecSession, 'address'>,
  state: DeployState,
  simulated: Simulated,
  payer = 'deployer',
) => {
  await settleClaims(network, state)
  const balance = await getFeeJuiceBalance(session.address, network.node)
  const claims = claimsOf(state, session.address)
  for (const other of claims.filter((c) => c.to !== session.address.toString() && !c.fromFile))
    note('a claim is for another address', `${other.to}: \`claim\` sends it`)
  const claim = selectClaim(claims, (c) => c.to === session.address.toString(), 'to the deployer')
  note(payer, session.address.toString())
  note(`Fee Juice balance of the ${payer}`, fj(balance))
  if (claim)
    note(`claim to spend in the first transaction of the ${payer}`, `${fj(BigInt(claim.claimAmount))} (message ${claim.messageHash})`)
  const payment = claim ? { paymentMethod: claimPayment(session, claim) } : {}
  if ('error' in simulated) {
    note('Fee Juice needed', 'unknown: the simulation did not run')
    return { fee: payment, claim }
  }
  const estimate = await estimateFee(network, simulated.gas)
  note('simulated gas', `${simulated.gas.l2Gas} L2, ${simulated.gas.daGas} DA`)
  note('fee at the current price (+50% bid)', fj(estimate.fee))
  note('Fee Juice to hold for it (2x, for price moves)', fj(estimate.feeWithMargin))
  const available = claim ? BigInt(claim.claimAmount) + balance : balance
  const detail = `${fj(available)} available, ${fj(estimate.feeWithMargin)} needed`
  if (available >= estimate.feeWithMargin) check(true, 'the deployer has the Fee Juice', detail)
  else if (send) check(false, 'the deployer has the Fee Juice', detail)
  else warn('the deployer does not have the Fee Juice yet (a send stops here)', detail)
  if (available < estimate.feeWithMargin)
    note(
      'to fund it',
      `\`bridge <amount>\` (an L1 key holding the fee asset), or bridge to ${session.address.toString()} yourself and pass the claim as --claim-file`,
    )
  return { fee: payment, claim }
}

// -------------------------------------------------------------------------------------------------------------------------------
// L1 reads
// -------------------------------------------------------------------------------------------------------------------------------

const l1Client = () => createPublicClient({ transport: http(required('l1-rpc')) })

const programAbi = parseAbi([
  'function l2Program() view returns (bytes32)',
  'function interfold() view returns (address)',
  'function inbox() view returns (address)',
  'function outbox() view returns (address)',
  'function rollupVersion() view returns (uint256)',
  'function allowMockDocuments() view returns (bool)',
  'function expectedParamsHash() view returns (bytes32)',
  'function owner() view returns (address)',
  'function openVmVerifier() view returns (address)',
  'function imageId() view returns (bytes32)',
])
const interfoldOwnerAbi = parseAbi(['function owner() view returns (address)'])
const handlerAbi = parseAbi(['function mintAmount() view returns (uint256)', 'function mint(address recipient)'])
const depositAbi = parseAbi(['function depositToAztecPublic(bytes32 to, uint256 amount, bytes32 secretHash) returns (bytes32, uint256)'])

const attempt = async <T>(read: () => Promise<T>): Promise<{ value: T } | { error: string }> => {
  try {
    return { value: await read() }
  } catch (error) {
    return { error: reason(error) }
  }
}

const waivedReads = (): Set<L1Read> => {
  const given = option('waive-l1-program-checks')
  const names = given ? given.split(',').map((name) => name.trim()) : []
  for (const name of names)
    if (!(L1_READS as readonly string[]).includes(name))
      throw new Error(`--waive-l1-program-checks: unknown read "${name}" (${L1_READS.join(', ')})`)
  return new Set(names as L1Read[])
}

/**
 * The L1 program the L2 contract is wired to: it must have code and no `l2Program` yet, and say what it is wired to. Each read that does not answer
 * fails on the mainnet unless `--waive-l1-program-checks` names it (an L1 program of another shape); the waivers used are shown where the send is confirmed.
 */
const checkL1Program = async (network: Network, program: Address, interfold: Address) => {
  const client = l1Client()
  const chainId = await client.getChainId()
  check(
    chainId === network.l1ChainId,
    'the L1 RPC is the chain the rollup settles on',
    `RPC chain ${chainId}, node L1 chain ${network.l1ChainId}`,
  )
  const code = await client.getCode({ address: program })
  check(code !== undefined && code !== '0x', 'the L1 program has code', program)
  if (!code || code === '0x') return
  const waived = waivedReads()
  const read = (functionName: (typeof programAbi)[number]['name']) =>
    attempt(() => client.readContract({ address: program, abi: programAbi, functionName } as never) as Promise<unknown>)

  /** The value of a read, or undefined when the program does not answer: a failure on the mainnet, a waiver if named, a warning elsewhere. */
  const answer = async (name: L1Read, what: string): Promise<unknown | undefined> => {
    const result = await read(name)
    if ('value' in result) return result.value
    if (!network.mainnet) warn(`${what}: not checked`, `${name}() did not answer`)
    else if (waived.has(name)) {
      warn(`${what}: WAIVED`, `${name}() did not answer`)
      usedWaivers.push(name)
    } else
      check(false, what, `${name}() did not answer (${result.error}); --waive-l1-program-checks=${name} accepts a program of another shape`)
    return undefined
  }

  const l2 = await answer('l2Program', 'the L1 program has no l2Program yet (setL2Program is one-shot)')
  if (l2 !== undefined) check(/^0x0*$/.test(l2 as string), 'the L1 program has no l2Program yet (setL2Program is one-shot)', String(l2))

  const verify = async (name: L1Read, what: string, ok: (value: unknown) => boolean) => {
    const value = await answer(name, what)
    if (value !== undefined) check(ok(value), what, String(value))
  }
  await verify('rollupVersion', "the L1 program's rollup version is the node's", (v) => Number(v) === network.rollupVersion)
  await verify(
    'inbox',
    "the L1 program's Inbox is the node's",
    (v) => getAddress(v as string) === getAddress(network.info.l1ContractAddresses.inboxAddress.toString()),
  )
  await verify(
    'outbox',
    "the L1 program's Outbox is the node's",
    (v) => getAddress(v as string) === getAddress(network.info.l1ContractAddresses.outboxAddress.toString()),
  )

  const bound = await answer('interfold', 'the L1 program says which Interfold it is bound to')
  if (bound !== undefined && !/^0x0*$/.test(bound as string))
    check(getAddress(bound as string) === interfold, 'the L1 program is bound to this Interfold', String(bound))
  else if (bound !== undefined)
    note('the L1 program is not bound to an Interfold yet', 'expected: bindInterfold comes after the DAO registers it')

  if (network.mainnet) {
    await verify('allowMockDocuments', 'the L1 program refuses mock documents', (v) => v === false)
    await verify('expectedParamsHash', 'the L1 program pins param set 3', (v) => String(v).toLowerCase() === MAINNET.paramsHash)
  }
  const owner = await read('owner')
  note('the L1 program owner', 'value' in owner ? String(owner.value) : owner.error)
  const interfoldCode = await client.getCode({ address: interfold })
  check(interfoldCode !== undefined && interfoldCode !== '0x', 'the Interfold has code', interfold)
  const interfoldOwner = await attempt(() => client.readContract({ address: interfold, abi: interfoldOwnerAbi, functionName: 'owner' }))
  note('the Interfold owner', 'value' in interfoldOwner ? String(interfoldOwner.value) : interfoldOwner.error)
}

/** Addresses of the keys of the repo's harnesses and of anvil / hardhat: never the signer of a mainnet contract. */
const DEV_MNEMONICS = [
  'test test test test test test test test test test test junk',
  'legal winner thank year wave sausage worth useful legal winner thank yellow',
]
const isDevKeyAddress = (address: Address) =>
  DEV_MNEMONICS.some((mnemonic) =>
    Array.from({ length: 20 }, (_, addressIndex) => mnemonicToAccount(mnemonic, { addressIndex }).address).some((dev) => dev === address),
  )

// -------------------------------------------------------------------------------------------------------------------------------
// crisp
// -------------------------------------------------------------------------------------------------------------------------------

/** The hash and block of a mined deployment from its receipt. A receipt without a block is not a deployment that can be recorded. */
const inclusion = (receipt: { txHash: { toString(): string }; blockNumber?: unknown; blockHash?: { toString(): string } }) => {
  if (receipt.blockNumber === undefined)
    throw new Error(`The receipt of ${receipt.txHash.toString()} has no block number: look the transaction up on the node before going on`)
  return {
    txHash: receipt.txHash.toString(),
    blockNumber: Number(receipt.blockNumber),
    ...(receipt.blockHash ? { blockHash: receipt.blockHash.toString() } : {}),
  }
}

const printInclusion = (included: { txHash: string; blockNumber: number; blockHash?: string }) => {
  console.log(`transaction ${included.txHash}`)
  console.log(
    `included in block ${included.blockNumber}${included.blockHash ? ` (${included.blockHash})` : ''} (the block as the node reported it when the wallet saw the transaction; \`status\` lists it again)`,
  )
}

const toolVersion = (command: string, args: string[]) => {
  try {
    return execFileSync(command, args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] })
      .trim()
      .split('\n')[0]!
  } catch {
    return 'unavailable'
  }
}

/** What the hashes depend on: the digest of the circuit sources (`scripts/circuit-sources.mjs`, which includes the pinned Interfold release), the preset and the compilers. */
const vkCacheKey = (preset: string) => ({
  digest: (
    JSON.parse(
      execFileSync(
        'node',
        [
          '--input-type=module',
          '-e',
          "import { circuitSourcesDigest } from './scripts/circuit-sources.mjs'; console.log(JSON.stringify(circuitSourcesDigest()))",
        ],
        { cwd: REPO, encoding: 'utf8' },
      ),
    ) as { digest: string }
  ).digest,
  preset,
  bb: toolVersion('bb', ['--version']),
  nargo: toolVersion('nargo', ['--version']),
})

const trackedChanges = () => execFileSync('git', ['status', '--porcelain', '--untracked-files=no'], { cwd: REPO, encoding: 'utf8' })

/**
 * Runs `command` (in its own process group, with the compile it starts) and returns its stdout. Every tracked file it changed is put back whatever way it ends (the compile
 * rewrites `circuits/lib/src/preset.nr` and the generated verifiers): an error, or SIGINT / SIGTERM, which stop the whole group first and exit with 130 / 143 once the
 * files are back. Files that were already modified are left alone. (SIGKILL cannot be answered: `git restore circuits/lib/src/preset.nr` then.)
 */
const runRestoringTrackedFiles = async (command: string, args: string[], cwd: string): Promise<string> => {
  const before = trackedChanges()
  const restore = () => {
    const changed = newlyModifiedFiles(before, trackedChanges())
    if (changed.length > 0) execFileSync('git', ['checkout', '--', ...changed], { cwd: REPO, stdio: 'ignore' })
  }
  const child = spawn(command, args, { cwd, stdio: ['ignore', 'pipe', 'inherit'], detached: true })
  let stdout = ''
  child.stdout.setEncoding('utf8').on('data', (chunk: string) => (stdout += chunk))
  const exited = new Promise<number | null>((resolveExit, reject) => {
    child.once('error', reject)
    child.once('close', (code) => resolveExit(code))
  })
  // SIGTERM for both: a background shell hands its children SIGINT as ignored, and SIGTERM is never.
  const stopGroup = (signal: 'SIGTERM' | 'SIGKILL') => {
    try {
      process.kill(-child.pid!, signal)
    } catch {
      // already gone
    }
  }
  const onSignal = (code: number) => {
    stopGroup('SIGTERM')
    const forced = setTimeout(() => stopGroup('SIGKILL'), 10_000)
    void exited
      .then(
        () => undefined,
        () => undefined,
      )
      .then(() => {
        clearTimeout(forced)
        stopGroup('SIGKILL')
        restore()
        process.exit(code)
      })
  }
  const onInt = () => onSignal(130)
  const onTerm = () => onSignal(143)
  process.on('SIGINT', onInt)
  process.on('SIGTERM', onTerm)
  try {
    const code = await exited
    if (code !== 0) throw new Error(`\`${command} ${args.join(' ')}\` exited with ${code}`)
    return stdout
  } finally {
    process.off('SIGINT', onInt)
    process.off('SIGTERM', onTerm)
    restore()
  }
}

const VK_CACHE = join(E2E_DIR, '.work', 'vk-cache.json')

/**
 * The two hashes `pnpm base-vk-hashes <preset>` prints. It compiles the circuits (10 to 15 minutes) and rewrites tracked files, which are put back. A derivation made
 * for the same circuit-source digest, preset and compilers is reused (`--fresh-vk` derives again).
 */
const deriveVkHashes = async (preset: string): Promise<{ encryption: string; crisp: string; from: string }> => {
  const key = vkCacheKey(preset)
  const label = `circuit sources ${key.digest.slice(0, 12)}, ${key.bb}, ${key.nargo}`
  if (flags['fresh-vk'] !== true) {
    const hit = cachedVkHashes(existsSync(VK_CACHE) ? readFileSync(VK_CACHE, 'utf8') : undefined, key)
    if (hit) return { encryption: hit.encryption, crisp: hit.crisp, from: `cached derivation of ${hit.derivedAt}, ${label}` }
  }
  const out = await runRestoringTrackedFiles('node', ['scripts/base-vk-hashes.mjs', preset], paths.sdkPkg)
  const hashes = JSON.parse(out.slice(out.indexOf('{'))) as { encryption: string; crisp: string }
  mkdirSync(dirname(VK_CACHE), { recursive: true })
  writeFileSync(VK_CACHE, json({ key, hashes, derivedAt: new Date().toISOString() }))
  return { ...hashes, from: `derived now, ${label}` }
}

/** The mainnet constants of the vendored ZKPassport verifier: a second source for the registry and the rollup version. */
const vendoredMainnetConstants = () => {
  const source = readFileSync(
    join(REPO, 'extensions', 'aztec', 'contracts', 'vendor', 'zkpassport', 'verifier', 'src', 'verify.nr'),
    'utf8',
  )
  const registry = /global MAINNET_REGISTRY_ADDRESS: AztecAddress = AztecAddress::from_field\(\s*(0x[0-9a-f]+)/.exec(source)?.[1]
  const version = /global MAINNET_VERSION: Field = (\d+)/.exec(source)?.[1]
  return { registry, version: version ? Number(version) : undefined }
}

const publicKeyOf = async (
  pinned?: string,
): Promise<{ key: Hex; signer?: Address; chainId?: number; program?: Address; source: string }> => {
  const given = option('signer-public-key')
  const serverUrl = option('server-url')
  if (given && serverUrl) throw new Error('Give the availability signer public key or the CRISP server URL, not both')
  if (given) return { key: given as Hex, source: 'flag' }
  if (!serverUrl && pinned) return { key: pinned as Hex, source: 'mainnet-inputs.json' }
  if (!serverUrl)
    throw new Error(
      '--signer-public-key or --server-url is required (the availability signer: the CRISP server PRIVATE_KEY, as GET /voting/remote-input/config reports it)',
    )
  const config = await getRemoteInputConfig(serverUrl.replace(/\/$/, ''))
  return {
    key: config.signer_public_key,
    signer: config.signer,
    chainId: config.chain_id,
    program: config.program,
    source: `${serverUrl} (chain ${config.chain_id}, program ${config.program})`,
  }
}

const normalizePublicKey = (value: Hex): Hex => {
  if (!isHex(value, { strict: true })) throw new Error('A public key is 0x-prefixed hex (x || y)')
  const bytes = hexToBytes(value)
  const key = bytes.length === 65 && bytes[0] === 4 ? bytes.slice(1) : bytes
  if (key.length !== 64) throw new Error('A public key is an uncompressed secp256k1 key: 64 bytes (x || y), or 65 with the 04 prefix')
  return bytesToHex(key)
}

const parseAztecAddress = (value: string, what: string) => {
  try {
    return AztecAddress.fromStringUnsafe(value)
  } catch {
    throw new Error(`${what} is not an Aztec address: ${value}`)
  }
}

const buildCrispParams = async (
  network: Network,
  l1Program: Address,
): Promise<{ params: DeployParams; vkSource: string; domain: string }> => {
  const nonMainnetOnly = ['zkpassport-domain', 'registry', 'preset', 'vk-hashes'] as const
  if (network.mainnet) {
    for (const name of nonMainnetOnly)
      if (option(name) !== undefined)
        throw new Error(`--${name} / ${OPTIONS[name].env} is for networks other than the mainnet: the mainnet value is fixed`)
    if (flags['allow-mock-documents']) throw new Error('--allow-mock-documents is for networks other than the mainnet')
  }
  const preset = network.mainnet ? MAINNET.preset : (option('preset') ?? 'insecure-64')
  if (preset !== 'insecure-64' && preset !== 'secure-8192') throw new Error('--preset is insecure-64 or secure-8192')

  const interfold = getAddress(network.mainnet ? (option('interfold') ?? MAINNET.interfold) : required('interfold'))
  const pins = INPUTS.crispAztec
  const { key, signer, chainId, program, source } = await publicKeyOf(network.mainnet ? pins.availabilitySignerPublicKey : undefined)
  const signerPublicKey = normalizePublicKey(key)
  if (network.mainnet)
    check(
      signerPublicKey === normalizePublicKey(pins.availabilitySignerPublicKey as Hex),
      'the availability signer is the reviewed one (mainnet-inputs.json)',
      publicKeyToAddress(`0x04${signerPublicKey.slice(2)}`),
    )
  // The server signs the attestations the contract checks: before a send on the mainnet the running server must say it is that signer, on this chain and program.
  if (network.mainnet && send && !option('server-url')) {
    const evidence = await offlineSignerEvidence(network)
    if (!evidence.ok)
      throw new Error(
        `A mainnet send needs the availability signer checked: --server-url <CRISP server> (its GET /voting/remote-input/config must report the pinned signer), or, while the server has no Aztec contract to serve that from, \`check-signer\` run where the server key is (then --signer-checked-offline <evidence>, or the record it writes on this machine). ${evidence.reason}`,
      )
    usedWaivers.push(
      `availability signer checked offline (a signature of the pinned key's public key by the server key, ${evidence.description})`,
    )
  }
  const validity = reviewed(network.mainnet, 'validity-seconds', pins.zkpassportValiditySeconds, sameNumber)
  if (network.mainnet && validity === undefined)
    throw new Error(
      'mainnet-inputs.json has no zkpassportValiditySeconds: it is immutable and the server FEE_ZKPASSPORT_VALIDITY_SECONDS must equal it',
    )

  const domain = network.mainnet ? MAINNET.zkpassportDomain : (option('zkpassport-domain') ?? ZKPASSPORT_DOMAIN)
  // The registry is an immutable constructor argument and the contract's registrations read it from the node: one that does not exist on the
  // network leaves every registration failing with "No contract is deployed at …". The local network's registry is only the default on a local L1.
  const localL1 = network.l1ChainId === 31337
  if (!network.mainnet && !localL1 && option('registry') === undefined) {
    throw new Error(
      '--registry is required on a network other than the mainnet and a local one: the default is the local network registry, which does not exist there ' +
        "(the Aztec testnet's is ZKPassport's TESTNET_REGISTRY_ADDRESS, 0x019de2b2…0f30)",
    )
  }
  const registry = network.mainnet
    ? parseAztecAddress(MAINNET.registry, 'the mainnet registry')
    : parseAztecAddress(option('registry') ?? LOCAL_NETWORK_REGISTRY_ADDRESS.toString(), '--registry')
  const circuitsVersion = packCircuitVersion(MAINNET.circuitsVersion)

  let vk: { encryption: string; crisp: string }
  let vkSource: string
  const given = option('vk-hashes')
  if (given) {
    const [encryption, crisp] = given.split(',')
    if (!encryption || !crisp) throw new Error('--vk-hashes is <encryption>,<crisp>')
    vk = { encryption, crisp }
    vkSource = 'given'
  } else {
    console.log(
      `verification-key hashes of ${preset}: the cache is used when the circuit sources and compilers are the same; otherwise pnpm base-vk-hashes ${preset} compiles the circuits (10 to 15 minutes); --fresh-vk forces that`,
    )
    const derived = await deriveVkHashes(preset)
    vk = derived
    vkSource = `${preset}: ${derived.from}`
  }

  const params: DeployParams = {
    l1Program,
    interfold,
    domainSeparator: domainSeparator(network.l1ChainId, l1Program),
    availabilitySignerPublicKey: signerPublicKey,
    encryptionVkHash: BigInt(vk.encryption),
    crispVkHash: BigInt(vk.crisp),
    zkpassportDomainHash: domainHash(domain),
    zkpassportCircuitVersion: circuitsVersion,
    zkpassportValiditySeconds: BigInt(validity ?? ZKPASSPORT_VALIDITY_SECONDS),
    zkpassportRegistry: registry,
    allowMockDocuments: network.mainnet ? false : flags['allow-mock-documents'] === true,
  }
  note('availability signer public key from', source)
  const signerAddress = publicKeyToAddress(`0x04${signerPublicKey.slice(2)}`)
  // With a server on the mainnet, every field is required: a response that leaves one out must not pass by silence.
  const fromServer = source !== 'flag' && source !== 'mainnet-inputs.json'
  if (network.mainnet && fromServer) {
    // `null` is as absent as `undefined`: a JSON server that leaves a field null must not pass either.
    check(signer !== undefined && signer !== null, 'the server reports its signer address')
    check(chainId !== undefined && chainId !== null, 'the server reports its L1 chain id')
    check(program !== undefined && program !== null, 'the server reports its L1 program')
  }
  if (signer !== undefined && signer !== null)
    check(getAddress(signer) === signerAddress, 'the server reports the signer of that public key', `${signer} / ${signerAddress}`)
  // The server signs attestations under its own (chain, program) domain: a server wired to another chain or program (a staging one) is the wrong signer.
  if (chainId !== undefined && chainId !== null)
    check(chainId === network.l1ChainId, 'the server serves this L1 chain', `server chain ${chainId}, node L1 chain ${network.l1ChainId}`)
  if (program !== undefined && program !== null)
    check(getAddress(program) === l1Program, 'the server serves this L1 program', `server program ${program}, --l1-program ${l1Program}`)
  check((await network.node.getContract(params.zkpassportRegistry)) !== undefined, 'the ZKPassport registry has a contract on this node', params.zkpassportRegistry.toString())
  if (network.mainnet) check(!isDevKeyAddress(signerAddress), 'the availability signer is not a well-known development key', signerAddress)
  note(
    'constructor values',
    json({
      l1Program,
      interfold,
      ballotAndAvailabilityDomainSeparator: params.domainSeparator,
      availabilitySigner: signerAddress,
      encryptionVkHash: toHex(params.encryptionVkHash, { size: 32 }),
      crispVkHash: toHex(params.crispVkHash, { size: 32 }),
      zkpassportDomain: domain,
      zkpassportDomainHash: toHex(params.zkpassportDomainHash, { size: 32 }),
      zkpassportCircuitVersion: toHex(params.zkpassportCircuitVersion, { size: 32 }),
      zkpassportValiditySeconds: params.zkpassportValiditySeconds,
      zkpassportRegistry: params.zkpassportRegistry.toString(),
      allowMockDocuments: params.allowMockDocuments,
      verificationKeys: vkSource,
    }),
  )
  return { params, vkSource, domain }
}

/** The reviewed file must agree with itself and with the protocol facts in this file; a hand edit that breaks one fails before anything else runs. */
const checkInputsFile = () => {
  const c = INPUTS.crispAztec
  const f = INPUTS.crispFpc
  const same = (a: string, b: string) => a.toLowerCase() === b.toLowerCase()
  const signerAddress = (key: string) => publicKeyToAddress(`0x04${normalizePublicKey(key as Hex).slice(2)}`)
  check(same(c.interfold, MAINNET.interfold), 'mainnet-inputs.json: the Interfold is the mainnet one', c.interfold)
  check(
    same(c.zkpassportRegistry, MAINNET.registry),
    'mainnet-inputs.json: the registry is the ZKPassport mainnet registry',
    c.zkpassportRegistry,
  )
  check(c.zkpassportDomain === MAINNET.zkpassportDomain, 'mainnet-inputs.json: the ZKPassport domain', c.zkpassportDomain)
  check(c.zkpassportCircuitsVersion === MAINNET.circuitsVersion, 'mainnet-inputs.json: the circuits version', c.zkpassportCircuitsVersion)
  check(
    c.vkHashes.preset === MAINNET.preset,
    'mainnet-inputs.json: the verification-key hashes are those of secure-8192',
    c.vkHashes.preset,
  )
  check(
    getAddress(signerAddress(c.availabilitySignerPublicKey)) === getAddress(c.availabilitySignerAddress),
    'mainnet-inputs.json: the availability signer address is that of its public key',
    c.availabilitySignerAddress,
  )
  check(
    getAddress(signerAddress(f.ticketSignerPublicKey)) === getAddress(f.ticketSignerAddress),
    'mainnet-inputs.json: the ticket signer address is that of its public key',
    f.ticketSignerAddress,
  )
  check(
    getAddress(signerAddress(f.adminSigningPublicKey)) === getAddress(f.adminSignerAddress),
    'mainnet-inputs.json: the admin signer address is that of its public key',
    f.adminSignerAddress,
  )
  check(
    c.availabilitySignerPublicKey.toLowerCase() !== f.ticketSignerPublicKey.toLowerCase(),
    'the availability signer and the fee ticket signer are different keys',
  )
  check(
    BigInt(f.maxL2Gas) === BigInt(FPC_GAS_CAPS.l2Gas) && BigInt(f.maxDaGas) === BigInt(FPC_GAS_CAPS.daGas),
    'mainnet-inputs.json: the policy gas caps are the documented ones',
    `${f.maxL2Gas} L2, ${f.maxDaGas} DA`,
  )
}

const checkDeployer = (deployer: AztecAddress) =>
  check(
    deployer.toString().toLowerCase() === INPUTS.deployer.toLowerCase(),
    'the deployer is the reviewed one (mainnet-inputs.json)',
    deployer.toString(),
  )

/**
 * The address a deployment will have, against the reviewed one. An empty pin (the L1 program does not exist yet) is a warning in a dry run, and stops a send:
 * the address is what the L1 program is wired to and what the apps and the server are configured with.
 */
const checkPinnedAddress = (what: string, address: AztecAddress, pin: string, l1ProgramPin?: string) => {
  if (pin === '' || l1ProgramPin === '') {
    if (send)
      throw new Error(
        `mainnet-inputs.json has no reviewed ${pin === '' ? `${what} address` : 'L1 program'} yet: pin it (with the address this dry run prints) in a reviewed commit before the send`,
      )
    warn(`the ${what} address is not pinned in mainnet-inputs.json`, 'a send needs it (and the L1 program) pinned in a reviewed commit')
    return
  }
  check(
    address.toString().toLowerCase() === pin.toLowerCase(),
    `the ${what} address is the reviewed one (mainnet-inputs.json)`,
    address.toString(),
  )
}

const crispMainnetChecks = async (network: Network, params: DeployParams, l1Program: Address, vkSource: string, domain: string) => {
  const vendored = vendoredMainnetConstants()
  check(
    vendored.registry?.toLowerCase() === MAINNET.registry && vendored.version === MAINNET.rollupVersion,
    "the pinned registry and rollup version are the vendored verifier's",
    `${vendored.registry}, ${vendored.version}`,
  )
  check(
    network.rollupVersion === MAINNET.rollupVersion && network.l1ChainId === MAINNET.l1ChainId,
    'the node is the Aztec mainnet',
    `L1 chain ${network.l1ChainId}, rollup version ${network.rollupVersion}`,
  )
  check(
    getAddress(network.info.l1ContractAddresses.inboxAddress.toString()) === getAddress(MAINNET.inbox),
    "the node's Inbox is the pinned one",
    network.info.l1ContractAddresses.inboxAddress.toString(),
  )
  check(
    getAddress(network.info.l1ContractAddresses.outboxAddress.toString()) === getAddress(MAINNET.outbox),
    "the node's Outbox is the pinned one",
    network.info.l1ContractAddresses.outboxAddress.toString(),
  )

  check(params.allowMockDocuments === false, 'allow_mock_documents is false')
  check(
    params.zkpassportRegistry.toString().toLowerCase() === MAINNET.registry,
    'the registry is the ZKPassport mainnet registry',
    params.zkpassportRegistry.toString(),
  )
  const registry = await network.node.getContract(params.zkpassportRegistry)
  check(
    registry !== undefined,
    'the registry is deployed on this network',
    registry ? `class ${registry.currentContractClassId.toString()}` : 'not found',
  )
  check(
    params.zkpassportCircuitVersion === 0x17n << 224n,
    'the circuits version is 0.23.0 packed',
    toHex(params.zkpassportCircuitVersion, { size: 32 }),
  )
  check(
    domain === MAINNET.zkpassportDomain && params.zkpassportDomainHash === domainHash(MAINNET.zkpassportDomain),
    'the ZKPassport domain hash is that of poll.theinterfold.com',
    toHex(params.zkpassportDomainHash, { size: 32 }),
  )
  check(params.interfold.toLowerCase() === MAINNET.interfold.toLowerCase(), 'the Interfold is the mainnet one', params.interfold)
  check(
    params.zkpassportValiditySeconds > 0n && params.zkpassportValiditySeconds <= MAINNET.maxValiditySeconds,
    'the validity period is within 7 days',
    `${params.zkpassportValiditySeconds} s`,
  )

  const [, , ballotSeparator, availabilitySeparator] = sharedDeployArguments(params)
  const expectedSeparator = domainSeparator(1, l1Program)
  check(
    bytesToHex(Uint8Array.from(ballotSeparator)) === expectedSeparator &&
      bytesToHex(Uint8Array.from(availabilitySeparator)) === expectedSeparator,
    'both EIP-712 separators are domainSeparator(1, the L1 program)',
    expectedSeparator,
  )

  check(
    `0x${params.encryptionVkHash.toString(16).padStart(64, '0')}` === INPUTS.crispAztec.vkHashes.encryption.toLowerCase() &&
      `0x${params.crispVkHash.toString(16).padStart(64, '0')}` === INPUTS.crispAztec.vkHashes.crisp.toLowerCase(),
    `the verification-key hashes are the documented secure-8192 ones (${vkSource})`,
    `${toHex(params.encryptionVkHash, { size: 32 })}, ${toHex(params.crispVkHash, { size: 32 })}`,
  )
}

/**
 * The admin's signature, from outside: shows the outer hash and the digest to sign, then reads `r ‖ s` at the prompt, or from `--signature-file` (the request goes to
 * `<file>.request`, and the file is polled: for a signer on another machine). The account's provider verifies what comes back before the transaction goes on.
 */
const signatureFromTheSigner = (what: string, details: string[], signer: Address): ExternalSign => {
  let asked = false
  return async ({ outerHash, digest }) => {
    // One call, one signature: the text below describes this call only, so a second request in the same run is refused.
    if (asked) throw new Error('A second signature was requested in one run: nothing more is signed here')
    asked = true
    const file = option('signature-file')
    console.log(`\nSIGN ${what}\n${details.map((line) => `  ${line}`).join('\n')}`)
    console.log(
      `  outer hash  ${outerHash}\n  digest      ${digest}   (sha256 of the outer hash: what the signer signs, raw, no message prefix)`,
    )
    console.log(
      `  on the machine that holds the key of ${signer}:\n    ADMIN_SIGNER_KEY=… pnpm -C extensions/aztec/e2e sign-admin-hash ${outerHash} --expect ${signer}\n`,
    )
    if (file) {
      rmSync(file, { force: true })
      writeFileSync(`${file}.request`, `${json({ outerHash, digest, signer, what, details })}\n`)
      console.log(
        `waiting for the signature (r ‖ s hex) in ${file} (up to 30 minutes); write it whole, e.g. \`sign-admin-hash … > ${file}.tmp && mv ${file}.tmp ${file}\``,
      )
      // A file that exists is not a file that is finished: wait for a complete 64 or 65 byte hex.
      for (const deadline = Date.now() + 30 * 60_000; Date.now() < deadline; ) {
        const complete = existsSync(file) ? completeSignatureText(readFileSync(file, 'utf8')) : undefined
        if (complete) return complete
        await new Promise((resolve) => setTimeout(resolve, 2_000))
      }
      throw new Error('No complete signature arrived in time: nothing was sent')
    }
    if (!process.stdin.isTTY) throw new Error('No terminal to read the signature from: use --signature-file')
    const rl = createInterface({ input: process.stdin, output: process.stdout })
    try {
      return await rl.question('Signature (r ‖ s, 64 bytes hex): ')
    } finally {
      rl.close()
    }
  }
}

const signerCheckRecordPath = () => resolve(option('signer-check-record') ?? join(E2E_DIR, '.work', 'signer-check.json'))

/** The network and the pinned key an attestation of the availability signer names. */
const signerCheckContext = (rollupVersion: number) => ({
  chainId: MAINNET.l1ChainId,
  rollupVersion,
  publicKey: normalizePublicKey(INPUTS.crispAztec.availabilitySignerPublicKey as Hex),
})

/**
 * Whether the pinned availability signer was checked against the real server key: the evidence given (`--signer-checked-offline`) or the record `check-signer` wrote here
 * must carry a signature, by the pinned key, of the message naming this network, the pinned key, the purpose and a recent day. The reason it is not (never what would pass)
 * is returned for the refusal.
 */
const offlineSignerEvidence = async (network: Network): Promise<{ ok: true; description: string } | { ok: false; reason: string }> => {
  const context = signerCheckContext(network.rollupVersion)
  const given = option('signer-checked-offline')
  const path = signerCheckRecordPath()
  let evidence = given
  let from = 'given'
  if (!evidence && existsSync(path)) {
    const record = JSON.parse(readFileSync(path, 'utf8')) as { evidence?: string; checkedAt?: string; source?: string }
    evidence = record.evidence
    from = `record ${path}, ${record.source}`
  }
  if (!evidence) return { ok: false, reason: '' }
  try {
    const { date } = await verifySignerCheckEvidence(evidence, context)
    return { ok: true, description: `${from}, ${date}` }
  } catch (error) {
    if (given) throw error
    return { ok: false, reason: `(The record at ${path}: ${(error as Error).message})` }
  }
}

const commands: Record<string, () => Promise<void>> = {
  /**
   * Offline: derives the uncompressed secp256k1 public key from the server's key in memory (never printed) and compares it with `availabilitySignerPublicKey` of
   * mainnet-inputs.json. Run it where the key is: on the host through the secrets loader (`--key-env PRIVATE_KEY`), or anywhere with the aws CLI (`--ssm-parameter`).
   */
  async 'check-signer'() {
    const envName = option('key-env')
    const parameter = option('ssm-parameter')
    if (!!envName === !!parameter)
      throw new Error('usage: pnpm deploy:aztec-mainnet check-signer (--key-env <VARIABLE> | --ssm-parameter <name>)')
    let raw = envName
      ? process.env[envName]
      : execFileSync(
          'aws',
          ['ssm', 'get-parameter', '--with-decryption', '--name', parameter!, '--query', 'Parameter.Value', '--output', 'text'],
          {
            encoding: 'utf8',
            stdio: ['ignore', 'pipe', 'pipe'],
          },
        )
    if (!raw?.trim()) throw new Error(envName ? `${envName} is not set` : `${parameter} is empty`)
    raw = raw.trim()
    const account = privateKeyToAccount((raw.startsWith('0x') ? raw : `0x${raw}`) as Hex)
    raw = ''
    const derived = normalizePublicKey(account.publicKey)
    const c = INPUTS.crispAztec
    const matches = derived === normalizePublicKey(c.availabilitySignerPublicKey as Hex)
    note(
      'the key of the server',
      `${account.address} (from ${envName ? `$${envName}` : `SSM ${parameter}`}; the key itself is not printed)`,
    )
    note('the pinned availability signer', `${c.availabilitySignerAddress} (mainnet-inputs.json)`)
    check(matches, 'the server key derives the pinned availability signer public key')
    check(getAddress(account.address) === getAddress(c.availabilitySignerAddress), 'and its address is the pinned one')
    requireChecks()
    // Evidence, not a claim: the server key signs a message that names this network, the pinned public key, the purpose and the day. `crisp --send` verifies that
    // the signature recovers the pinned key, which only the holder of the key can make.
    const date = utcDate(new Date())
    const context = signerCheckContext(MAINNET.rollupVersion)
    const evidence = signerCheckEvidence(date, await account.signMessage({ message: signerCheckMessage(context, date) }))
    const path = signerCheckRecordPath()
    mkdirSync(dirname(path), { recursive: true })
    writeFileSync(
      path,
      json({
        evidence,
        checkedAt: new Date().toISOString(),
        source: envName ? `$${envName} on ${hostname()}` : `SSM ${parameter} on ${hostname()}`,
      }),
    )
    console.log(
      `MATCH. The server key signed the attestation of ${date}:\n${evidence}\nrecorded in ${path}; on another machine pass it as --signer-checked-offline to \`crisp --send\` (it is good for ${SIGNER_CHECK_MAX_AGE_DAYS} days)`,
    )
  },

  async init() {
    const network = await connectNetwork()
    const path = statePath(network)
    if (existsSync(path)) throw new Error(`${path} exists`)
    const state: DeployState = {
      account: { secret: Fr.random().toString(), salt: Fr.random().toString(), signingKey: Fq.random().toString() },
    }
    lockState(network)
    writeState(network, state)
    const session = await connect(network, state, false)
    try {
      console.log(`state: ${path} (keys of the deployer: keep it private, and back it up before bridging anything to it)`)
      console.log(`deployer account: ${session.address.toString()}`)
    } finally {
      await session.stop()
    }
  },

  async status() {
    const network = await connectNetwork()
    const state = loadState(network)
    const session = await connect(network, state, false)
    try {
      note(
        'network',
        `L1 chain ${network.l1ChainId}, rollup version ${network.rollupVersion}, node ${network.nodeVersion}${network.mainnet ? ' (Aztec mainnet)' : ''}`,
      )
      note('deployer', session.address.toString())
      note('Fee Juice balance of the deployer', fj(await getFeeJuiceBalance(session.address, network.node)))
      await settleClaims(network, state)
      const claims = claimsOf(state, session.address)
      note('claims', claims.length === 0 ? 'none' : '')
      for (const claim of claims)
        console.log(
          `       ${fj(BigInt(claim.claimAmount))} to ${claim.to}: ${isDeposited(claim) ? `message ${claim.messageHash}` : `NO DEPOSIT RECORDED (secret hash ${claim.secretHash})`}`,
        )
      for (const [name, deployed] of [
        ['CrispAztec', state.crisp],
        ['CrispFpc', state.fpc],
        ['FPC admin account', state.fpcAdmin],
      ] as const)
        note(
          name,
          deployed
            ? `${deployed.address} (class ${deployed.classId})${deployed.blockNumber === undefined ? '' : `, block ${deployed.blockNumber}, transaction ${deployed.txHash}`}`
            : 'not deployed by this state',
        )
    } finally {
      await session.stop()
    }
  },

  async bridge() {
    const amount = positionals[1]
    if (!amount && flags.mint !== true)
      throw new Error(
        "usage: pnpm deploy:aztec-mainnet bridge <amount in Fee Juice> [--send]   (or --mint on a test network: the faucet's fixed 1000 FJ)",
      )
    const network = await connectNetwork()
    if (send) lockState(network)
    const state = loadState(network)
    const { l1ChainId } = network
    const mint = flags.mint === true
    if (mint && network.mainnet)
      throw new Error('--mint is the faucet of a test network; the mainnet bridge spends the L1 fee asset the key holds')
    const key = option('l1-private-key')
    const keyHex = key ? ((key.startsWith('0x') ? key : `0x${key}`) as Hex) : undefined
    if (!keyHex) throw new Error(`--l1-private-key (${OPTIONS['l1-private-key'].env}) is required: ${OPTIONS['l1-private-key'].help}`)
    const account = privateKeyToAccount(keyHex)
    // Test networks only: `L1_GAS_PRICE` (wei) pins the fee of every L1 transaction of this command, for a testnet whose gas rules ask for it
    // (Sepolia's is 50000000). The Aztec mainnet's bridge always takes the node's estimate.
    const pinnedGasPrice = !network.mainnet && process.env.L1_GAS_PRICE ? BigInt(process.env.L1_GAS_PRICE) : undefined
    const chain =
      pinnedGasPrice !== undefined
        ? defineChain({
            id: l1ChainId,
            name: `l1-${l1ChainId}`,
            nativeCurrency: { name: 'Ether', symbol: 'ETH', decimals: 18 },
            rpcUrls: { default: { http: [required('l1-rpc')] } },
            fees: { estimateFeesPerGas: async () => ({ maxFeePerGas: pinnedGasPrice, maxPriorityFeePerGas: 1_000_000n }) },
          })
        : ([mainnet, sepolia, foundry].find((c) => c.id === l1ChainId) ??
          defineChain({
            id: l1ChainId,
            name: `l1-${l1ChainId}`,
            nativeCurrency: { name: 'Ether', symbol: 'ETH', decimals: 18 },
            rpcUrls: { default: { http: [required('l1-rpc')] } },
          }))
    const l1 = createWalletClient({ account, chain, transport: http(required('l1-rpc')) }).extend(publicActions)
    const session = await connect(network, state, false)
    try {
      const rpcChain = await l1.getChainId()
      check(rpcChain === l1ChainId, 'the L1 RPC is the chain the rollup settles on', `RPC chain ${rpcChain}, node L1 chain ${l1ChainId}`)
      requireChecks()
      await settleClaims(network, state)
      const unresolved = (state.claims ?? []).filter((claim) => !isDeposited(claim))
      check(
        unresolved.length === 0,
        'no earlier bridge is unresolved',
        unresolved.map((claim) => `secret hash ${claim.secretHash}`).join('; ') +
          (unresolved.length ? ' (its deposit may still land: wait for it, or `forget <secret hash>` if it was never sent)' : ''),
      )
      const unspent = (state.claims ?? []).filter(isDeposited)
      if (unspent.length > 0) note('unspent claims already in the state', `${unspent.length}: \`status\` lists them, \`--claim\` picks one`)

      const feeAsset = getAddress(network.info.l1ContractAddresses.feeJuiceAddress.toString())
      const portal = getAddress(network.info.l1ContractAddresses.feeJuicePortalAddress.toString())
      const handler = network.info.l1ContractAddresses.feeAssetHandlerAddress
      const balanceRead = await attempt(
        () => l1.readContract({ address: feeAsset, abi: erc20Abi, functionName: 'balanceOf', args: [account.address] }) as Promise<bigint>,
      )
      if ('error' in balanceRead)
        throw new Error(`Cannot read the fee asset ${feeAsset} on this L1 RPC (${balanceRead.error}): is it the chain the node settles on?`)
      const holds = balanceRead.value
      let wanted: bigint
      if (mint) {
        if (!handler || handler.isZero()) throw new Error('this network has no fee asset faucet')
        wanted = (await l1.readContract({ address: getAddress(handler.toString()), abi: handlerAbi, functionName: 'mintAmount' })) as bigint
      } else wanted = BigInt(amount!) * FJ
      const target = option('to')
      const to = target ? parseAztecAddress(target, '--to') : session.address
      note('to', `${to.toString()}${to.equals(session.address) ? ' (the deployer)' : ''}`)
      note('portal', portal)
      note('L1 account', account.address)
      note('L1 fee asset balance', `${fj(holds)} of ${feeAsset}`)
      note('amount', `${fj(wanted)}${mint ? ' (the faucet mints it first)' : ''}`)
      check(mint || holds >= wanted, 'the L1 account holds the amount', fj(holds))
      requireChecks()
      if (!send) return dryRunNote()
      await confirmSend(confirmation('bridge', network, `${fj(wanted)} to ${to.toString()}`), network)

      const mined = async (hash: Hex) => {
        const receipt = await l1.waitForTransactionReceipt({ hash, timeout: 10 * 60_000 })
        if (receipt.status !== 'success') throw new Error(`L1 transaction ${hash} reverted`)
        return receipt
      }
      if (mint)
        await mined(
          await l1.writeContract({
            address: getAddress(handler!.toString()),
            abi: handlerAbi,
            functionName: 'mint',
            args: [account.address],
          }),
        )
      const allowance = (await l1.readContract({
        address: feeAsset,
        abi: erc20Abi,
        functionName: 'allowance',
        args: [account.address, portal],
      })) as bigint
      if (allowance < wanted)
        await mined(await l1.writeContract({ address: feeAsset, abi: erc20Abi, functionName: 'approve', args: [portal, wanted] }))
      // The secret is made here and saved right before the deposit is sent (nothing before it, the mint and the approval, depends on it): the deposit
      // can land after a timeout or a crash, and without the secret it cannot be claimed.
      const secret = Fr.random()
      const claim: Claim = {
        secretHash: (await computeSecretHash(secret)).toString(),
        claimSecret: secret.toString(),
        claimAmount: wanted.toString(),
        to: to.toString(),
        fromBlock: (await l1.getBlockNumber()).toString(),
      }
      updateState(network, state, (fresh) => {
        fresh.claims = [...(fresh.claims ?? []), claim]
      })
      const patch = (change: (entry: Claim) => void) =>
        updateState(network, state, (fresh) => {
          const entry = fresh.claims?.find((c) => c.secretHash === claim.secretHash)
          if (entry) change(entry)
        })
      const hash = await l1.writeContract({
        address: portal,
        abi: depositAbi,
        functionName: 'depositToAztecPublic',
        args: [to.toString() as Hex, wanted, claim.secretHash as Hex],
      })
      patch((entry) => {
        entry.l1TxHash = hash
      })
      const receipt = await mined(hash)
      const event = parseEventLogs({ abi: portalEvent, logs: receipt.logs }).find(
        (log) =>
          log.address.toLowerCase() === portal.toLowerCase() && log.args.secretHash?.toLowerCase() === claim.secretHash.toLowerCase(),
      )
      if (!event)
        throw new Error(`The deposit ${hash} has no DepositToAztecPublic event for this claim; the next command looks for it again`)
      patch((entry) => {
        entry.messageHash = event.args.key
        entry.messageLeafIndex = event.args.index!.toString()
      })
      console.log(
        `bridged ${fj(wanted)} to ${to.toString()} (L1 ${hash}); the claim is in ${statePath(network)}: ${to.equals(session.address) ? 'the next `crisp` or `fpc` send claims it in its first transaction' : 'run `claim` once the message is in an L2 block'}`,
      )
    } finally {
      await session.stop()
    }
  },

  async claim() {
    const network = await connectNetwork()
    if (send) lockState(network)
    const state = loadState(network)
    const session = await connect(network, state, send)
    try {
      await settleClaims(network, state)
      const claim = selectClaim(
        claimsOf(state, session.address),
        (c) => option('claim') !== undefined || c.to !== session.address.toString(),
        'for another address than the deployer',
      )
      if (!claim)
        throw new Error(
          'nothing to claim: `bridge <amount> --to <address>` first (a claim to the deployer is spent by the next deployment)',
        )
      const to = parseAztecAddress(claim.to, 'the claim recipient')
      const balance = await getFeeJuiceBalance(session.address, network.node)
      note(
        'claim',
        `${fj(BigInt(claim.claimAmount))} to ${to.toString()} (now holds ${fj(await getFeeJuiceBalance(to, network.node))}), message ${claim.messageHash}`,
      )
      note('paid by the deployer', `${session.address.toString()}, ${fj(balance)}`)
      check(balance > 0n || !send, 'the deployer has Fee Juice to pay for the claim', fj(balance))
      requireChecks()
      if (!send) return dryRunNote()
      await confirmSend(confirmation('claim', network, `${claim.messageHash} to ${to.toString()}`), network)
      await waitForClaimMessage(network, claim)
      const call = FeeJuiceContract.at(session.wallet).methods.claim(
        to,
        BigInt(claim.claimAmount),
        Fr.fromHexString(claim.claimSecret),
        new Fr(BigInt(claim.messageLeafIndex)),
      )
      await retryUntilMessageSeen(() => call.send({ from: session.address, fee: {} }))
      spendClaim(network, state, claim)
      console.log(`${to.toString()} now holds ${fj(await getFeeJuiceBalance(to, network.node))}`)
    } finally {
      await session.stop()
    }
  },

  async forget() {
    const hash = positionals[1]?.toLowerCase()
    if (!hash)
      throw new Error('usage: pnpm deploy:aztec-mainnet forget <secret hash> [--force]   (a bridge whose deposit never reached L1)')
    required('l1-rpc') // a secret is dropped only after L1 was looked at
    const network = await connectNetwork()
    lockState(network)
    const state = loadState(network)
    const claim = (state.claims ?? []).find((c) => c.secretHash.toLowerCase() === hash)
    if (!claim) throw new Error(`no claim with secret hash ${hash}`)
    if (isDeposited(claim)) throw new Error('that claim has a deposit on L1: it holds Fee Juice, spend it with `claim`, `crisp` or `fpc`')
    const outcome = (await settleClaims(network, state)).get(claim.secretHash)
    if (outcome === 'deposited')
      throw new Error('the deposit was found on L1: that claim holds Fee Juice, spend it with `claim`, `crisp` or `fpc`')
    if (outcome === 'absent-but-sent' && flags.force !== true)
      throw new Error(
        `A deposit transaction was recorded (${claim.l1TxHash}) but it has no receipt and no deposit was found by scanning: it may be pending or on a fork the RPC does not see. Dropping the secret would strand its Fee Juice if it lands. --force drops it anyway.`,
      )
    if (outcome !== 'absent' && outcome !== 'reverted' && outcome !== 'absent-but-sent')
      throw new Error(
        `Not dropped: L1 could not be read to the end for this claim (outcome: ${outcome ?? 'unknown'}); see the warnings above. Fix the RPC and run it again.`,
      )
    updateState(network, state, (fresh) => {
      fresh.claims = (fresh.claims ?? []).filter((c) => c.secretHash.toLowerCase() !== hash)
    })
    console.log(
      `dropped the claim ${hash} (${outcome === 'reverted' ? 'its deposit reverted' : 'no deposit was found on L1'}; if one lands later its Fee Juice cannot be claimed any more)`,
    )
  },

  async crisp() {
    const network = await connectNetwork()
    if (send) lockState(network)
    const state = loadState(network)
    const pinnedProgram = reviewed(network.mainnet, 'l1-program', INPUTS.crispAztec.l1Program)
    const l1Program = getAddress(pinnedProgram ?? required('l1-program'))
    if (network.mainnet) checkInputsFile()
    note(
      'network',
      `L1 chain ${network.l1ChainId}, rollup version ${network.rollupVersion}, node ${network.nodeVersion}${network.mainnet ? ' (Aztec mainnet)' : ''}`,
    )
    const { params, vkSource, domain } = await buildCrispParams(network, l1Program)

    if (network.mainnet) await crispMainnetChecks(network, params, l1Program, vkSource, domain)
    else note('not the Aztec mainnet', 'the mainnet-only checks are skipped; the values are the ones given')
    if (!network.mainnet)
      check(
        params.zkpassportValiditySeconds > 0n && params.zkpassportValiditySeconds <= MAINNET.maxValiditySeconds,
        'the validity period is within 7 days',
        `${params.zkpassportValiditySeconds} s`,
      )
    await checkL1Program(network, l1Program, params.interfold)

    const session = await connect(network, state, send)
    try {
      if (network.mainnet) checkDeployer(session.address)
      const salt = reviewed(network.mainnet, 'salt', INPUTS.crispAztec.salt, sameNumber)
      const deploy = crispAztecDeployMethod(session, params, { salt: new Fr(BigInt(salt ?? 0)) })
      const instance = await deploy.getInstance()
      const classId = (await getContractClassFromArtifact(CrispAztecContractArtifact)).id.toString()
      const expectedClass = reviewed(network.mainnet, 'expect-class-id', INPUTS.crispAztec.classId) ?? INPUTS.crispAztec.classId
      const sameClass = classId.toLowerCase() === expectedClass.toLowerCase()
      check(
        sameClass || (!network.mainnet && option('expect-class-id') === undefined),
        'the contract class is the expected one',
        `${classId}${sameClass ? '' : network.mainnet ? ` (expected ${expectedClass}; a new class is a reviewed change of mainnet-inputs.json, and the apps' vendored artifact must then be swapped)` : ' (not the mainnet class: fine here)'}`,
      )
      check(instance.currentContractClassId.toString() === classId, 'the instance is of that class')
      note('expected CrispAztec address', instance.address.toString())
      if (network.mainnet)
        checkPinnedAddress('CrispAztec', instance.address, INPUTS.crispAztec.expectedAddress, INPUTS.crispAztec.l1Program)
      note('salt / deployer', `${instance.salt.toString()} / ${session.address.toString()}`)
      note('L1 program', l1Program)
      note(
        'class already published',
        (await network.node.getContractClass(Fr.fromHexString(classId)))
          ? 'yes (the class publication is skipped)'
          : 'no (this transaction publishes it)',
      )
      const existing = await network.node.getContract(instance.address)
      check(existing === undefined, 'nothing is deployed at that address yet', existing ? 'already deployed' : '')

      const simulated = await simulate(deploy as never, session.address)
      if ('error' in simulated) note('simulation', `did not run: ${simulated.error}`)
      else note('simulation', 'ok')
      const { fee, claim } = await planFee(network, session, state, simulated)
      requireChecks()
      if (!send) return dryRunNote()
      if (network.mainnet && 'error' in simulated)
        throw new Error(`The simulation did not run (${simulated.error}): not sending to the mainnet unsimulated`)

      await confirmSend(confirmation('deploy CrispAztec to', network, instance.address.toString()), network)
      if (claim) await waitForClaimMessage(network, claim)
      const { contract, receipt } = await retryUntilMessageSeen(() => deploy.send({ from: session.address, fee }))
      const included = inclusion(receipt)
      if (!contract.address.equals(instance.address))
        throw new Error(`Deployed at ${contract.address.toString()}, not the computed ${instance.address.toString()}`)
      updateState(network, state, (fresh) => {
        fresh.crisp = {
          address: contract.address.toString(),
          classId,
          salt: instance.salt.toString(),
          ...included,
          deployedAt: new Date().toISOString(),
        }
      })
      if (claim) spendClaim(network, state, claim)
      console.log(`CrispAztec deployed at ${contract.address.toString()} (class ${classId})`)
      printInclusion(included)
      console.log(
        `Set the server AZTEC_CONTRACT_ADDRESS=${contract.address.toString()} and AZTEC_START_BLOCK=${included.blockNumber} (the keeper reads from that block too).`,
      )
      console.log('Next: `setL2Program` on the L1 program with that address (`wire:set-l2`).')
    } finally {
      await session.stop()
    }
  },

  async 'admin-call'() {
    const sub = positionals[1]
    if (sub !== 'set-policy' && sub !== 'propose-admin' && sub !== 'accept-admin')
      throw new Error(
        'usage: pnpm deploy:aztec-mainnet admin-call <set-policy | propose-admin <address> | accept-admin> --admin-account-file <env file> [--send]',
      )
    const network = await connectNetwork()
    if (send) lockState(network)
    const state = loadState(network)
    const fp = INPUTS.crispFpc
    if (network.mainnet) checkInputsFile()
    note(
      'network',
      `L1 chain ${network.l1ChainId}, rollup version ${network.rollupVersion}, node ${network.nodeVersion}${network.mainnet ? ' (Aztec mainnet)' : ''}`,
    )
    const file = readAdminAccountFile(required('admin-account-file'))
    const signerAddress = publicKeyToAddress(`0x04${file.signingPublicKey.slice(2)}`)
    check(file.type === 'ecdsasecp256k1', 'the account is an ECDSA secp256k1 (EcdsaK) account', file.type)
    if (network.mainnet) {
      check(
        getAddress(signerAddress) === getAddress(fp.adminSignerAddress),
        'the signer is the reviewed one (mainnet-inputs.json)',
        signerAddress,
      )
      check(
        file.signingPublicKey.toLowerCase() === bytesToHex(signingKeyXY(fp.adminSigningPublicKey)).toLowerCase(),
        'the signer public key is the reviewed one',
      )
    }

    // The FPC to call: the reviewed one on the mainnet, else --fpc or the one this state deployed.
    const fpcGiven = option('fpc') ?? state.fpc?.address
    const fpcText = network.mainnet ? fp.expectedAddress : fpcGiven
    if (!fpcText) throw new Error('No CrispFpc to call: --fpc <address> (this state has not deployed one)')
    if (network.mainnet && fpcGiven && fpcGiven.toLowerCase() !== fpcText.toLowerCase())
      throw new Error(`--fpc / the state's FPC (${fpcGiven}) is not the reviewed one in mainnet-inputs.json (${fpcText})`)
    const fpcAddress = parseAztecAddress(fpcText, 'the CrispFpc address')

    const wallet = await AdminWallet.create(network.url, { ephemeral: true, pxe: { proverEnabled: send } })
    try {
      const manager = await wallet.createECDSAKAccount(file.secret, file.salt, Buffer.from(signingKeyXY(file.signingPublicKey)))
      const admin = manager.address
      note('the admin account', `${admin.toString()} (signer ${signerAddress}, key held outside)`)
      if (network.mainnet)
        check(
          admin.toString().toLowerCase() === fp.admin.toLowerCase(),
          'the derived address is the FPC admin of mainnet-inputs.json',
          fp.admin,
        )

      const fpcInstance = await network.node.getContract(fpcAddress)
      const adminInstance = await network.node.getContract(admin)
      note('the CrispFpc', `${fpcAddress.toString()} (${fpcInstance ? 'deployed' : 'NOT deployed on this node'})`)
      note('the admin account on the node', adminInstance ? 'deployed' : 'NOT deployed (`deploy-admin` first)')
      if (fpcInstance) await wallet.registerContract(fpcInstance, CrispFpcContractArtifact)
      const fpc = CrispFpcContract.at(fpcAddress, wallet)

      // What the FPC says today.
      const read = async (name: 'get_admin' | 'get_pending_admin' | 'get_policy') =>
        (await fpc.methods[name]().simulate({ from: admin })).result as unknown
      let currentAdmin: string | undefined
      let pendingAdmin: string | undefined
      if (fpcInstance && adminInstance) {
        currentAdmin = String(await read('get_admin'))
        pendingAdmin = String(await read('get_pending_admin'))
        note('the FPC admin / pending admin', `${currentAdmin} / ${pendingAdmin}`)
      }
      const isAccount = (value: string | undefined) => value !== undefined && value.toLowerCase() === admin.toString().toLowerCase()

      // The call and what makes it safe.
      const min = await network.node.getCurrentMinFees()
      let build: () => ReturnType<typeof fpc.methods.accept_admin>
      let what: string
      let details: string[]
      let target: string
      if (sub === 'set-policy') {
        const signerKey = normalizePublicKey(required('ticket-signer-public-key') as Hex)
        const l2 = BigInt(required('max-fee-per-l2-gas'))
        const da = BigInt(required('max-fee-per-da-gas'))
        const policy = {
          ...policySignerHalves(signerKey),
          max_l2_gas: network.mainnet ? Number(fp.maxL2Gas) : FPC_GAS_CAPS.l2Gas,
          max_da_gas: network.mainnet ? Number(fp.maxDaGas) : FPC_GAS_CAPS.daGas,
          max_fee_per_l2_gas: l2,
          max_fee_per_da_gas: da,
          max_priority_fee_per_l2_gas: 0n,
          max_priority_fee_per_da_gas: 0n,
        }
        console.log('new policy', json(policy))
        if (fpcInstance && adminInstance) console.log('current policy', json(await read('get_policy')))
        check(
          l2 * 2n > BigInt(min.feePerL2Gas) * 3n,
          'the L2 fee cap exceeds the wallet bid (price + 50%)',
          `${l2} vs price ${min.feePerL2Gas}`,
        )
        check(l2 <= BigInt(min.feePerL2Gas) * 10n, 'the L2 fee cap is at most 10x the current price', `${l2}`)
        check(
          da > 0n && da <= (BigInt(min.feePerDaGas) + 1_000_000_000n) * 10n,
          'the DA fee cap is positive and at most 10x the price + 1e9',
          `${da} vs price ${min.feePerDaGas}`,
        )
        const newSigner = publicKeyToAddress(`0x04${signerKey.slice(2)}`)
        note('the new ticket signer', `${newSigner} (its private key must exist only on the CRISP server)`)
        if (network.mainnet) {
          check(!isDevKeyAddress(newSigner), 'the ticket signer is not a well-known development key')
          check(
            signerKey !== normalizePublicKey(INPUTS.crispAztec.availabilitySignerPublicKey as Hex),
            'the ticket signer is not the availability signer',
          )
          check(getAddress(newSigner) !== getAddress(signerAddress), 'the ticket signer is not the admin signer')
        }
        build = () => fpc.methods.set_policy(policy as never) as never
        what = 'set_policy (takes effect one hour after the block it lands in; nothing can undo it sooner)'
        target = `${keccak256(toHex(json(policy))).slice(0, 12)}`
        details = [
          `new ticket signer ${newSigner}`,
          `max_l2_gas ${policy.max_l2_gas}, max_da_gas ${policy.max_da_gas}`,
          `max_fee_per_l2_gas ${policy.max_fee_per_l2_gas}, max_fee_per_da_gas ${policy.max_fee_per_da_gas}, priorities 0`,
          `policy hash ${target} (the confirmation phrase names it)`,
        ]
      } else if (sub === 'propose-admin') {
        const proposed = parseAztecAddress(positionals[2] ?? '', 'the proposed admin')
        check(!proposed.isZero(), 'the proposed admin is set')
        check(!proposed.equals(admin), 'the proposed admin is not this account')
        build = () => fpc.methods.propose_admin(proposed) as never
        what = `propose_admin(${proposed.toString()}) (it becomes admin when it runs accept-admin)`
        details = [`proposed admin ${proposed.toString()}`]
        target = proposed.toString()
      } else {
        build = () => fpc.methods.accept_admin() as never
        what = 'accept_admin (this account becomes the FPC admin)'
        details = [`this account, ${admin.toString()}, becomes the admin`]
        target = 'accept'
        if (fpcInstance && adminInstance) check(isAccount(pendingAdmin), 'this account is the pending admin of the FPC', pendingAdmin ?? '')
      }
      if (sub !== 'accept-admin' && fpcInstance && adminInstance)
        check(isAccount(currentAdmin), 'this account is the admin of the FPC', currentAdmin ?? '')
      note('call', what)

      // Simulation needs the FPC and the admin account on the node; it asks for no signature (the wallet simulates with a stand-in account).
      let simulated: Simulated
      if (!fpcInstance || !adminInstance) simulated = { error: 'the FPC or the admin account is not deployed on this node' }
      else {
        try {
          const r = await build().simulate({
            from: admin,
            fee: {},
            skipFeeEnforcement: true,
            skipTxValidation: true,
            includeMetadata: true,
          } as never)
          const used = (r as { gasUsed?: { totalGas: { daGas: number; l2Gas: number } } }).gasUsed
          simulated = used
            ? { gas: { daGas: Number(used.totalGas.daGas), l2Gas: Number(used.totalGas.l2Gas) } }
            : { error: 'the simulation returned no gas figure' }
        } catch (error) {
          simulated = { error: reason(error) }
        }
      }
      if ('error' in simulated) note('simulation', `did not run: ${simulated.error}`)
      else note('simulation', 'ok (no signature was asked for)')
      const { fee, claim } = await planFee(network, { address: admin }, state, simulated, 'FPC admin account')
      requireChecks()
      if (!send) return dryRunNote()
      if ('error' in simulated) throw new Error(`The simulation did not run (${simulated.error}): not sending unsimulated`)

      await confirmSend(confirmation(`admin-call ${sub}`, network, `${fpcAddress.toString()} ${target}`), network)
      if (claim) await waitForClaimMessage(network, claim)
      wallet.external.sign = signatureFromTheSigner(
        `${what} on ${fpcAddress.toString()}`,
        [`FPC ${fpcAddress.toString()}`, ...details],
        signerAddress,
      )
      await retryUntilMessageSeen(() => build().send({ from: admin, fee } as never))
      if (claim) spendClaim(network, state, claim)
      console.log(
        `${sub} sent from ${admin.toString()}${sub === 'set-policy' ? '; the new policy takes effect one hour after its block: `pnpm fpc policy ' + fpcAddress.toString() + '`' : ''}`,
      )
    } finally {
      // A stop that never returns (proving workers) must not hold the command after its error or its result.
      await Promise.race([wallet.stop(), new Promise((resolve) => setTimeout(resolve, 15_000))])
    }
  },

  async 'deploy-admin'() {
    const network = await connectNetwork()
    if (send) lockState(network)
    const state = loadState(network)
    const fp = INPUTS.crispFpc
    if (network.mainnet) checkInputsFile()
    note(
      'network',
      `L1 chain ${network.l1ChainId}, rollup version ${network.rollupVersion}, node ${network.nodeVersion}${network.mainnet ? ' (Aztec mainnet)' : ''}`,
    )
    const file = readAdminAccountFile(required('admin-account-file'))
    const signerAddress = publicKeyToAddress(`0x04${file.signingPublicKey.slice(2)}`)
    check(file.type === 'ecdsasecp256k1', 'the admin account is an ECDSA secp256k1 (EcdsaK) account', file.type)
    note('the admin signer (key held outside)', `${signerAddress}, public key ${file.signingPublicKey}`)
    if (network.mainnet) {
      check(
        getAddress(signerAddress) === getAddress(fp.adminSignerAddress),
        'the signer is the reviewed one (mainnet-inputs.json)',
        fp.adminSignerAddress,
      )
      check(
        file.signingPublicKey.toLowerCase() === bytesToHex(signingKeyXY(fp.adminSigningPublicKey)).toLowerCase(),
        'the signer public key is the reviewed one',
      )
    }

    const session = await connect(network, state, send)
    try {
      if (network.mainnet) checkDeployer(session.address)
      const contract = new ExternalEcdsaKAccountContract(file.signingPublicKey)
      const manager = await AccountManager.create(session.wallet, file.secret, contract, { salt: file.salt })
      const address = manager.address
      const classId = (await getContractClassFromArtifact(EcdsaKAccountContractArtifact)).id.toString()
      note('the admin account address (from the secret, the salt and the signer public key)', address.toString())
      if (network.mainnet) {
        check(
          address.toString().toLowerCase() === fp.admin.toLowerCase(),
          'the derived address is the FPC admin of mainnet-inputs.json',
          fp.admin,
        )
        check(
          classId.toLowerCase() === fp.adminAccountClassId.toLowerCase(),
          'the account class is the reviewed one (mainnet-inputs.json)',
          classId,
        )
      } else note('account class', classId)
      const wanted = option('admin')
      if (wanted) check(address.toString().toLowerCase() === wanted.toLowerCase(), 'the derived address is --admin', wanted)
      check(manager.getInstance().currentContractClassId.toString() === classId, 'the instance is of that class')
      note(
        'class already published',
        (await network.node.getContractClass(Fr.fromHexString(classId)))
          ? 'yes (the class publication is skipped)'
          : 'no (this transaction publishes it)',
      )
      const existing = await network.node.getContract(address)
      check(existing === undefined, 'the account is not deployed yet', existing ? 'already deployed' : '')

      // The deployer's session sends it: the account's own entrypoint, and so its signature, is not involved. The PXE only needs the account's secret to
      // read what the constructor writes for it.
      await session.wallet.registerContract(manager.getInstance(), EcdsaKAccountContractArtifact, file.secret)
      const deploy = await manager.getDeployMethod()
      const publish = { skipClassPublication: false, skipInstancePublication: false }
      const simulated = await simulate(deploy as never, session.address, publish)
      if ('error' in simulated) note('simulation', `did not run: ${simulated.error}`)
      else note('simulation', 'ok (no signature of the admin signer was asked for)')
      const { fee, claim } = await planFee(network, session, state, simulated)
      requireChecks()
      if (!send) return dryRunNote()
      if (network.mainnet && 'error' in simulated)
        throw new Error(`The simulation did not run (${simulated.error}): not sending to the mainnet unsimulated`)

      await confirmSend(confirmation('deploy the FPC admin account to', network, address.toString()), network)
      if (claim) await waitForClaimMessage(network, claim)
      const { receipt } = await retryUntilMessageSeen(() => deploy.send({ from: session.address, fee, ...publish } as never))
      const included = inclusion(receipt)
      // A load-balanced node may not have the block yet: look for a minute before calling it missing.
      let deployed = await network.node.getContract(address)
      for (let tries = 0; !deployed && tries < 12; tries++) {
        await new Promise((resolve) => setTimeout(resolve, 5_000))
        deployed = await network.node.getContract(address)
      }
      if (!deployed || deployed.currentContractClassId.toString() !== classId)
        throw new Error(`The admin account is not on the node at ${address.toString()} with class ${classId} after the send`)
      updateState(network, state, (fresh) => {
        fresh.fpcAdmin = {
          address: address.toString(),
          classId,
          salt: file.salt.toString(),
          ...included,
          deployedAt: new Date().toISOString(),
        }
      })
      if (claim) spendClaim(network, state, claim)
      console.log(
        `FPC admin account deployed at ${address.toString()} (class ${classId}); its signer is ${signerAddress}, whose key signs nothing in this tool`,
      )
      printInclusion(included)
    } finally {
      await session.stop()
    }
  },

  async fpc() {
    const network = await connectNetwork()
    if (send) lockState(network)
    const state = loadState(network)
    note(
      'network',
      `L1 chain ${network.l1ChainId}, rollup version ${network.rollupVersion}, node ${network.nodeVersion}${network.mainnet ? ' (Aztec mainnet)' : ''}`,
    )
    const fp = INPUTS.crispFpc
    if (network.mainnet) checkInputsFile()
    const admin = parseAztecAddress(reviewed(network.mainnet, 'admin', fp.admin) ?? required('admin'), '--admin')
    const signerKey = normalizePublicKey(
      (reviewed(network.mainnet, 'ticket-signer-public-key', fp.ticketSignerPublicKey) ?? required('ticket-signer-public-key')) as Hex,
    )
    const min = await network.node.getCurrentMinFees()
    const env = (name: 'max-fee-per-l2-gas' | 'max-fee-per-da-gas', fallback: bigint) => {
      const pin = name === 'max-fee-per-l2-gas' ? fp.maxFeePerL2Gas : fp.maxFeePerDaGas
      return BigInt(reviewed(network.mainnet, name, pin, sameNumber) ?? fallback)
    }
    const policy = {
      ...policySignerHalves(signerKey),
      max_l2_gas: network.mainnet ? Number(fp.maxL2Gas) : FPC_GAS_CAPS.l2Gas,
      max_da_gas: network.mainnet ? Number(fp.maxDaGas) : FPC_GAS_CAPS.daGas,
      // (mainnet: the priorities are pinned at 0 in mainnet-inputs.json and checked below)
      max_fee_per_l2_gas: env('max-fee-per-l2-gas', BigInt(min.feePerL2Gas) * 3n),
      max_fee_per_da_gas: env('max-fee-per-da-gas', BigInt(min.feePerDaGas) * 3n + 1_000_000_000n),
      max_priority_fee_per_l2_gas: 0n,
      max_priority_fee_per_da_gas: 0n,
    }
    console.log('policy', json(policy))
    note(
      'fee caps',
      `pin them for the send: --max-fee-per-l2-gas ${policy.max_fee_per_l2_gas} --max-fee-per-da-gas ${policy.max_fee_per_da_gas} (they are constructor arguments: a moved price changes the address, and the confirmation phrase names it)`,
    )

    const session = await connect(network, state, send)
    try {
      check(!admin.equals(session.address), 'the admin is not the deployer account', admin.toString())
      check(!admin.isZero(), 'the admin is set')
      note('admin', `${admin.toString()} (an account whose keys are held elsewhere: nothing on chain proves the address is that account)`)
      if (network.mainnet)
        check(!isDevKeyAddress(publicKeyToAddress(`0x04${signerKey.slice(2)}`)), 'the ticket signer is not a well-known development key')
      if (network.mainnet)
        check(
          fp.maxPriorityFeePerL2Gas === '0' && fp.maxPriorityFeePerDaGas === '0',
          'the policy has no priority fee (mainnet-inputs.json)',
        )
      note(
        'ticket signer',
        `${publicKeyToAddress(`0x04${signerKey.slice(2)}`)} (the address of the CRISP server FEE_TICKET_KEY; its private key must exist only there)`,
      )
      check(
        policy.max_fee_per_l2_gas * 2n > BigInt(min.feePerL2Gas) * 3n,
        'the L2 fee cap exceeds the wallet bid (price + 50%)',
        `${policy.max_fee_per_l2_gas} vs price ${min.feePerL2Gas}`,
      )
      check(
        policy.max_fee_per_l2_gas <= BigInt(min.feePerL2Gas) * 10n,
        'the L2 fee cap is at most 10x the current price',
        `${policy.max_fee_per_l2_gas}`,
      )
      check(
        policy.max_fee_per_da_gas > 0n && policy.max_fee_per_da_gas <= (BigInt(min.feePerDaGas) + 1_000_000_000n) * 10n,
        'the DA fee cap is positive (the price is 0 today, but may become one) and at most 10x the price + 1e9',
        `${policy.max_fee_per_da_gas} vs price ${min.feePerDaGas}`,
      )

      if (network.mainnet) checkDeployer(session.address)
      if (!state.fpcAdmin || state.fpcAdmin.address.toLowerCase() !== admin.toString().toLowerCase())
        note(
          'the admin account is not deployed by this state',
          '`deploy-admin` does it: without it nobody can call set_policy or propose_admin',
        )
      const salt = reviewed(network.mainnet, 'salt', fp.salt, sameNumber)
      const deploy = CrispFpcContract.deploy(session.wallet, admin, policy, {
        deployer: session.address,
        salt: new Fr(BigInt(salt ?? 0)),
      })
      const instance = await deploy.getInstance()
      const classId = (await getContractClassFromArtifact(CrispFpcContractArtifact)).id.toString()
      note('CrispFpc class', classId)
      const expected = reviewed(network.mainnet, 'expect-class-id', fp.classId)
      if (expected)
        check(classId.toLowerCase() === expected.toLowerCase(), 'the class is the expected one', `${classId}, expected ${expected}`)
      else if (network.mainnet)
        check(
          false,
          'the class is pinned',
          'mainnet-inputs.json has no reviewed class id for CrispFpc: the artifact is a local build, pin the class id of the reviewed one',
        )
      else note('compare the class with the one of the reviewed build', '(--expect-class-id)')
      note('expected CrispFpc address', instance.address.toString())
      if (network.mainnet) checkPinnedAddress('CrispFpc', instance.address, fp.expectedAddress)
      const existing = await network.node.getContract(instance.address)
      check(existing === undefined, 'nothing is deployed at that address yet', existing ? 'already deployed' : '')

      const simulated = await simulate(deploy as never, session.address)
      if ('error' in simulated) note('simulation', `did not run: ${simulated.error}`)
      else note('simulation', 'ok')
      const { fee, claim } = await planFee(network, session, state, simulated)
      requireChecks()
      if (!send) return dryRunNote()
      if (network.mainnet && 'error' in simulated)
        throw new Error(`The simulation did not run (${simulated.error}): not sending to the mainnet unsimulated`)

      await confirmSend(confirmation('deploy CrispFpc to', network, instance.address.toString()), network)
      if (claim) await waitForClaimMessage(network, claim)
      const { contract, receipt } = await retryUntilMessageSeen(() => deploy.send({ from: session.address, fee }))
      const included = inclusion(receipt)
      if (!contract.address.equals(instance.address))
        throw new Error(`Deployed at ${contract.address.toString()}, not the computed ${instance.address.toString()}`)
      updateState(network, state, (fresh) => {
        fresh.fpc = {
          address: contract.address.toString(),
          classId,
          salt: instance.salt.toString(),
          ...included,
          deployedAt: new Date().toISOString(),
        }
      })
      if (claim) spendClaim(network, state, claim)
      console.log(`CrispFpc deployed at ${contract.address.toString()}, admin ${admin.toString()}`)
      printInclusion(included)
      console.log(
        'Its policy takes effect one hour after the deployment block; nothing is sponsored before. Then `pnpm fpc policy <address>` and fund it in steps.',
      )
    } finally {
      await session.stop()
    }
  },
}

const command = positionals[0]
const run = command ? commands[command] : undefined
if (!run) {
  console.error(`usage: pnpm deploy:aztec-mainnet <${Object.keys(commands).join('|')}> [--send] [options]\n`)
  for (const [name, { env, help }] of Object.entries(OPTIONS)) console.error(`  --${name}${env ? ` (${env})` : ''}: ${help}`)
  process.exit(2)
}
try {
  await run()
} catch (error) {
  console.error(error instanceof Error ? error.message : error)
  process.exit(1)
}
process.exit(0)

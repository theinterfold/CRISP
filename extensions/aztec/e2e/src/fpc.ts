// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

// Operate a `CrispFpc` (extensions/aztec/contracts/crisp_fpc) on a live Aztec network. See `contracts/crisp_fpc/README.md`.
//
//   pnpm fpc init                      keys for the operations account and a TESTNET-ONLY ticket key (state file, gitignored). On a mainnet node it
//                                      makes no ticket key, and every command refuses a state file that has one: the mainnet ticket key lives only on the CRISP server
//   pnpm fpc init-admin                keys for the ADMIN account, in a state file of its own (CRISP_FPC_ADMIN_STATE): run it on the machine
//                                      that holds the admin (offline, or the signer of a multisig) and copy only the printed address
//   pnpm fpc deploy                    deploy CrispFpc: admin = ADMIN_ADDRESS (or the admin state file's), ticket signer = the operator key. The SponsoredFPC pays;
//                                      PAY=claim: the account pays with Fee Juice it bridged to itself (`bridge --to account`), the
//                                      mainnet way (there is no SponsoredFPC there)
//   pnpm fpc bridge [amount] [--to account]   bridge Fee Juice from L1 to the FPC, or to the deployer account (testnet: mints it first; one mint is 1000 FJ)
//   pnpm fpc claim                     claim what `bridge` sent, onto the FPC
//   pnpm fpc claim-self                claim what `bridge --to account` sent, onto the deployer account (e.g. to run a keeper from it)
//   pnpm fpc balance [address]         Fee Juice balance (default: the FPC)
//   pnpm fpc policy [address]          the policy in effect and the one scheduled (read-only: works on a mainnet node, with the address of the FPC)
//   pnpm fpc set-policy                schedule a new policy (admin; takes effect after one hour)
//   pnpm fpc propose-admin <address>   first step of an admin handover (admin state file of the CURRENT admin)
//   pnpm fpc accept-admin              second step (admin state file of the PROPOSED admin)
//   pnpm fpc prove                     the proof: a sponsored transaction, and the transactions the FPC refuses. It signs its own tickets with the
//                                      operator key: it is an ops proof, not the issuer (the CRISP server issues tickets to voters)
//   pnpm fpc costs <CrispAztec>        what registrations and ballots of a deployed CrispAztec cost in Fee Juice
//   pnpm fpc ticket <account>          print a ticket for an account, signed with the state file's key (to try a FPC by hand; never an issuer)
//
// Environment: AZTEC_NODE_URL (default: the Aztec testnet), L1_RPC_URL and PRIVATE_KEY (the L1 key that pays for `bridge`),
// CRISP_FPC_STATE (the ticket-key / operations state file; default `.work/fpc-<l1 chain>-<rollup version>.json`), CRISP_FPC_ADMIN_STATE
// (the admin's; default `.work/fpc-admin-<l1 chain>-<rollup version>.json`), ADMIN_ADDRESS (deploy: the admin's address when its keys are elsewhere). The deployer account pays for
// `deploy` and `claim` through the network's SponsoredFPC, which the testnet has. Anything that sends refuses to run on
// Ethereum mainnet's Aztec network: the one tool that deploys there is `pnpm deploy:aztec-mainnet` (see the README). `balance`, `policy`
// and `costs` only read and run anywhere.
//
// Imports go to the SDK's source, not its build, so this runs without building the workspace.

import { mkdirSync, existsSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { AztecAddress } from '@aztec-labs/aztec.js/addresses'
import { BatchCall, getContractInstanceFromInstantiationParams } from '@aztec-labs/aztec.js/contracts'
import { L1FeeJuicePortalManager } from '@aztec-labs/aztec.js/ethereum'
import { FeeJuicePaymentMethodWithClaim, SponsoredFeePaymentMethod } from '@aztec-labs/aztec.js/fee'
import { FeeJuiceContract } from '@aztec-labs/aztec.js/protocol'
import { createAztecNodeClient } from '@aztec-labs/aztec.js/node'
import { waitForL1ToL2MessageReady } from '@aztec-labs/aztec.js/messaging'
import { getFeeJuiceBalance } from '@aztec-labs/aztec.js/utils'
import { SPONSORED_FPC_SALT } from '@aztec-labs/constants'
import { Fq, Fr } from '@aztec-labs/foundation/curves/bn254'
import { createLogger } from '@aztec-labs/foundation/log'
import { SponsoredFPCContract } from '@aztec-labs/noir-contracts.js/SponsoredFPC'
import { createPublicClient, createWalletClient, formatUnits, http, publicActions, type Hex } from 'viem'
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts'
import { sepolia } from 'viem/chains'

import { CrispFpcContract, CrispFpcContractArtifact } from '../../sdk/src/bindings/CrispFpc'
import { FPC_POLICY_CAPS } from '../../sdk/src/fpc'
import { type FeeTicket, policySignerHalves, randomTicketId, roundedExpiry, signFeeTicket } from '../../sdk/src/fpc-ticket'
import { connectAztec, type AztecSession } from '../../sdk/src/session'
import { E2E_DIR } from './config'
import { costs } from './fpc-costs'
import { prove } from './fpc-prove'

const NODE_URL = process.env.AZTEC_NODE_URL ?? 'https://aztec-testnet.drpc.org'
const FJ = 10n ** 18n
/** An ops ticket's lifetime before rounding down to a 10-minute boundary: at least 10 minutes plus proving time (the CRISP server's default is the same). */
const TICKET_TTL_SECONDS = 25 * 60
const fj = (value: bigint) => `${formatUnits(value, 18)} FJ`

export type Keys = { secret: string; salt: string; signingKey: string }

/** The ticket key and the operations account (a hot account: pays and sends the proofs). It does NOT hold the admin keys. */
export type State = {
  account: Keys
  /** A TESTNET-ONLY key for the ops proofs (`prove`, `ticket`) and the testnet policy's signer. Absent on mainnet: the mainnet ticket key lives only on the CRISP server. */
  operatorKey?: Hex
  fpc?: string
  claim?: { amount: string; secret: string; leafIndex: string; messageHash: string }
}

const nodeInfo = async () => {
  const node = createAztecNodeClient(NODE_URL)
  return { node, info: await node.getNodeInfo() }
}

const statePath = async () => {
  const { info } = await nodeInfo()
  return process.env.CRISP_FPC_STATE ?? join(E2E_DIR, '.work', `fpc-${info.l1ChainId}-${info.rollupVersion}.json`)
}

/** The admin's keys, in a file of their own so that the machine that signs tickets never holds them. */
export type AdminState = { account: Keys }

const adminStatePath = async () => {
  const { info } = await nodeInfo()
  return process.env.CRISP_FPC_ADMIN_STATE ?? join(E2E_DIR, '.work', `fpc-admin-${info.l1ChainId}-${info.rollupVersion}.json`)
}
const loadAdminState = async (): Promise<AdminState> => {
  const path = await adminStatePath()
  if (!existsSync(path)) throw new Error(`No admin state at ${path}: \`pnpm fpc init-admin\` creates it (on the machine that holds the admin)`)
  return JSON.parse(readFileSync(path, 'utf8'))
}

const loadState = async (): Promise<State> => {
  const path = await statePath()
  if (!existsSync(path)) throw new Error(`No state at ${path}: run \`pnpm fpc init\` first`)
  const state = JSON.parse(readFileSync(path, 'utf8')) as State
  // Never hold or accept a ticket key for the mainnet: its key lives only on the CRISP server.
  if (state.operatorKey && (await nodeInfo()).info.l1ChainId === 1) {
    throw new Error(`${path} holds a ticket key and this node is the Aztec mainnet: the mainnet ticket key lives only on the CRISP server. Use a state file without one.`)
  }
  return state
}

/** The state's testnet ops key; refused on mainnet and when the state has none. */
const opsKey = async (state: State): Promise<Hex> => {
  if ((await nodeInfo()).info.l1ChainId === 1) throw new Error('The ops tool signs no tickets on the Aztec mainnet: the ticket key lives only on the CRISP server.')
  if (!state.operatorKey) throw new Error('This state has no (testnet) ticket key')
  return state.operatorKey
}
const saveState = async (state: State) => {
  const path = await statePath()
  mkdirSync(dirname(path), { recursive: true })
  writeFileSync(path, JSON.stringify(state, null, 2), { mode: 0o600 })
}

const refuseMainnet = async () => {
  const { info } = await nodeInfo()
  if (info.l1ChainId === 1) throw new Error('This tool does not send anything to the Aztec mainnet; see contracts/crisp_fpc/README.md for its deployment.')
}

const accountKeys = (keys: Keys) => ({ secret: Fr.fromHexString(keys.secret), salt: Fr.fromHexString(keys.salt), signingKey: Fq.fromHexString(keys.signingKey) })

const connect = async (state: { account: Keys }): Promise<AztecSession> => connectAztec(NODE_URL, { account: accountKeys(state.account) })

/** A session whose fees the FPC under test pays, with tickets from the operator key. */
const connectWithFpc = async (state: State, ticket?: (account: AztecAddress) => Promise<FeeTicket>) => {
  const { info } = await nodeInfo()
  const fpc = AztecAddress.fromStringUnsafe(state.fpc!)
  const signer = await opsKey(state)
  return connectAztec(NODE_URL, {
    account: accountKeys(state.account),
    fpc: {
      address: fpc,
      getTicket:
        ticket ??
        ((account) =>
          signFeeTicket(signer, {
            fpc,
            chainId: info.l1ChainId,
            version: info.rollupVersion,
            account,
            ticketId: randomTicketId(),
            expiresAt: roundedExpiry(Math.floor(Date.now() / 1000), TICKET_TTL_SECONDS),
            maxL2Gas: FPC_POLICY_CAPS.l2Gas,
            maxDaGas: FPC_POLICY_CAPS.daGas,
          })),
    },
  })
}

/**
 * The policy `deploy` and `set-policy` schedule. Gas: measured (README "Sizing"): the worst `register*` / `cast` is ~5.13M L2 gas (the
 * last leaf of a 65,536-voter round: 16 tree hashes), real ones 0.8-1.1M, DA ~1.9k; the caps leave headroom and are the SDK's session defaults
 * (`FPC_POLICY_CAPS`). Fees: three times the current price (a wallet bids the price plus 50%): a base fee above cap / 1.5
 * makes the FPC refuse sponsored transactions, so alert on it and raise the cap (one hour's delay) before it happens.
 */
const policyFromEnv = async (state: State) => {
  const { node } = await nodeInfo()
  const fees = await node.getCurrentMinFees()
  const env = (name: string, fallback: bigint) => (process.env[name] ? BigInt(process.env[name]!) : fallback)
  return {
    ...policySignerHalves(privateKeyToAccount(await opsKey(state)).publicKey),
    max_l2_gas: Number(env('MAX_L2_GAS', BigInt(FPC_POLICY_CAPS.l2Gas))),
    max_da_gas: Number(env('MAX_DA_GAS', BigInt(FPC_POLICY_CAPS.daGas))),
    max_fee_per_l2_gas: env('MAX_FEE_PER_L2_GAS', BigInt(fees.feePerL2Gas) * 3n),
    // DA gas is free on the testnet today: leave room for it to become a price.
    max_fee_per_da_gas: env('MAX_FEE_PER_DA_GAS', BigInt(fees.feePerDaGas) * 3n + 1_000_000_000n),
    max_priority_fee_per_l2_gas: env('MAX_PRIORITY_FEE_PER_L2_GAS', 0n),
    max_priority_fee_per_da_gas: env('MAX_PRIORITY_FEE_PER_DA_GAS', 0n),
  }
}

/** The admin of a new FPC: `ADMIN_ADDRESS`, or the address of the admin state file. Never the operations account. */
const adminAddress = async (): Promise<AztecAddress> => {
  if (process.env.ADMIN_ADDRESS) return AztecAddress.fromStringUnsafe(process.env.ADMIN_ADDRESS)
  const session = await connect(await loadAdminState())
  await session.stop()
  return session.address
}

const sponsored = async () => {
  const instance = await getContractInstanceFromInstantiationParams(SponsoredFPCContract.artifact, { salt: new Fr(SPONSORED_FPC_SALT) })
  return new SponsoredFeePaymentMethod(instance.address)
}

const waitForMessage = async (state: State) => {
  const { node } = await nodeInfo()
  const ready = await waitForL1ToL2MessageReady(node, Fr.fromHexString(state.claim!.messageHash), { timeoutSeconds: 30 * 60 })
  if (!ready) throw new Error('the bridge message did not reach an L2 block in time')
}

/** The message is in a block the node has, but the wallet reads the chain a little behind it: retry until it sees it. */
const retryUntilMessageSeen = async <T>(send: () => Promise<T>): Promise<T> => {
  for (const deadline = Date.now() + 40 * 60_000; ; ) {
    try {
      return await send()
    } catch (error) {
      if (!String(error).includes('No L1 to L2 message found') || Date.now() > deadline) throw error
      console.log('the wallet does not see the message yet; trying again in a minute')
      await new Promise((resolve) => setTimeout(resolve, 60_000))
    }
  }
}

/** Runs `body` with the FPC's contract, sent from the admin account (the admin state file's keys). */
const asAdmin = async (body: (contract: CrispFpcContract, session: AztecSession) => Promise<void>) => {
  const state = await loadState()
  const session = await connect(await loadAdminState())
  try {
    const contract = CrispFpcContract.at(AztecAddress.fromStringUnsafe(state.fpc!), session.wallet)
    await session.wallet.registerContract((await session.node.getContract(contract.address))!, CrispFpcContractArtifact)
    await body(contract, session)
  } finally {
    await session.stop()
  }
}

const commands: Record<string, (args: string[]) => Promise<void>> = {
  async init() {
    const path = await statePath()
    if (existsSync(path)) throw new Error(`${path} exists`)
    const mainnet = (await nodeInfo()).info.l1ChainId === 1
    const state: State = {
      account: { secret: Fr.random().toString(), salt: Fr.random().toString(), signingKey: Fq.random().toString() },
      // A testnet ops key only: on the mainnet the state holds none.
      ...(!mainnet && { operatorKey: generatePrivateKey() }),
    }
    await saveState(state)
    const session = await connect(state)
    console.log(`state: ${path}`)
    console.log(`deployer / admin account: ${session.address.toString()}`)
    if (state.operatorKey) console.log(`testnet ops ticket signer public key: ${privateKeyToAccount(state.operatorKey).publicKey}`)
    await session.stop()
  },

  async 'init-admin'() {
    const path = await adminStatePath()
    if (existsSync(path)) throw new Error(`${path} exists`)
    const admin: AdminState = { account: { secret: Fr.random().toString(), salt: Fr.random().toString(), signingKey: Fq.random().toString() } }
    mkdirSync(dirname(path), { recursive: true })
    writeFileSync(path, JSON.stringify(admin, null, 2), { mode: 0o600 })
    const session = await connect(admin)
    console.log(`admin state: ${path}`)
    console.log(`admin account: ${session.address.toString()}`)
    console.log('Keep that file off the machine that signs tickets (offline, or the signer of a multisig); `deploy` needs only the address (ADMIN_ADDRESS).')
    await session.stop()
  },

  async deploy() {
    await refuseMainnet()
    const state = await loadState()
    const session = await connect(state)
    try {
      const admin = await adminAddress()
      const policy = await policyFromEnv(state)
      console.log('policy', JSON.stringify(policy, (_, v) => (typeof v === 'bigint' ? v.toString() : v)))
      let paymentMethod: SponsoredFeePaymentMethod | FeeJuicePaymentMethodWithClaim
      if (process.env.PAY === 'claim') {
        if (!state.claim) throw new Error('PAY=claim needs Fee Juice bridged to the account: `pnpm fpc bridge --to account`')
        await waitForMessage(state)
        paymentMethod = new FeeJuicePaymentMethodWithClaim(session.address, {
          claimAmount: BigInt(state.claim.amount),
          claimSecret: Fr.fromHexString(state.claim.secret),
          messageLeafIndex: BigInt(state.claim.leafIndex),
        })
      } else {
        paymentMethod = await sponsored()
      }
      const { contract } = await retryUntilMessageSeen(() => CrispFpcContract.deploy(session.wallet, admin, policy).send({ from: session.address, fee: { paymentMethod } }))
      delete state.claim
      delete (state as State & { crisp?: string }).crisp // the proof's throwaway CrispAztec belongs to the FPC under test
      state.fpc = contract.address.toString()
      await saveState(state)
      console.log(`CrispFpc deployed at ${state.fpc}, admin ${admin.toString()}`)
      console.log('Its policy takes effect one hour after the deployment block; nothing is sponsored before.')
    } finally {
      await session.stop()
    }
  },

  async bridge(args) {
    const toAccount = args.includes('--to') && args[args.indexOf('--to') + 1] === 'account'
    const amount = args.find((arg, i) => !arg.startsWith('--') && args[i - 1] !== '--to')
    await refuseMainnet()
    const state = await loadState()
    const { node, info } = await nodeInfo()
    if (info.l1ChainId !== sepolia.id) throw new Error('`bridge` mints Fee Juice for free, which only the Sepolia testnet allows')
    const key = (process.env.PRIVATE_KEY?.startsWith('0x') ? process.env.PRIVATE_KEY : `0x${process.env.PRIVATE_KEY}`) as Hex
    if (!process.env.PRIVATE_KEY) throw new Error('PRIVATE_KEY (an L1 key with Sepolia ETH) is required')
    const l1 = createWalletClient({ account: privateKeyToAccount(key), chain: sepolia, transport: http(process.env.L1_RPC_URL ?? process.env.SEPOLIA_RPC_URL) }).extend(publicActions)
    const portal = await L1FeeJuicePortalManager.new(node, l1 as never, createLogger('fpc:bridge'))
    const recipient = toAccount ? (await connect(state).then(async (s) => (await s.stop(), s.address))) : AztecAddress.fromStringUnsafe(state.fpc!)
    const claim = await portal.bridgeTokensPublic(recipient, amount ? BigInt(amount) * FJ : undefined, true)
    state.claim = {
      amount: claim.claimAmount.toString(),
      secret: claim.claimSecret.toString(),
      leafIndex: claim.messageLeafIndex.toString(),
      messageHash: claim.messageHash.toString(),
    }
    await saveState(state)
    console.log(`bridged ${fj(claim.claimAmount)} to ${recipient.toString()}; ${toAccount ? 'the next transaction of the account claims it (PAY=claim)' : 'run `pnpm fpc claim` once the message is in an L2 block'}`)
  },

  async claim() {
    await refuseMainnet()
    const state = await loadState()
    if (!state.claim) throw new Error('nothing to claim: run `pnpm fpc bridge`')
    const { node } = await nodeInfo()
    await waitForMessage(state)
    const session = await connect(state)
    try {
      const before = await getFeeJuiceBalance(AztecAddress.fromStringUnsafe(state.fpc!), node)
      const claim = FeeJuiceContract.at(session.wallet).methods.claim(
        AztecAddress.fromStringUnsafe(state.fpc!),
        BigInt(state.claim.amount),
        Fr.fromHexString(state.claim.secret),
        new Fr(BigInt(state.claim.leafIndex)),
      )
      const paymentMethod = await sponsored()
      await retryUntilMessageSeen(() => claim.send({ from: session.address, fee: { paymentMethod } }))
      const after = await getFeeJuiceBalance(AztecAddress.fromStringUnsafe(state.fpc!), node)
      console.log(`FPC balance ${fj(before)} -> ${fj(after)}`)
      delete state.claim
      await saveState(state)
    } finally {
      await session.stop()
    }
  },

  async 'claim-self'() {
    await refuseMainnet()
    const state = await loadState()
    if (!state.claim) throw new Error('nothing to claim: run `pnpm fpc bridge --to account`')
    await waitForMessage(state)
    const session = await connect(state)
    try {
      const paymentMethod = new FeeJuicePaymentMethodWithClaim(session.address, {
        claimAmount: BigInt(state.claim.amount),
        claimSecret: Fr.fromHexString(state.claim.secret),
        messageLeafIndex: BigInt(state.claim.leafIndex),
      })
      await retryUntilMessageSeen(() => new BatchCall(session.wallet, []).send({ from: session.address, fee: { paymentMethod } }))
      delete state.claim
      await saveState(state)
      console.log(`${session.address.toString()} now holds ${fj(await getFeeJuiceBalance(session.address, session.node))}`)
    } finally {
      await session.stop()
    }
  },

  async balance([address]) {
    const { node } = await nodeInfo()
    const target = address ?? (await loadState()).fpc
    if (!target) throw new Error('no address')
    console.log(`${target}: ${fj(await getFeeJuiceBalance(AztecAddress.fromStringUnsafe(target), node))}`)
  },

  async policy([address]) {
    const fpc = address ?? (await loadState()).fpc
    if (!fpc) throw new Error('no address')
    // A read needs no state: any account will do.
    const session = await connectAztec(NODE_URL)
    try {
      const contract = CrispFpcContract.at(AztecAddress.fromStringUnsafe(fpc), session.wallet)
      await session.wallet.registerContract((await session.node.getContract(contract.address))!, CrispFpcContractArtifact)
      const show = (v: unknown) => JSON.stringify(v, (_, x) => (typeof x === 'bigint' ? x.toString() : x))
      console.log('admin ', (await contract.methods.get_admin().simulate({ from: session.address })).result.toString())
      console.log('pending admin', (await contract.methods.get_pending_admin().simulate({ from: session.address })).result.toString())
      console.log('policy', show((await contract.methods.get_policy().simulate({ from: session.address })).result))
    } finally {
      await session.stop()
    }
  },

  async 'set-policy'() {
    await refuseMainnet()
    const state = await loadState()
    await asAdmin(async (contract, session) => {
      await contract.methods.set_policy(await policyFromEnv(state)).send({ from: session.address, fee: { paymentMethod: await sponsored() } })
      console.log('scheduled; it takes effect after the policy delay (one hour)')
    })
  },

  async 'propose-admin'([address]) {
    await refuseMainnet()
    if (!address) throw new Error('usage: pnpm fpc propose-admin <address>')
    const proposed = AztecAddress.fromStringUnsafe(address)
    await asAdmin(async (contract, session) => {
      await contract.methods.propose_admin(proposed).send({ from: session.address, fee: { paymentMethod: await sponsored() } })
      console.log(`proposed ${proposed.toString()}; it becomes the admin when it runs \`pnpm fpc accept-admin\` (with its own admin state file)`)
    })
  },

  async 'accept-admin'() {
    await refuseMainnet()
    await asAdmin(async (contract, session) => {
      await contract.methods.accept_admin().send({ from: session.address, fee: { paymentMethod: await sponsored() } })
      console.log(`${session.address.toString()} is now the admin`)
    })
  },

  async ticket([account]) {
    const state = await loadState()
    const { info } = await nodeInfo()
    const ticket = await signFeeTicket(await opsKey(state), {
      fpc: state.fpc!,
      chainId: info.l1ChainId,
      version: info.rollupVersion,
      account,
      ticketId: randomTicketId(),
      expiresAt: roundedExpiry(Math.floor(Date.now() / 1000), TICKET_TTL_SECONDS),
      maxL2Gas: Number(process.env.MAX_L2_GAS ?? FPC_POLICY_CAPS.l2Gas),
      maxDaGas: Number(process.env.MAX_DA_GAS ?? FPC_POLICY_CAPS.daGas),
    })
    console.log(JSON.stringify(ticket, (_, v) => (typeof v === 'bigint' ? v.toString() : v)))
  },

  async costs([contract, count]) {
    if (!contract) throw new Error('usage: pnpm fpc costs <CrispAztec address> [count]')
    await costs(NODE_URL, contract, count ? Number(count) : undefined)
  },

  async prove() {
    await refuseMainnet()
    const state = await loadState()
    await prove({ state, connectWithFpc: (ticket) => connectWithFpc(state, ticket), connect: () => connect(state), sponsored, saveState })
  },
}

const [command, ...args] = process.argv.slice(2)
const run = commands[command ?? '']
if (!run) {
  console.error(`usage: pnpm fpc <${Object.keys(commands).join('|')}>`)
  process.exit(2)
}
await run(args)
process.exit(0)

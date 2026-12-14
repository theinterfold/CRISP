// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

// Operate a `CrispFpc` (extensions/aztec/contracts/crisp_fpc) on a live Aztec network. See `contracts/crisp_fpc/README.md`.
//
//   pnpm fpc init                      keys for the deployer account and the ticket signer (state file, gitignored)
//   pnpm fpc deploy                    deploy CrispFpc: admin = the account, ticket signer = the operator key. The SponsoredFPC pays;
//                                      PAY=claim: the account pays with Fee Juice it bridged to itself (`bridge --to account`), the
//                                      mainnet way (there is no SponsoredFPC there)
//   pnpm fpc bridge [amount] [--to account]   bridge Fee Juice from L1 to the FPC, or to the deployer account (testnet: mints it first; one mint is 1000 FJ)
//   pnpm fpc claim                     claim what `bridge` sent, onto the FPC
//   pnpm fpc claim-self                claim what `bridge --to account` sent, onto the deployer account (e.g. to run a keeper from it)
//   pnpm fpc balance [address]         Fee Juice balance (default: the FPC)
//   pnpm fpc policy                    the policy in effect and the one scheduled
//   pnpm fpc set-policy                schedule a new policy (takes effect after one hour)
//   pnpm fpc prove                     the proof: a sponsored transaction, and the transactions the FPC refuses
//   pnpm fpc costs <CrispAztec>        what registrations and ballots of a deployed CrispAztec cost in Fee Juice
//   pnpm fpc ticket <account>          print a ticket for an account (to try a client by hand)
//
// Environment: AZTEC_NODE_URL (default: the Aztec testnet), L1_RPC_URL and PRIVATE_KEY (the L1 key that pays for `bridge`),
// CRISP_FPC_STATE (the state file; default `.work/fpc-<l1 chain>-<rollup version>.json`). The deployer account pays for
// `deploy` and `claim` through the network's SponsoredFPC, which the testnet has. Anything that sends refuses to run on
// Ethereum mainnet's Aztec network: the mainnet deployment is made by its owners (see the README).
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
import { CrispFpcFeePaymentMethod } from '../../sdk/src/fpc'
import { type FeeTicket, policySignerHalves, randomTicketId, signFeeTicket } from '../../sdk/src/fpc-ticket'
import { connectAztec, type AztecSession } from '../../sdk/src/session'
import { E2E_DIR } from './config'
import { costs } from './fpc-costs'
import { prove } from './fpc-prove'

const NODE_URL = process.env.AZTEC_NODE_URL ?? 'https://aztec-testnet.drpc.org'
const FJ = 10n ** 18n
const fj = (value: bigint) => `${formatUnits(value, 18)} FJ`

export type State = {
  account: { secret: string; salt: string; signingKey: string }
  operatorKey: Hex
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

const loadState = async (): Promise<State> => {
  const path = await statePath()
  if (!existsSync(path)) throw new Error(`No state at ${path}: run \`pnpm fpc init\` first`)
  return JSON.parse(readFileSync(path, 'utf8'))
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

const connect = async (state: State): Promise<AztecSession> =>
  connectAztec(NODE_URL, {
    account: { secret: Fr.fromHexString(state.account.secret), salt: Fr.fromHexString(state.account.salt), signingKey: Fq.fromHexString(state.account.signingKey) },
  })

/** A session whose fees the FPC under test pays, with tickets from the operator key. */
const connectWithFpc = async (state: State, ticket?: (account: AztecAddress) => Promise<FeeTicket>) => {
  const { info } = await nodeInfo()
  const fpc = AztecAddress.fromStringUnsafe(state.fpc!)
  const signer = state.operatorKey
  return connectAztec(NODE_URL, {
    account: { secret: Fr.fromHexString(state.account.secret), salt: Fr.fromHexString(state.account.salt), signingKey: Fq.fromHexString(state.account.signingKey) },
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
            expiresAt: BigInt(Math.floor(Date.now() / 1000) + 30 * 60),
          })),
    },
  })
}

const policyFromEnv = async (state: State) => {
  const { node } = await nodeInfo()
  const fees = await node.getCurrentMinFees()
  const env = (name: string, fallback: bigint) => (process.env[name] ? BigInt(process.env[name]!) : fallback)
  return {
    ...policySignerHalves(privateKeyToAccount(state.operatorKey).publicKey),
    max_l2_gas: Number(env('MAX_L2_GAS', 6_540_000n)),
    max_da_gas: Number(env('MAX_DA_GAS', 117_624n)),
    // Fifty times the current price: wallets bid the worst predicted price plus padding, and a policy change takes an hour.
    max_fee_per_l2_gas: env('MAX_FEE_PER_L2_GAS', BigInt(fees.feePerL2Gas) * 50n),
    max_fee_per_da_gas: env('MAX_FEE_PER_DA_GAS', BigInt(fees.feePerDaGas) * 50n + 1_000_000_000n),
    max_priority_fee_per_l2_gas: env('MAX_PRIORITY_FEE_PER_L2_GAS', 0n),
    max_priority_fee_per_da_gas: env('MAX_PRIORITY_FEE_PER_DA_GAS', 0n),
  }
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

const commands: Record<string, (args: string[]) => Promise<void>> = {
  async init() {
    const path = await statePath()
    if (existsSync(path)) throw new Error(`${path} exists`)
    const state: State = {
      account: { secret: Fr.random().toString(), salt: Fr.random().toString(), signingKey: Fq.random().toString() },
      operatorKey: generatePrivateKey(),
    }
    await saveState(state)
    const session = await connect(state)
    console.log(`state: ${path}`)
    console.log(`deployer / admin account: ${session.address.toString()}`)
    console.log(`ticket signer public key: ${privateKeyToAccount(state.operatorKey).publicKey}`)
    await session.stop()
  },

  async deploy() {
    await refuseMainnet()
    const state = await loadState()
    const session = await connect(state)
    try {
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
      const { contract } = await retryUntilMessageSeen(() => CrispFpcContract.deploy(session.wallet, session.address, policy).send({ from: session.address, fee: { paymentMethod } }))
      delete state.claim
      state.fpc = contract.address.toString()
      await saveState(state)
      console.log(`CrispFpc deployed at ${state.fpc}`)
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

  async policy() {
    const state = await loadState()
    const session = await connect(state)
    try {
      const contract = CrispFpcContract.at(AztecAddress.fromStringUnsafe(state.fpc!), session.wallet)
      await session.wallet.registerContract((await session.node.getContract(contract.address))!, CrispFpcContractArtifact)
      const show = (v: unknown) => JSON.stringify(v, (_, x) => (typeof x === 'bigint' ? x.toString() : x))
      console.log('admin ', (await contract.methods.get_admin().simulate({ from: session.address })).result.toString())
      console.log('policy', show((await contract.methods.get_policy().simulate({ from: session.address })).result))
    } finally {
      await session.stop()
    }
  },

  async 'set-policy'() {
    await refuseMainnet()
    const state = await loadState()
    const session = await connect(state)
    try {
      const contract = CrispFpcContract.at(AztecAddress.fromStringUnsafe(state.fpc!), session.wallet)
      await session.wallet.registerContract((await session.node.getContract(contract.address))!, CrispFpcContractArtifact)
      await contract.methods.set_policy(await policyFromEnv(state)).send({ from: session.address, fee: { paymentMethod: await sponsored() } })
      console.log('scheduled; it takes effect after the policy delay (one hour)')
    } finally {
      await session.stop()
    }
  },

  async ticket([account]) {
    const state = await loadState()
    const { info } = await nodeInfo()
    const ticket = await signFeeTicket(state.operatorKey, {
      fpc: state.fpc!,
      chainId: info.l1ChainId,
      version: info.rollupVersion,
      account,
      ticketId: randomTicketId(),
      expiresAt: BigInt(Math.floor(Date.now() / 1000) + 30 * 60),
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

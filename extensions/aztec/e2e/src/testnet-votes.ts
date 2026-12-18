// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

// Driver of a token-weighted round on Sepolia + the Aztec testnet, step by step (each step can be rerun):
//
//   STATE=<state.json> pnpm testnet:votes prep            mint votes to the voters, self-delegate
//   STATE=<state.json> pnpm testnet:votes request <label> Interfold.request (the creator's one transaction)
//   STATE=<state.json> pnpm testnet:votes vote <e3Id>     enroll, bind staging keys and cast every voter's ballot
//   STATE=<state.json> pnpm testnet:votes status <e3Id>
//
// The state file holds no secrets except the voters' throwaway keys; it also carries the deployment:
//   { rpc, serverUrl, aztecNodeUrl, interfold, feeToken, program, aztecContract, token, serverSigner, voters: [{ key }], rounds: {} }
// `token` is an ERC20Votes with an open `mint` (`MockVotesToken` of `l1/contracts/test`). Keys are read from the environment, never from the
// state file: CREATOR_KEY (poll creator), DEPLOYER_KEY (owner of the fee token, funds the voters).

import { existsSync, readFileSync, writeFileSync } from 'node:fs'
import { createRequire } from 'node:module'

import { buildCast, CrispAztecVotes, connectAztec, destroyVotesStagingPassProver, destroyStagingPassProver, ensureEnrolled, getRemoteInputConfig } from '@crisp-e3/aztec'
import { CrispSDK, destroyBBApi, setCircuits } from '@crisp-e3/sdk'
import { loadCircuits } from '@crisp-e3/sdk/insecure-64'
import {
  createPublicClient,
  createWalletClient,
  encodeAbiParameters,
  http,
  parseAbi,
  parseEther,
  parseEventLogs,
  type WriteContractParameters,
  type Address,
  type Hex,
} from 'viem'
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts'
import { sepolia } from 'viem/chains'

import { INSECURE_CONFIG_ID } from './config'

const require = createRequire(import.meta.url)
const interfoldAbi = (require('../../../../packages/crisp-contracts/node_modules/@interfold/contracts/artifacts/contracts/Interfold.sol/Interfold.json') as { abi: never[] }).abi

type State = {
  rpc: string
  serverUrl: string
  aztecNodeUrl: string
  interfold: Address
  feeToken: Address
  program: Address
  aztecContract: string
  token: Address
  serverSigner: Address
  voters: { key: Hex }[]
  rounds: Record<string, unknown>
}

const stateFile = process.env.STATE
if (!stateFile) throw new Error('STATE=<state.json> is required')
const state = JSON.parse(readFileSync(stateFile, 'utf8')) as State
const save = () => writeFileSync(stateFile, `${JSON.stringify(state, (_, v) => (typeof v === 'bigint' ? v.toString() : v), 2)}\n`)
const log = (message: string) => console.log(`${new Date().toISOString()} ${message}`)
const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms))
const key = (name: string): Hex => {
  const value = process.env[name]?.trim()
  if (!value) throw new Error(`${name} is required`)
  return value as Hex
}

/** Sepolia: a fixed price in wei (0.05 gwei), as the repo's rules for testnet sends. */
const gas = { gasPrice: 50_000_000n } as const
const l1 = createPublicClient({ chain: sepolia, transport: http(state.rpc) })
const wallet = (privateKey: Hex) => createWalletClient({ account: privateKeyToAccount(privateKey), chain: sepolia, transport: http(state.rpc) })
const send = async (privateKey: Hex, call: Omit<WriteContractParameters, 'account' | 'chain'>) => {
  const w = wallet(privateKey)
  const hash = await w.writeContract({ ...gas, ...call } as WriteContractParameters)
  const receipt = await l1.waitForTransactionReceipt({ hash })
  if (receipt.status !== 'success') throw new Error(`${hash} reverted`)
  return { hash, receipt }
}

const tokenAbi = parseAbi([
  'function mint(address to, uint256 amount)',
  'function approve(address spender, uint256 amount) returns (bool)',
  'function delegate(address delegatee)',
  'function getVotes(address) view returns (uint256)',
])
const programAbi = parseAbi([
  'function getRound(uint256 e3Id) view returns ((bytes32 paramsHash, uint256 numOptions, uint256 inputLimit, bool keyRelayed, bool rootSubmitted, uint256 inputRoot, uint256 numInputs))',
  'function decodeTally(uint256 e3Id) view returns (uint256[])',
  'function earliestVotingStart() view returns (uint256)',
  'function weightOf(uint256 e3Id, address slot) view returns (uint256)',
])
const STAGES = ['None', 'Requested', 'CommitteeFinalized', 'KeyPublished', 'CiphertextReady', 'Complete', 'Failed'] as const
const NUM_OPTIONS = 2
const WEIGHT = 10n
const BALLOTS = [
  [10, 0],
  [0, 10],
  [10, 0],
]

const voterKeys = (): Hex[] => {
  if (state.voters.length === 0) {
    state.voters = BALLOTS.map(() => ({ key: generatePrivateKey() }))
    save()
  }
  return state.voters.map((v) => v.key)
}

const prep = async () => {
  const deployer = key('DEPLOYER_KEY')
  for (const [i, voterKey] of voterKeys().entries()) {
    const voter = privateKeyToAccount(voterKey).address
    if ((await l1.getBalance({ address: voter })) < parseEther('0.002')) {
      const hash = await wallet(deployer).sendTransaction({ ...gas, to: voter, value: parseEther('0.003') })
      await l1.waitForTransactionReceipt({ hash })
      log(`voter${i + 1} ${voter} funded (tx ${hash})`)
    }
    if ((await l1.readContract({ address: state.token, abi: tokenAbi, functionName: 'getVotes', args: [voter] })) === 0n) {
      const minted = await send(deployer, { address: state.token, abi: tokenAbi, functionName: 'mint', args: [voter, WEIGHT] })
      log(`voter${i + 1} minted ${WEIGHT} (tx ${minted.hash})`)
      const delegated = await send(voterKey, { address: state.token, abi: tokenAbi, functionName: 'delegate', args: [voter] })
      log(`voter${i + 1} self-delegated (tx ${delegated.hash})`)
    }
  }
  log('voters ready')
}

const request = async (label: string) => {
  const creator = key('CREATOR_KEY')
  const creatorAddress = privateKeyToAccount(creator).address
  const owner = key('DEPLOYER_KEY')
  const votingSeconds = Number(process.env.VOTING_SECONDS ?? 3600)
  const buffer = BigInt(process.env.START_BUFFER_SECONDS ?? 900)
  const program = { address: state.program, abi: programAbi } as const
  const earliest = (await l1.readContract({ ...program, functionName: 'earliestVotingStart' })) as bigint
  const inputStart = earliest + buffer
  const inputEnd = inputStart + BigInt(votingSeconds)
  const name = Buffer.from('OpenVM')
  const head = Buffer.alloc(8)
  head.writeBigUInt64LE(BigInt(name.length))
  const batch = Buffer.alloc(4)
  batch.writeUInt32LE(4)
  const computeProviderParams = `0x${Buffer.concat([head, name, Buffer.from([0]), batch]).toString('hex')}` as Hex
  // token, minVotingPower, numOptions, creditMode (CUSTOM = 1), credits (0), censusMode (ONCHAIN = 2), requestedDivisor (0 = minimum)
  const customParams = encodeAbiParameters(
    [{ type: 'address' }, { type: 'uint256' }, { type: 'uint256' }, { type: 'uint256' }, { type: 'uint256' }, { type: 'uint256' }, { type: 'uint256' }],
    [state.token, 1n, BigInt(NUM_OPTIONS), 1n, 0n, 2n, 0n],
  )
  const requestParams = {
    committeeSize: 0,
    inputWindow: [inputStart, inputEnd] as [bigint, bigint],
    e3Program: state.program,
    paramSet: 4,
    computeProviderParams,
    customParams,
    expectedFeeToken: state.feeToken,
    expectedCryptoConfigId: INSECURE_CONFIG_ID,
    maxFee: 2n ** 255n,
  }
  const interfold = { address: state.interfold, abi: interfoldAbi } as const
  const fee = (await l1.readContract({ ...interfold, functionName: 'getE3Quote', args: [requestParams] })) as bigint
  requestParams.maxFee = fee
  log(`request ${label}: window ${inputStart}..${inputEnd}, fee ${fee} (6-decimals fee token)`)
  const minted = await send(owner, { address: state.feeToken, abi: tokenAbi, functionName: 'mint', args: [creatorAddress, fee * 2n] })
  log(`fee token minted (tx ${minted.hash})`)
  const approved = await send(creator, { address: state.feeToken, abi: tokenAbi, functionName: 'approve', args: [state.interfold, fee] })
  log(`fee approved (tx ${approved.hash})`)
  const requested = await send(creator, { ...interfold, functionName: 'request', args: [requestParams] } as never)
  const [event] = parseEventLogs({ abi: interfoldAbi, eventName: 'E3Requested', logs: requested.receipt.logs })
  const e3Id = (event as unknown as { args: { e3Id: bigint } }).args.e3Id
  log(`E3 ${e3Id} requested: tx ${requested.hash}, block ${requested.receipt.blockNumber}`)
  state.rounds[label] = { e3Id: e3Id.toString(), requestTx: requested.hash, requestBlock: requested.receipt.blockNumber.toString(), inputStart: inputStart.toString(), inputEnd: inputEnd.toString() }
  save()
}

const stage = async (e3Id: bigint) =>
  STAGES[Number(await l1.readContract({ address: state.interfold, abi: interfoldAbi, functionName: 'getE3Stage', args: [e3Id] }))]

const status = async (e3Id: bigint) => {
  const round = (await l1.readContract({ address: state.program, abi: programAbi, functionName: 'getRound', args: [e3Id] })) as {
    keyRelayed: boolean
    rootSubmitted: boolean
    inputRoot: bigint
    numInputs: bigint
  }
  log(`E3 ${e3Id}: stage ${await stage(e3Id)}, keyRelayed ${round.keyRelayed}, rootSubmitted ${round.rootSubmitted}, root ${round.inputRoot}, inputs ${round.numInputs}`)
}

const vote = async (e3Id: bigint) => {
  const label = Object.entries(state.rounds).find(([, r]) => (r as { e3Id: string }).e3Id === e3Id.toString())?.[0] ?? 'unlabelled'
  setCircuits(await loadCircuits())
  const sdk = new CrispSDK(state.serverUrl)
  const committeePublicKey = await (async () => {
    for (;;) {
      try {
        return await sdk.getRoundPublicKey(e3Id)
      } catch {
        log('waiting for the committee public key from the server')
        await sleep(15_000)
      }
    }
  })()
  const { staging_max_requests: maxRequests } = await getRemoteInputConfig(state.serverUrl)
  const keys = voterKeys()
  const sessions = []
  try {
    const only = (process.env.ONLY_VOTERS ?? '').split(',').filter(Boolean)
    for (const [i, voterKey] of keys.entries()) {
      if (only.length > 0 && !only.includes(String(i + 1))) continue
      const account = privateKeyToAccount(voterKey)
      const started = Date.now()
      const session = await connectAztec(state.aztecNodeUrl)
      sessions.push(session)
      const votes = await CrispAztecVotes.connect(session, state.aztecContract)
      // The round's window has started on Aztec and the keeper relayed the key before anything is enrolled.
      const inputStart = BigInt(((state.rounds[label] ?? {}) as { inputStart?: string }).inputStart ?? '0')
      let committeeKeyCommitment: Hex | undefined
      for (;;) {
        const now = BigInt(Number((await session.node.getBlock('latest'))!.header.globalVariables.timestamp))
        committeeKeyCommitment = await votes.getCommitteeKey(e3Id).catch(() => undefined)
        if (committeeKeyCommitment && now >= inputStart) break
        log(`waiting: Aztec time ${now}, window starts ${inputStart}, key on Aztec ${committeeKeyCommitment ? 'yes' : 'no'}`)
        await sleep(60_000)
      }
      const census = await ensureEnrolled({
        votes,
        l1,
        program: state.program,
        e3Id,
        slots: [account.address],
        serverUrl: state.serverUrl,
        onEnrolling: (slots) => log(`voter${i + 1}: enrolling ${slots.join(',')}`),
      })
      const storage = { get: async (k: string) => (state as never as Record<string, string>)[k], set: async (k: string, v: string) => ((state as never as Record<string, string>)[k] = v, save()) }
      const { secret, stagingTree } = await votes.stagingKey({
        e3Id,
        slot: account.address,
        signer: (typedData) => account.signTypedData(typedData as never),
        program: state.program,
        l1ChainId: sepolia.id,
        storage,
      })
      // VOTER_SERVER_URLS={"3":"http://…"}: a voter stages with another server (of the same signer) that never posts to Avail.
      const serverUrl = (JSON.parse(process.env.VOTER_SERVER_URLS ?? '{}') as Record<string, string>)[String(i + 1)] ?? state.serverUrl
      if (serverUrl !== state.serverUrl) log(`voter${i + 1}: staging with ${serverUrl}`)
      const args = await buildCast({
        serverUrl,
        program: state.program,
        l1ChainId: sepolia.id,
        e3Id,
        slot: account.address,
        credits: WEIGHT,
        numOptions: NUM_OPTIONS,
        census,
        committeePublicKey,
        committeeKeyCommitment,
        availabilitySigner: state.serverSigner,
        staging: { secret, stagingTree, maxRequests, counter: 0 },
        ballot: { vote: BALLOTS[i], sign: (typedData) => account.signTypedData(typedData as never) },
        onProgress: (progress) => log(`voter${i + 1}: ${JSON.stringify(progress)}`),
      })
      const sent = await votes.cast(args)
      log(`voter${i + 1}: cast ${JSON.stringify(BALLOTS[i])} in ${Math.round((Date.now() - started) / 1000)}s, tx ${sent.txHash} (Aztec block ${sent.blockNumber})`)
      const round = (state.rounds[label] ?? {}) as Record<string, unknown>
      round[`cast${i + 1}`] = { tx: sent.txHash, block: String(sent.blockNumber) }
      state.rounds[label] = round
      save()
    }
  } finally {
    for (const session of sessions) await Promise.resolve(session.stop()).catch(() => undefined)
    await Promise.resolve(destroyBBApi()).catch(() => undefined)
    await destroyVotesStagingPassProver().catch(() => undefined)
    await destroyStagingPassProver().catch(() => undefined)
  }
}

/** Sepolia sends and the Aztec testnet only: refuse any other L1 before a transaction is built. */
const assertSepolia = async () => {
  const rpcChain = await l1.getChainId()
  if (rpcChain !== sepolia.id) throw new Error(`The L1 RPC is chain ${rpcChain}, not Sepolia (${sepolia.id})`)
  const response = await fetch(state.aztecNodeUrl, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'node_getNodeInfo', params: [] }),
  })
  const info = (await response.json()) as { result?: { l1ChainId?: number } }
  if (info.result?.l1ChainId !== sepolia.id) {
    throw new Error(`The Aztec node ${state.aztecNodeUrl} settles on L1 chain ${info.result?.l1ChainId}, not Sepolia (${sepolia.id})`)
  }
}

const [command, argument] = process.argv.slice(2)
try {
  await assertSepolia()
  if (command === 'prep') await prep()
  else if (command === 'request') await request(argument ?? 'round')
  else if (command === 'vote') await vote(BigInt(argument))
  else if (command === 'status') await status(BigInt(argument))
  else throw new Error('usage: prep | request <label> | vote <e3Id> | status <e3Id>')
} finally {
  if (existsSync(stateFile)) save()
}
process.exit(0)

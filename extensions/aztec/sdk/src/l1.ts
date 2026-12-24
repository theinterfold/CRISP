// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

import { parseAbi, type Address, type Hex, type PublicClient, type WalletClient } from 'viem'

import { decodeGatedParams } from './gatedParams'
import { type GatedRoundConfig, type ListRoundConfig, type RoundConfig, type VotesRoundConfig, roundContent, roundIdOf } from './messages'
import { decodeCustomParams, type RoundRules } from './rules'

/** The part of `CRISPAztecProgram` and `CRISPRemoteProgram` this package calls or reads. */
export const programAbi = parseAbi([
  'function interfold() view returns (address)',
  'function l2Program() view returns (bytes32)',
  'function rollupVersion() view returns (uint256)',
  'function scopeHashOf(uint256 e3Id) view returns (uint256)',
  'function getRound(uint256 e3Id) view returns ((bytes32 paramsHash, uint256 numOptions, uint256 inputLimit, bool keyRelayed, bool rootSubmitted, uint256 inputRoot, uint256 numInputs))',
  'function publishCommitteeKey(uint256 e3Id)',
  'function submitInputRoot(uint256 e3Id, uint256 inputRoot, uint256 numInputs, uint256 epoch, uint256 numCheckpointsInEpoch, uint256 leafIndex, bytes32[] path)',
  'event RoundConfigSent(uint256 indexed e3Id, bytes32 content)',
  'event CommitteeKeyRelayed(uint256 indexed e3Id, bytes32 committeePublicKey)',
  'event InputRootSubmitted(uint256 indexed e3Id, uint256 inputRoot, uint256 numInputs)',
  'event L1ToL2MessageSent(uint256 indexed e3Id, bytes32 content, bytes32 leaf, uint256 index)',
])

/** The part of `CRISPAztecProgram` (and `CRISPAztecGatedProgram`) this package reads, besides {@link programAbi}. */
export const passportProgramAbi = parseAbi(['function censusLimitOf(uint256 e3Id) view returns (uint256)'])

/** The part of the Interfold controller this package reads. */
export const interfoldAbi = parseAbi([
  'function getE3Stage(uint256 e3Id) view returns (uint8)',
  'function getE3(uint256 e3Id) view returns ((uint256 seed, uint8 committeeSize, uint256 requestBlock, uint256[2] inputWindow, bytes32 encryptionSchemeId, address e3Program, uint8 paramSet, bytes customParams, address decryptionVerifier, address pkVerifier, bytes32 committeePublicKey, bytes32 ciphertextOutput, bytes plaintextOutput, address requester, bytes32 ciphertextCommitment))',
])

/** `IInterfold.E3Stage`. */
export const E3_STAGE = {
  None: 0,
  Requested: 1,
  CommitteeFinalized: 2,
  KeyPublished: 3,
  CiphertextReady: 4,
  Complete: 5,
  Failed: 6,
} as const

export type L1ToL2Message = { content: Hex; leaf: Hex; index: bigint }

/** `CRISPRemoteProgram.Round`, the L1 record of a round. */
export type L1Round = {
  numOptions: bigint
  inputLimit: bigint
  keyRelayed: boolean
  rootSubmitted: boolean
  inputRoot: bigint
  numInputs: bigint
}

export const getL1Round = async (client: PublicClient, program: Address, e3Id: bigint): Promise<L1Round> => {
  const round = await client.readContract({ address: program, abi: programAbi, functionName: 'getRound', args: [e3Id] })

  return { ...round }
}

/**
 * Rebuild the ROUND configuration the program sent for `e3Id` (the full Interfold id; the message carries its `roundId`) from L1 state, and check it against the content the
 * program announced. A keeper opens the round on L2 from this, so a mismatch means L1 and this package disagree
 * on the message layout, and the L2 contract would refuse the consumption anyway.
 */
export const getRoundConfig = async (
  client: PublicClient,
  program: Address,
  e3Id: bigint,
  /** The block to look for the round's `RoundConfigSent` from; the round cannot predate the program's deployment. */
  fromBlock = 0n,
  /** Blocks per `eth_getLogs` request, for a provider that caps the range (`LOG_WINDOW`); one request when omitted. */
  window?: bigint,
): Promise<RoundConfig & { e3Id: bigint; rules: RoundRules }> => {
  const [interfold, scopeHash, round] = await Promise.all([
    client.readContract({ address: program, abi: programAbi, functionName: 'interfold' }),
    client.readContract({ address: program, abi: programAbi, functionName: 'scopeHashOf', args: [e3Id] }),
    getL1Round(client, program, e3Id),
  ])
  const e3 = await client.readContract({ address: interfold, abi: interfoldAbi, functionName: 'getE3', args: [e3Id] })
  const censusLimit = await client.readContract({ address: program, abi: passportProgramAbi, functionName: 'censusLimitOf', args: [e3Id] })
  const rules = decodeCustomParams(e3.customParams)
  const config: RoundConfig & { e3Id: bigint; rules: RoundRules } = {
    e3Id,
    roundId: roundIdOf(e3Id),
    numOptions: rules.numOptions,
    credits: rules.credits,
    inputStart: e3.inputWindow[0],
    inputEnd: e3.inputWindow[1],
    censusLimit,
    scopeHash,
    minAge: rules.minAge,
    allowMockDocuments: rules.allowMockDocuments,
    nationalityMode: rules.nationalityMode,
    nationalityCommitment: rules.nationalityCommitment,
    rules,
  }

  const [sent] = await readFrom(client, fromBlock, window, (from, to) =>
    client.getContractEvents({
      address: program,
      abi: programAbi,
      eventName: 'RoundConfigSent',
      args: { e3Id },
      fromBlock: from,
      toBlock: to,
    }),
  )
  if (sent && BigInt(sent.args.content as Hex) !== roundContent(config)) {
    throw new Error(`Round ${e3Id}: the configuration rebuilt from L1 does not hash to the content the program sent`)
  }

  return config
}

/**
 * The round's committee key commitment as Interfold records it on L1: what the KEY message carries to Aztec and what a ballot
 * must be encrypted under. Read it through an RPC the user chose, never one a server named: `buildCast`'s
 * `committeeKeyCommitment` is only as trustworthy as its source.
 */
export const getL1CommitteeKeyCommitment = async (client: PublicClient, interfold: Address, e3Id: bigint): Promise<Hex> => {
  const { committeePublicKey } = await client.readContract({ address: interfold, abi: interfoldAbi, functionName: 'getE3', args: [e3Id] })
  if (/^0x0*$/.test(committeePublicKey)) throw new Error(`Round ${e3Id} has no committee key on L1 yet`)

  return committeePublicKey
}

/** Every L1→L2 message the program sent for a round, oldest first (the ROUND message, then the KEY message). */
export const getSentMessages = async (
  client: PublicClient,
  program: Address,
  e3Id: bigint,
  fromBlock = 0n,
  window?: bigint,
): Promise<L1ToL2Message[]> => {
  const logs = await readFrom(client, fromBlock, window, (from, to) =>
    client.getContractEvents({
      address: program,
      abi: programAbi,
      eventName: 'L1ToL2MessageSent',
      args: { e3Id },
      fromBlock: from,
      toBlock: to,
    }),
  )

  return logs.map(({ args }) => ({ content: args.content as Hex, leaf: args.leaf as Hex, index: args.index as bigint }))
}

/** Blocks per `eth_getLogs` request of {@link scanInWindows}; providers cap the range, many at 10,000. */
export const LOG_WINDOW = 5_000n

/**
 * Read logs over `[from, to]` in windows of at most `window` blocks, oldest first, so a provider that caps the range of
 * `eth_getLogs` still serves a scan from a deployment block months old. `read` takes inclusive bounds.
 */
export const scanInWindows = async <T>(
  from: bigint,
  to: bigint,
  read: (from: bigint, to: bigint) => Promise<T[]>,
  window: bigint = LOG_WINDOW,
): Promise<T[]> => {
  if (window < 1n) throw new Error('A log window must hold at least one block')
  const found: T[] = []
  for (let start = from; start <= to; start += window) {
    const end = start + window - 1n < to ? start + window - 1n : to
    found.push(...(await read(start, end)))
  }

  return found
}

/** One `getContractEvents` read from `fromBlock` to the head: a single request, or windows of `window` blocks when it is given. */
const readFrom = async <T>(
  client: PublicClient,
  fromBlock: bigint,
  window: bigint | undefined,
  read: (from: bigint, to?: bigint) => Promise<T[]>,
): Promise<T[]> => (window === undefined ? read(fromBlock) : scanInWindows(fromBlock, await client.getBlockNumber(), read, window))

/**
 * The gas limit for an estimate: the estimate plus a quarter. These calls write to Aztec's Inbox or Outbox, whose cost
 * depends on tree state that can move between the estimate and inclusion. A limit of exactly the estimate can then run
 * a sub-call out of gas. Unused gas is refunded.
 */
const withHeadroom = (estimate: bigint): bigint => estimate + estimate / 4n

const GWEI = 1_000_000_000n

/**
 * How an L1 write is priced and how far it may go. The tip starts at the node's `eth_maxPriorityFeePerGas` (never below
 * `minTip`) and climbs by `bumpPercent` for each replacement up to `maxTip`; the fee cap follows the base fee (twice the base
 * fee plus the tip, so a rise of the base fee does not strand the transaction) but never exceeds `maxFeePerGas`; when the
 * base fee plus the tip is above `maxFeePerGas` nothing is sent. The price paid is the base fee plus the tip, never the cap.
 */
export type L1FeePolicy = {
  /** Floor of the priority fee, in wei. */
  minTip: bigint
  /** Ceiling of the priority fee, in wei. */
  maxTip: bigint
  /** Ceiling of `maxFeePerGas`, in wei: the most per gas the write may be priced at, base fee included. */
  maxFeePerGas: bigint
  /** Growth of tip and fee cap per replacement, in percent; nodes refuse a replacement below +12.5%. */
  bumpPercent: bigint
  /** Replacements sent, after the first transaction, within one call. */
  maxReplacements: number
  receiptTimeoutMs: number
}

/** Mainnet-safe defaults: the node's tip, at most 5 gwei, and at most 100 gwei per gas all in. Testnets sit far below both. */
export const DEFAULT_L1_FEE_POLICY: L1FeePolicy = {
  minTip: 1_000_000n,
  maxTip: 5n * GWEI,
  maxFeePerGas: 100n * GWEI,
  bumpPercent: 150n,
  maxReplacements: 5,
  receiptTimeoutMs: 60_000,
}

/** The base fee plus the tip is above the policy's cap on the price per gas: sending now would overpay, so wait. */
export class FeeCapExceeded extends Error {
  constructor(
    readonly baseFeePerGas: bigint,
    readonly tip: bigint,
    readonly maxFeePerGas: bigint,
  ) {
    super(`L1 fee cap: base fee ${baseFeePerGas} + tip ${tip} wei per gas is above the cap of ${maxFeePerGas}`)
    this.name = 'FeeCapExceeded'
  }
}

/**
 * What an earlier call left pending, so the next one replaces it instead of starting again at a low tip: a transaction that
 * is still in the mempool blocks its nonce, and a new one at the starting tip is refused as an underpriced replacement. Keep
 * one per write (the keeper keys it by action and round) and pass it to every attempt of that write.
 */
export type PendingSend = { nonce: number; hashes: Hex[]; maxFeePerGas: bigint; maxPriorityFeePerGas: bigint }

export type SendOptions = {
  policy?: Partial<L1FeePolicy>
  pending?: { current?: PendingSend }
  /** Called before each transaction with the most it can cost (`gas * maxFeePerGas`); throw to refuse. */
  authorize?: (worstCaseWei: bigint) => void
  /** Called once with what the mined transaction cost (`gasUsed * effectiveGasPrice`). */
  onSpent?: (wei: bigint) => void
}

const bumped = (value: bigint, percent: bigint) => (value * percent + 99n) / 100n
const atLeastRbf = (next: bigint, previous: bigint) => next >= previous + (previous + 7n) / 8n

/**
 * Send an L1 write and wait for it, under `options.policy`. The first transaction is priced from the latest base fee and the
 * node's tip; when no receipt arrives in time the write is sent again with the SAME nonce and a higher tip and cap, which
 * replaces the pending transaction (on 2026-12-03 a transaction priced at the node's estimate stayed pending on Sepolia for
 * two hours, its nonce blocking every later write). Any of the sent transactions can be the one that mines, so the first
 * receipt wins. A failed call keeps `options.pending`: the next call checks the earlier transactions first and continues the
 * ladder from where it stopped.
 */
export const sendWithReplacement = async (
  wallet: WalletClient,
  client: PublicClient,
  request: Parameters<WalletClient['writeContract']>[0],
  gas: bigint,
  options: SendOptions = {},
): Promise<Hex> => {
  const account = wallet.account
  if (!account) throw new Error('The L1 wallet has no account')
  const policy = { ...DEFAULT_L1_FEE_POLICY, ...options.policy }
  const settle = async (hash: Hex): Promise<Hex> => {
    const receipt = await client.waitForTransactionReceipt({ hash, timeout: policy.receiptTimeoutMs })
    if (options.pending) options.pending.current = undefined
    options.onSpent?.(receipt.gasUsed * receipt.effectiveGasPrice)

    return receipt.transactionHash
  }

  let carried = options.pending?.current
  if (carried) {
    // The earlier call's transactions may have mined since, or have been replaced by someone else's.
    for (const hash of carried.hashes) {
      const mined = await client.getTransactionReceipt({ hash }).catch(() => undefined)
      if (mined) return settle(hash)
    }
    if ((await client.getTransactionCount({ address: account.address, blockTag: 'latest' })) > carried.nonce) carried = undefined
  }

  const nonce = carried?.nonce ?? (await client.getTransactionCount({ address: account.address, blockTag: 'pending' }))
  const sent: Hex[] = [...(carried?.hashes ?? [])]
  let previous = carried && { tip: carried.maxPriorityFeePerGas, fee: carried.maxFeePerGas }
  let replacements = 0
  for (;;) {
    const { baseFeePerGas } = await client.getBlock({ blockTag: 'latest' })
    const base = baseFeePerGas ?? 0n
    let tip: bigint
    if (previous) {
      tip = bumped(previous.tip, policy.bumpPercent)
    } else {
      const suggested = await client.estimateMaxPriorityFeePerGas().catch(() => policy.minTip)
      tip = suggested > policy.minTip ? suggested : policy.minTip
    }
    if (tip > policy.maxTip) tip = policy.maxTip
    let fee = 2n * base + tip
    if (previous && fee < bumped(previous.fee, policy.bumpPercent)) fee = bumped(previous.fee, policy.bumpPercent)
    if (fee > policy.maxFeePerGas) fee = policy.maxFeePerGas
    if (base + tip > policy.maxFeePerGas) {
      if (sent.length === 0) throw new FeeCapExceeded(base, tip, policy.maxFeePerGas)
      fee = 0n
    }
    // A replacement the node would refuse is not sent: the ladder is exhausted (at the tip or fee ceiling), so wait for what is out.
    const replaceable = fee > 0n && (!previous || (atLeastRbf(tip, previous.tip) && atLeastRbf(fee, previous.fee)))
    if (replaceable) {
      options.authorize?.(gas * fee)
      sent.push(await wallet.writeContract({ ...request, gas, nonce, maxFeePerGas: fee, maxPriorityFeePerGas: tip } as typeof request))
      previous = { tip, fee }
      if (options.pending) options.pending.current = { nonce, hashes: [...sent], maxFeePerGas: fee, maxPriorityFeePerGas: tip }
    } else if (sent.length === 0) {
      throw new FeeCapExceeded(base, tip, policy.maxFeePerGas)
    }
    try {
      return await Promise.any(sent.map((hash) => settle(hash)))
    } catch (error) {
      if (!replaceable || replacements >= policy.maxReplacements) throw error
      replacements++
    }
  }
}

/** Relay the committee key to Aztec. Permissionless; the key is read from Interfold. */
export const publishCommitteeKey = async (
  wallet: WalletClient,
  client: PublicClient,
  program: Address,
  e3Id: bigint,
  options?: SendOptions,
): Promise<Hex> => {
  const call = { address: program, abi: programAbi, functionName: 'publishCommitteeKey', args: [e3Id], account: wallet.account } as const
  const { request } = await client.simulateContract(call)

  return sendWithReplacement(wallet, client, request, withHeadroom(await client.estimateContractGas(call)), options)
}

/** The Outbox witness of the ROOT message, as `getL2ToL1MembershipWitness` reports it. */
export type RootWitness = { epoch: bigint; numCheckpointsInEpoch: bigint; leafIndex: bigint; path: Hex[] }

/** Deliver the root the L2 contract reported to the L1 program. Permissionless; the Outbox authenticates the content. */
export const submitInputRoot = async (
  wallet: WalletClient,
  client: PublicClient,
  program: Address,
  args: { e3Id: bigint; inputRoot: bigint; numInputs: bigint; witness: RootWitness },
  options?: SendOptions,
): Promise<Hex> => {
  const { witness } = args
  const call = {
    address: program,
    abi: programAbi,
    functionName: 'submitInputRoot',
    args: [args.e3Id, args.inputRoot, args.numInputs, witness.epoch, witness.numCheckpointsInEpoch, witness.leafIndex, witness.path],
    account: wallet.account,
  } as const
  const { request } = await client.simulateContract(call)

  return sendWithReplacement(wallet, client, request, withHeadroom(await client.estimateContractGas(call)), options)
}

// ---------------------------------------------------------------------------------------------------------
// The votes program (`CRISPAztecVotesProgram`): token-weighted rounds, weights bridged per slot by `enroll`
// ---------------------------------------------------------------------------------------------------------

/** The part of `CRISPAztecVotesProgram` this package reads, besides {@link programAbi}. */
export const votesProgramAbi = parseAbi(['event Enrolled(uint256 indexed e3Id, address indexed slot, uint256 weight, bytes32 leaf)'])

/** The part of the ROUND configuration the votes and the voter-list program share, rebuilt for `e3Id` from L1 state. A keeper opens the round on L2 from this. */
export const getVotesRound = async (client: PublicClient, program: Address, e3Id: bigint): Promise<VotesRoundConfig> => {
  const interfold = await client.readContract({ address: program, abi: programAbi, functionName: 'interfold' })
  const [round, e3] = await Promise.all([
    getL1Round(client, program, e3Id),
    client.readContract({ address: interfold, abi: interfoldAbi, functionName: 'getE3', args: [e3Id] }),
  ])

  return {
    roundId: roundIdOf(e3Id),
    numOptions: round.numOptions,
    inputStart: e3.inputWindow[0],
    inputEnd: e3.inputWindow[1],
    inputLimit: round.inputLimit,
  }
}

/** An ENROLL message the program sent. `leaf` is the Inbox leaf that `CrispAztecVotes.enroll` consumes. */
export type EnrolledMessage = { slot: Address; weight: bigint; leaf: Hex }

/** Every `Enrolled` event of a round (optionally of some slots), oldest first. */
export const getEnrolledMessages = async (
  client: PublicClient,
  program: Address,
  e3Id: bigint,
  options: { slots?: readonly Address[]; fromBlock?: bigint; window?: bigint } = {},
): Promise<EnrolledMessage[]> => {
  const events = await readFrom(client, options.fromBlock ?? 0n, options.window, (from, to) =>
    client.getContractEvents({
      address: program,
      abi: votesProgramAbi,
      eventName: 'Enrolled',
      args: { e3Id, slot: options.slots && [...options.slots] },
      fromBlock: from,
      toBlock: to,
    }),
  )

  return events.map(({ args }) => ({ slot: args.slot as Address, weight: args.weight as bigint, leaf: args.leaf as Hex }))
}

// ---------------------------------------------------------------------------------------------------------
// The voter-list program (`CRISPAztecListProgram`): one vote for each address of a published list
// ---------------------------------------------------------------------------------------------------------

/** The part of `CRISPAztecListProgram` this package reads, besides {@link programAbi}. */
export const listProgramAbi = parseAbi(['function censusRootOf(uint256 e3Id) view returns (uint256)'])

/** Rebuild the ROUND configuration the voter-list program sent for `e3Id` from L1 state. */
export const getListRound = async (client: PublicClient, program: Address, e3Id: bigint): Promise<ListRoundConfig> => {
  const [round, censusRoot] = await Promise.all([
    getVotesRound(client, program, e3Id),
    client.readContract({ address: program, abi: listProgramAbi, functionName: 'censusRootOf', args: [e3Id] }),
  ])

  return { ...round, censusRoot }
}

// ---------------------------------------------------------------------------------------------------------
// The gated program (`CRISPAztecGatedProgram`): the round names the contracts that decide who may vote
// ---------------------------------------------------------------------------------------------------------

/** Rebuild the ROUND configuration the gated program sent for `e3Id` from L1 state. */
export const getGatedRound = async (client: PublicClient, program: Address, e3Id: bigint): Promise<GatedRoundConfig> => {
  const [interfold, scopeHash, censusLimit] = await Promise.all([
    client.readContract({ address: program, abi: programAbi, functionName: 'interfold' }),
    client.readContract({ address: program, abi: programAbi, functionName: 'scopeHashOf', args: [e3Id] }),
    client.readContract({ address: program, abi: passportProgramAbi, functionName: 'censusLimitOf', args: [e3Id] }),
  ])
  const e3 = await client.readContract({ address: interfold, abi: interfoldAbi, functionName: 'getE3', args: [e3Id] })

  return {
    roundId: roundIdOf(e3Id),
    ...decodeGatedParams(e3.customParams),
    inputStart: e3.inputWindow[0],
    inputEnd: e3.inputWindow[1],
    censusLimit,
    scopeHash,
  }
}

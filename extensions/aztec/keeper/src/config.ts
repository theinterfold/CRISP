// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

import type { L1FeePolicy } from '@crisp-e3/aztec'
import { getAddress, isHex, parseEther, parseGwei, type Address, type Hex } from 'viem'

import type { Limits } from './budget'

/** Which Aztec program the keeper serves: ZKPassport rounds (`crisp_aztec`), token-weighted ones (`crisp_aztec_votes`), voter lists (`crisp_aztec_list`) or rounds with gates (`crisp_aztec_gated`). */
export type KeeperKind = 'zkpassport' | 'votes' | 'list' | 'gated'

export type KeeperConfig = {
  kind: KeeperKind
  aztecNodeUrl: string
  l1RpcUrl: string
  /** Pays the gas of the L1 transactions; holds no other authority. */
  l1PrivateKey: Hex
  /** `CRISPAztecProgram` (kind `zkpassport`), `CRISPAztecVotesProgram` (`votes`), `CRISPAztecListProgram` (`list`) or `CRISPAztecGatedProgram` (`gated`) on L1. */
  program: Address
  /** `crisp_aztec`, `crisp_aztec_votes`, `crisp_aztec_list` or `crisp_aztec_gated` on Aztec. */
  contract: string
  /**
   * How the keeper's own Aztec transactions are paid. `sponsored` (default): the network's SponsoredFPC, with a throwaway account.
   * `account`: the account's own Fee Juice balance (mainnet has no SponsoredFPC); `account` then holds the account's keys, which must
   * stay the same between runs and be funded.
   */
  fee: { mode: 'sponsored' } | { mode: 'account'; account: { secret: Hex; salt: Hex; signingKey: Hex } }
  /** First L1 block to look for rounds in: the program's deploy block. Every log scan starts here or later. */
  startBlock: bigint
  pollIntervalMs: number
  /** How L1 writes are priced: the tip ladder and the cap on the price per gas. */
  feePolicy: L1FeePolicy
  /** What the keeper may spend per round and per day; beyond it a round waits for an operator. */
  limits: Limits
  /** Blocks per `eth_getLogs` request, and how many blocks behind the last scanned head each scan restarts (reorg overlap). */
  logWindow: bigint
  reorgDepth: bigint
  /** Where the spend ledger is kept across restarts; in memory when unset. */
  stateFile?: string
  /** A step due for longer than this many seconds is reported as an ALERT. */
  overdueSeconds: number
}

const required = (env: Record<string, string | undefined>, name: string): string => {
  const value = env[name]?.trim()
  if (!value) throw new Error(`${name} is required`)

  return value
}

/** Read the keeper's configuration from the environment; fails on the first missing or malformed value. */
export const loadConfig = (env: Record<string, string | undefined>): KeeperConfig => {
  const l1PrivateKey = required(env, 'KEEPER_L1_PRIVATE_KEY')
  if (!isHex(l1PrivateKey, { strict: true }) || l1PrivateKey.length !== 66)
    throw new Error('KEEPER_L1_PRIVATE_KEY must be a 32-byte hex string')

  const pollIntervalMs = Number(env.KEEPER_POLL_INTERVAL_MS ?? 10_000)
  if (!Number.isInteger(pollIntervalMs) || pollIntervalMs <= 0) throw new Error('KEEPER_POLL_INTERVAL_MS must be a positive integer')

  const kind = env.CRISP_AZTEC_KIND?.trim() || 'zkpassport'
  if (kind !== 'zkpassport' && kind !== 'votes' && kind !== 'list' && kind !== 'gated') {
    throw new Error('CRISP_AZTEC_KIND must be zkpassport, votes, list or gated')
  }

  const feeMode = env.AZTEC_FEE?.trim() || 'sponsored'
  if (feeMode !== 'sponsored' && feeMode !== 'account') throw new Error('AZTEC_FEE must be sponsored or account')
  const key = (name: string): Hex => {
    const value = required(env, name)
    if (!isHex(value, { strict: true })) throw new Error(`${name} must be a hex string`)

    return value
  }
  const fee: KeeperConfig['fee'] =
    feeMode === 'sponsored'
      ? { mode: 'sponsored' }
      : {
          mode: 'account',
          account: { secret: key('AZTEC_ACCOUNT_SECRET'), salt: key('AZTEC_ACCOUNT_SALT'), signingKey: key('AZTEC_ACCOUNT_SIGNING_KEY') },
        }

  const gwei = (name: string, fallback: string): bigint => {
    const value = env[name]?.trim() || fallback
    try {
      return parseGwei(value)
    } catch {
      throw new Error(`${name} must be a decimal number of gwei`)
    }
  }
  const eth = (name: string, fallback: string): bigint => {
    const value = env[name]?.trim() || fallback
    try {
      return parseEther(value)
    } catch {
      throw new Error(`${name} must be a decimal amount of ETH`)
    }
  }
  const count = (name: string, fallback: number): number => {
    const value = Number(env[name] ?? fallback)
    if (!Number.isInteger(value) || value <= 0) throw new Error(`${name} must be a positive integer`)

    return value
  }
  const feePolicy: L1FeePolicy = {
    // Mainnet-shaped defaults: a floor above dust, a tip that can climb to 3 gwei and a price per gas that never passes 80 gwei.
    // A testnet pays far less than any of them. Replacements grow the tip and the cap by 50% (a node wants 12.5%).
    minTip: gwei('KEEPER_L1_MIN_TIP_GWEI', '0.1'),
    maxTip: gwei('KEEPER_L1_MAX_TIP_GWEI', '3'),
    maxFeePerGas: gwei('KEEPER_L1_MAX_FEE_GWEI', '80'),
    bumpPercent: 150n,
    maxReplacements: count('KEEPER_L1_MAX_REPLACEMENTS', 5),
    receiptTimeoutMs: count('KEEPER_L1_RECEIPT_TIMEOUT_SECONDS', 90) * 1000,
  }
  if (feePolicy.minTip > feePolicy.maxTip) throw new Error('KEEPER_L1_MIN_TIP_GWEI is above KEEPER_L1_MAX_TIP_GWEI')
  if (feePolicy.maxTip > feePolicy.maxFeePerGas) throw new Error('KEEPER_L1_MAX_TIP_GWEI is above KEEPER_L1_MAX_FEE_GWEI')

  const limits: Limits = {
    l1WeiPerRound: eth('KEEPER_MAX_ETH_PER_ROUND', '0.05'),
    l1WeiPerDay: eth('KEEPER_MAX_ETH_PER_DAY', '0.15'),
    aztecTxPerRound: count('KEEPER_MAX_AZTEC_TX_PER_ROUND', 12),
    aztecTxPerDay: count('KEEPER_MAX_AZTEC_TX_PER_DAY', 60),
  }

  return {
    kind,
    aztecNodeUrl: required(env, 'AZTEC_NODE_URL'),
    l1RpcUrl: required(env, 'L1_RPC_URL'),
    l1PrivateKey,
    program: getAddress(required(env, 'CRISP_AZTEC_PROGRAM')),
    contract: required(env, 'CRISP_AZTEC_CONTRACT'),
    fee,
    startBlock: BigInt(env.KEEPER_START_BLOCK ?? 0),
    pollIntervalMs,
    feePolicy,
    limits,
    logWindow: BigInt(count('KEEPER_LOG_WINDOW', 5000)),
    reorgDepth: BigInt(count('KEEPER_REORG_DEPTH', 64)),
    stateFile: env.KEEPER_STATE_FILE?.trim() || undefined,
    overdueSeconds: count('KEEPER_OVERDUE_SECONDS', 1800),
  }
}

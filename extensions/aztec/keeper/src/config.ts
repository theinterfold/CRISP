// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

import { getAddress, isHex, type Address, type Hex } from 'viem'

/** Which Aztec program the keeper serves: ZKPassport rounds (`crisp_aztec`) or token-weighted ones (`crisp_aztec_votes`). */
export type KeeperKind = 'zkpassport' | 'votes'

export type KeeperConfig = {
  kind: KeeperKind
  aztecNodeUrl: string
  l1RpcUrl: string
  /** Pays the gas of the L1 transactions; holds no other authority. */
  l1PrivateKey: Hex
  /** `CRISPAztecProgram` (kind `zkpassport`) or `CRISPAztecVotesProgram` (kind `votes`) on L1. */
  program: Address
  /** `crisp_aztec` or `crisp_aztec_votes` on Aztec. */
  contract: string
  /**
   * How the keeper's own Aztec transactions are paid. `sponsored` (default): the network's SponsoredFPC, with a throwaway account.
   * `account`: the account's own Fee Juice balance (mainnet has no SponsoredFPC); `account` then holds the account's keys, which must
   * stay the same between runs and be funded.
   */
  fee: { mode: 'sponsored' } | { mode: 'account'; account: { secret: Hex; salt: Hex; signingKey: Hex } }
  /** First L1 block to look for rounds in. */
  startBlock: bigint
  pollIntervalMs: number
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
  if (kind !== 'zkpassport' && kind !== 'votes') throw new Error('CRISP_AZTEC_KIND must be zkpassport or votes')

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
      : { mode: 'account', account: { secret: key('AZTEC_ACCOUNT_SECRET'), salt: key('AZTEC_ACCOUNT_SALT'), signingKey: key('AZTEC_ACCOUNT_SIGNING_KEY') } }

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
  }
}

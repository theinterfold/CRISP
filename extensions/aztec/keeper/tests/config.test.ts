// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

import { describe, expect, it } from 'vitest'

import { parseEther, parseGwei } from 'viem'

import { loadConfig } from '../src/config'

const env = {
  AZTEC_NODE_URL: 'http://localhost:8080',
  L1_RPC_URL: 'http://localhost:8545',
  KEEPER_L1_PRIVATE_KEY: `0x${'11'.repeat(32)}`,
  CRISP_AZTEC_PROGRAM: '0x5fbdb2315678afecb367f032d93f642f64180aa3',
  CRISP_AZTEC_CONTRACT: `0x${'00'.repeat(31)}01`,
}

describe('loadConfig', () => {
  it('reads the required values and defaults the rest', () => {
    const config = loadConfig(env)
    expect(config.program).toBe('0x5FbDB2315678afecb367f032d93F642f64180aa3')
    expect(config.kind).toBe('zkpassport')
    expect(config.startBlock).toBe(0n)
    expect(config.pollIntervalMs).toBe(10_000)
  })

  it.each(Object.keys(env))('names %s when it is missing', (name) => {
    expect(() => loadConfig({ ...env, [name]: undefined })).toThrow(name)
  })

  it('pays Aztec fees through the SponsoredFPC unless told otherwise', () => {
    expect(loadConfig(env).fee).toEqual({ mode: 'sponsored' })
    expect(() => loadConfig({ ...env, AZTEC_FEE: 'free' })).toThrow(/AZTEC_FEE/)
  })

  it('pays from the keeper account when asked, which needs its keys', () => {
    const account = { AZTEC_ACCOUNT_SECRET: '0x01', AZTEC_ACCOUNT_SALT: '0x02', AZTEC_ACCOUNT_SIGNING_KEY: '0x03' }
    expect(loadConfig({ ...env, AZTEC_FEE: 'account', ...account }).fee).toEqual({
      mode: 'account',
      account: { secret: '0x01', salt: '0x02', signingKey: '0x03' },
    })
    expect(() => loadConfig({ ...env, AZTEC_FEE: 'account' })).toThrow(/AZTEC_ACCOUNT_SECRET/)
  })

  it('selects the other kinds and refuses an unknown one', () => {
    expect(loadConfig({ ...env, CRISP_AZTEC_KIND: 'votes' }).kind).toBe('votes')
    expect(loadConfig({ ...env, CRISP_AZTEC_KIND: 'list' }).kind).toBe('list')
    expect(loadConfig({ ...env, CRISP_AZTEC_KIND: 'gated' }).kind).toBe('gated')
    expect(() => loadConfig({ ...env, CRISP_AZTEC_KIND: 'other' })).toThrow(/CRISP_AZTEC_KIND/)
  })

  it('rejects a malformed key and a bad interval', () => {
    expect(() => loadConfig({ ...env, KEEPER_L1_PRIVATE_KEY: '0x1234' })).toThrow(/32-byte/)
    expect(() => loadConfig({ ...env, KEEPER_POLL_INTERVAL_MS: '0' })).toThrow(/positive integer/)
  })

  it('defaults the L1 fee policy and the spend bounds to mainnet-shaped values, and reads them from the environment', () => {
    const config = loadConfig(env)
    expect(config.feePolicy).toMatchObject({ minTip: parseGwei('0.1'), maxTip: parseGwei('3'), maxFeePerGas: parseGwei('80') })
    expect(config.limits).toEqual({
      l1WeiPerRound: parseEther('0.05'),
      l1WeiPerDay: parseEther('0.15'),
      aztecTxPerRound: 12,
      aztecTxPerDay: 60,
    })
    expect(config.logWindow).toBe(5000n)
    expect(config.reorgDepth).toBe(64n)

    const set = loadConfig({
      ...env,
      KEEPER_L1_MAX_FEE_GWEI: '30',
      KEEPER_MAX_ETH_PER_DAY: '0.4',
      KEEPER_LOG_WINDOW: '1000',
      KEEPER_STATE_FILE: '/var/lib/keeper/ledger.json',
    })
    expect(set.feePolicy.maxFeePerGas).toBe(parseGwei('30'))
    expect(set.limits.l1WeiPerDay).toBe(parseEther('0.4'))
    expect(set.logWindow).toBe(1000n)
    expect(set.stateFile).toBe('/var/lib/keeper/ledger.json')
  })

  it('refuses a fee policy that contradicts itself and a bound that is not a number', () => {
    expect(() => loadConfig({ ...env, KEEPER_L1_MIN_TIP_GWEI: '5', KEEPER_L1_MAX_TIP_GWEI: '1' })).toThrow(/MIN_TIP/)
    expect(() => loadConfig({ ...env, KEEPER_L1_MAX_TIP_GWEI: '100', KEEPER_L1_MAX_FEE_GWEI: '50' })).toThrow(/MAX_TIP/)
    expect(() => loadConfig({ ...env, KEEPER_MAX_ETH_PER_ROUND: 'lots' })).toThrow(/KEEPER_MAX_ETH_PER_ROUND/)
    expect(() => loadConfig({ ...env, KEEPER_LOG_WINDOW: '0' })).toThrow(/KEEPER_LOG_WINDOW/)
  })
})

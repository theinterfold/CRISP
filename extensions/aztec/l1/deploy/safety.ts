// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

/**
 * `mainnetFork` is an anvil fork of Ethereum mainnet (`anvil --fork-url …`, see `tests/mainnet-fork.test.ts`). It runs under
 * mainnet's rules and checks, and never records a deployment.
 */
export const MAINNET_NETWORKS = ['mainnet', 'mainnetFork'] as const

export const isMainnetRules = (chain: string): boolean => (MAINNET_NETWORKS as readonly string[]).includes(chain)

/** Throws unless the node behind `provider` is an anvil instance: `mainnetFork` must never point at a real node. */
export async function assertAnvil(provider: { send(method: string, params: unknown[]): Promise<unknown> }): Promise<void> {
  try {
    await provider.send('anvil_nodeInfo', [])
  } catch {
    throw new Error('The mainnetFork network must point at an anvil fork (anvil_nodeInfo failed); use --network mainnet for the real chain')
  }
}

/**
 * Whether this run may send transactions. Every command of this package that touches mainnet is a dry run unless
 * `CRISP_SEND=true`, and on chain id 1 (the real chain or a fork of it) `CRISP_CONFIRM_CHAIN_ID=1` must repeat the chain.
 */
export function sendEnabled(chainId: bigint): boolean {
  if (process.env.CRISP_SEND !== 'true') return false
  if (chainId === 1n && process.env.CRISP_CONFIRM_CHAIN_ID !== '1') {
    throw new Error('CRISP_SEND=true on chain id 1 also needs CRISP_CONFIRM_CHAIN_ID=1')
  }
  return true
}

export const DRY_RUN_HINT = 'Dry run: nothing was sent. Set CRISP_SEND=true (and CRISP_CONFIRM_CHAIN_ID=1 on chain id 1) to send.'

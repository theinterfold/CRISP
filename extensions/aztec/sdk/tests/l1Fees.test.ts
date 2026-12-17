// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

import type { Hex, PublicClient, WalletClient } from 'viem'
import { describe, expect, it, vi } from 'vitest'

import { DEFAULT_L1_FEE_POLICY, FeeCapExceeded, scanInWindows, sendWithReplacement, type PendingSend } from '../src/l1'

const GWEI = 1_000_000_000n
const hash = (n: number): Hex => `0x${n.toString(16).padStart(64, '0')}`

/**
 * An L1 where `mined(sentIndex)` says which send (0-based, in order) ends up in a block. Every other transaction times out.
 */
const chain = (options: { mined?: (sent: number) => boolean; base?: bigint; suggestedTip?: bigint; confirmedNonce?: number }) => {
  const sent: { nonce: number; maxFeePerGas: bigint; maxPriorityFeePerGas: bigint }[] = []
  const wallet = {
    account: { address: '0x00000000000000000000000000000000000000aa' },
    writeContract: vi.fn(async (request: { nonce: number; maxFeePerGas: bigint; maxPriorityFeePerGas: bigint }) => {
      sent.push(request)

      return hash(sent.length)
    }),
  } as unknown as WalletClient
  const client = {
    getTransactionCount: vi.fn(async ({ blockTag }: { blockTag: string }) => (blockTag === 'latest' ? (options.confirmedNonce ?? 7) : 7)),
    getBlock: vi.fn(async () => ({ baseFeePerGas: options.base ?? 10n * GWEI })),
    estimateMaxPriorityFeePerGas: vi.fn(async () => options.suggestedTip ?? (2n * GWEI) / 10n),
    getTransactionReceipt: vi.fn(async ({ hash: h }: { hash: Hex }) => {
      if (options.mined?.(Number(BigInt(h)) - 1)) return { transactionHash: h }
      throw new Error('not found')
    }),
    waitForTransactionReceipt: vi.fn(async ({ hash: h }: { hash: Hex }) => {
      if (options.mined?.(Number(BigInt(h)) - 1)) return { transactionHash: h, gasUsed: 100_000n, effectiveGasPrice: 12n * GWEI }
      throw new Error('timeout')
    }),
  } as unknown as PublicClient

  return { wallet, client, sent }
}

const request = {} as Parameters<typeof sendWithReplacement>[2]

describe('sendWithReplacement', () => {
  it('starts at the node tip, twice the base fee over it, and reports what the mined transaction cost', async () => {
    const { wallet, client, sent } = chain({ mined: () => true, suggestedTip: (3n * GWEI) / 10n })
    const spent: bigint[] = []
    await sendWithReplacement(wallet, client, request, 200_000n, { onSpent: (wei) => spent.push(wei) })
    expect(sent).toHaveLength(1)
    expect(sent[0].maxPriorityFeePerGas).toBe((3n * GWEI) / 10n)
    expect(sent[0].maxFeePerGas).toBe(2n * 10n * GWEI + (3n * GWEI) / 10n)
    expect(spent).toEqual([100_000n * 12n * GWEI])
  })

  it('never starts below the floor, whatever the node suggests', async () => {
    const { wallet, client, sent } = chain({ mined: () => true, suggestedTip: 0n })
    await sendWithReplacement(wallet, client, request, 1n)
    expect(sent[0].maxPriorityFeePerGas).toBe(DEFAULT_L1_FEE_POLICY.minTip)
  })

  it('replaces a stuck transaction with the same nonce, a climbing tip and a climbing cap, up to the ceiling', async () => {
    const { wallet, client, sent } = chain({ mined: (n) => n === 3, suggestedTip: GWEI })
    await sendWithReplacement(wallet, client, request, 1n, { policy: { maxTip: 3n * GWEI } })
    expect(sent.map((tx) => tx.nonce)).toEqual([7, 7, 7, 7])
    expect(sent.map((tx) => tx.maxPriorityFeePerGas)).toEqual([GWEI, 1_500_000_000n, 2_250_000_000n, 3n * GWEI])
    for (let i = 1; i < sent.length; i++) {
      // A node accepts a replacement only at +12.5% on both.
      expect(sent[i].maxPriorityFeePerGas * 8n).toBeGreaterThanOrEqual(sent[i - 1].maxPriorityFeePerGas * 9n)
      expect(sent[i].maxFeePerGas * 8n).toBeGreaterThanOrEqual(sent[i - 1].maxFeePerGas * 9n)
    }
  })

  it('stops replacing once the ladder cannot rise, and keeps what it sent for the next call', async () => {
    const { wallet, client, sent } = chain({ mined: () => false, suggestedTip: GWEI })
    const pending: { current?: PendingSend } = {}
    await expect(
      sendWithReplacement(wallet, client, request, 1n, { policy: { maxTip: 2n * GWEI, maxReplacements: 5 }, pending }),
    ).rejects.toBeDefined()
    // 1 gwei, then 1.5, then 2 (the ceiling); a fourth would repeat the third and be refused as underpriced.
    expect(sent.map((tx) => tx.maxPriorityFeePerGas)).toEqual([GWEI, 1_500_000_000n, 2n * GWEI])
    expect(pending.current?.hashes).toHaveLength(3)
    expect(pending.current?.nonce).toBe(7)
  })

  it('continues the ladder of an earlier call instead of starting low, and returns a transaction that mined meanwhile', async () => {
    const earlier: { current?: PendingSend } = {
      current: { nonce: 7, hashes: [hash(100)], maxFeePerGas: 40n * GWEI, maxPriorityFeePerGas: 2n * GWEI },
    }
    const { wallet, client, sent } = chain({ mined: (n) => n === 0, suggestedTip: GWEI / 100n })
    await sendWithReplacement(wallet, client, request, 1n, { pending: earlier })
    expect(sent[0].nonce).toBe(7)
    expect(sent[0].maxPriorityFeePerGas).toBe(3n * GWEI)
    expect(sent[0].maxFeePerGas).toBe(60n * GWEI)
    expect(earlier.current).toBeUndefined()

    const mined = chain({ mined: (n) => n === 99 })
    const known: { current?: PendingSend } = {
      current: { nonce: 7, hashes: [hash(100)], maxFeePerGas: 40n * GWEI, maxPriorityFeePerGas: 2n * GWEI },
    }
    await expect(sendWithReplacement(mined.wallet, mined.client, request, 1n, { pending: known })).resolves.toBe(hash(100))
    expect(mined.sent).toHaveLength(0)
  })

  it('sends nothing while the base fee and the tip are above the cap', async () => {
    const { wallet, client } = chain({ base: 90n * GWEI, mined: () => true })
    await expect(sendWithReplacement(wallet, client, request, 1n, { policy: { maxFeePerGas: 80n * GWEI } })).rejects.toBeInstanceOf(
      FeeCapExceeded,
    )
    expect(vi.mocked(wallet.writeContract)).not.toHaveBeenCalled()
  })

  it('caps the fee cap at the policy, however high twice the base fee is', async () => {
    const { wallet, client, sent } = chain({ base: 60n * GWEI, mined: () => true })
    await sendWithReplacement(wallet, client, request, 1n, { policy: { maxFeePerGas: 100n * GWEI } })
    expect(sent[0].maxFeePerGas).toBe(100n * GWEI)
  })

  it('asks for permission with the worst case before each send, and a refusal sends nothing', async () => {
    const { wallet, client, sent } = chain({ mined: () => true })
    const authorize = vi.fn(() => {
      throw new Error('over the budget')
    })
    await expect(sendWithReplacement(wallet, client, request, 250_000n, { authorize })).rejects.toThrow('over the budget')
    expect(authorize).toHaveBeenCalledWith(250_000n * (2n * 10n * GWEI + (2n * GWEI) / 10n))
    expect(sent).toHaveLength(0)
  })
})

describe('scanInWindows', () => {
  it('covers [from, to] once, in windows no longer than asked', async () => {
    const calls: [bigint, bigint][] = []
    const found = await scanInWindows(
      10n,
      27n,
      async (from, to) => {
        calls.push([from, to])

        return [from]
      },
      5n,
    )
    expect(calls).toEqual([
      [10n, 14n],
      [15n, 19n],
      [20n, 24n],
      [25n, 27n],
    ])
    expect(found).toEqual([10n, 15n, 20n, 25n])
  })

  it('reads nothing for an empty range and one request for a single block', async () => {
    const read = vi.fn(async () => [])
    await scanInWindows(5n, 4n, read, 10n)
    expect(read).not.toHaveBeenCalled()
    await scanInWindows(5n, 5n, read, 10n)
    expect(read).toHaveBeenCalledTimes(1)
    expect(read).toHaveBeenCalledWith(5n, 5n)
  })
})

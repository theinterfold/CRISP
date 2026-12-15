// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

import { getAddress, toHex, type Address, type Hex } from 'viem'
import { privateKeyToAccount } from 'viem/accounts'
import { afterEach, describe, expect, it, vi } from 'vitest'

import type { TypedDataSigner } from '../src/ballot'
import { e3IdOf } from '../src/messages'
import { ServerError, type InputAttestation } from '../src/server'
import { stageWithNextPass, stagingCommitment, stagingKeyBinding, stagingSecret } from '../src/votes-staging'

const INTERFOLD = getAddress('0xdFa59d66c173A00643eBE80e172Af5a8Cf244b30')
const PROGRAM = getAddress('0x25Df8D3C04D67efb6198E215963d19a8d119ADFF')
const E3_ID = e3IdOf(INTERFOLD, 7n)
const KEY: Hex = '0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80'
const account = privateKeyToAccount(KEY)
const signer: TypedDataSigner = (typedData) => account.signTypedData(typedData as never)

describe('staging secret', () => {
  it('derives what bind_staging_key derives', async () => {
    // `staging_secret` / `staging_commitment` of `crisp_aztec_votes` for r = 0x11..11, s = 0x22..22, round 7.
    const signature: Hex = `0x${'11'.repeat(32)}${'22'.repeat(32)}`
    const secret = await stagingSecret(signature)
    expect(toHex(secret)).toBe('0x26f84e2ab5f45f1744f783f14b8ac6b1a2a2f5f63ca0b46e96e5748c6b638848')
    expect(toHex(stagingCommitment(secret, 7n))).toBe('0x12dbeab5cedbd4dd2987b522ffaf0718330b4aa49695d2e52a23428e69a0f001')
    // The recovery byte is not part of the secret.
    expect(await stagingSecret(`${signature}1b`)).toBe(secret)
  })
})

describe('stagingKeyBinding', () => {
  const args = { e3Id: E3_ID, l1ChainId: 11155111, program: PROGRAM, slot: account.address as Address }

  it('recovers the slot key from the typed-data signature and derives the secret from it', async () => {
    let full: Hex = '0x'
    const capture: TypedDataSigner = async (typedData) => (full = await signer(typedData))
    const binding = await stagingKeyBinding({ ...args, signer: capture })
    const publicKey = Buffer.from(account.publicKey.slice(4), 'hex')
    expect(Buffer.from(binding.publicKeyX)).toEqual(publicKey.subarray(0, 32))
    expect(Buffer.from(binding.publicKeyY)).toEqual(publicKey.subarray(32, 64))
    expect(binding.signature).toHaveLength(64)
    expect(binding.secret).toBe(await stagingSecret(full))
    expect(binding.commitment).toBe(stagingCommitment(binding.secret, 7n))
    // A deterministic signer binds the same commitment every time: the reuse path needs no new transaction.
    expect((await stagingKeyBinding({ ...args, signer })).commitment).toBe(binding.commitment)
  })

  it('refuses a signature of another key', async () => {
    await expect(stagingKeyBinding({ ...args, slot: privateKeyToAccount(`0x${'01'.repeat(32)}`).address, signer })).rejects.toThrow(
      /not made by slot/,
    )
  })
})

describe('stageWithNextPass', () => {
  // The server's refusals, as `stageInput` reports them.
  const refused = (reason: string) => `CRISP server input staging failed (400): ${reason}`
  const TAG_USED = refused('The staging pass was already used')
  const UNKNOWN_ROOT = refused('The staging pass names a census root this round has not had')
  const STALE_ROOT = refused('The staging pass names a census root this round has superseded; prove against the newest census')
  const RATE_LIMITED = new ServerError(
    'CRISP server input staging failed (429): The server is checking too many staging passes, try again shortly',
    429,
  )
  const attestation = { inputId: '0x01' } as unknown as InputAttestation

  afterEach(() => void vi.useRealTimers())

  /**
   * Stage against a server that answers attempt `n` with `answers[n]`: a refusal, or `undefined` to accept. Pass `k` proved
   * against census `v` is `0x0kv`, so a re-proved pass differs from the first.
   */
  const run = (answers: (string | Error | undefined)[], maxRequests = 4, withRefresh = true) => {
    const sent: Hex[] = []
    const refreshed: number[] = []
    let census = 0
    const result = stageWithNextPass({
      counter: 0,
      maxRequests,
      prove: async (counter) => ({ proof: `0x0${counter}${census}`, publicInputs: [] }),
      stage: async ({ proof }) => {
        const refusal = answers[sent.push(proof) - 1]
        if (refusal) throw typeof refusal === 'string' ? new Error(refusal) : refusal
        return attestation
      },
      refresh: withRefresh ? async () => void refreshed.push(++census) : undefined,
    })

    return { sent, refreshed, result }
  }

  it('proves the next pass when the server already holds the tag, and reports the counter that staged', async () => {
    const { sent, result } = run([TAG_USED, TAG_USED, undefined])
    expect(await result).toEqual({ attestation, counter: 2 })
    expect(sent).toEqual(['0x000', '0x010', '0x020'])
  })

  it('sends the same pass again while the server has not read its root, for three minutes', async () => {
    vi.useFakeTimers()
    const accepted = run([UNKNOWN_ROOT, UNKNOWN_ROOT, undefined])
    await vi.advanceTimersByTimeAsync(10_000)
    expect(await accepted.result).toEqual({ attestation, counter: 0 })
    expect(accepted.sent).toEqual(['0x000', '0x000', '0x000'])
    expect(accepted.refreshed).toEqual([])

    const never = run(Array(100).fill(UNKNOWN_ROOT))
    const failure = expect(never.result).rejects.toThrow(/has not had/)
    await vi.advanceTimersByTimeAsync(3 * 60_000)
    await failure
  })

  it('reads the census again and proves only the pass again, with the same counter, when its root is superseded', async () => {
    const { sent, refreshed, result } = run([STALE_ROOT, undefined])
    // The counter was not spent: the server checks the root before it takes the tag.
    expect(await result).toEqual({ attestation, counter: 0 })
    expect(refreshed).toEqual([1])
    expect(sent).toEqual(['0x000', '0x001'])

    // A spent tag after a refresh still moves to the next counter, proved against the newest census.
    const both = run([STALE_ROOT, TAG_USED, undefined])
    expect(await both.result).toEqual({ attestation, counter: 1 })
    expect(both.sent).toEqual(['0x000', '0x001', '0x011'])
  })

  it('reports a superseded root when it cannot read the census again, or when the census keeps moving', async () => {
    const without = run([STALE_ROOT], 4, false)
    await expect(without.result).rejects.toThrow(/has superseded/)
    expect(without.sent).toHaveLength(1)

    const moving = run(Array(10).fill(STALE_ROOT))
    await expect(moving.result).rejects.toThrow(/has superseded/)
    // The first proof and three proofs again, each against a newer census.
    expect(moving.sent).toEqual(['0x000', '0x001', '0x002', '0x003'])
    expect(moving.refreshed).toEqual([1, 2, 3])
  })

  it('sends the same pass again, after a growing pause, when the server is rationing its work', async () => {
    vi.useFakeTimers()
    const accepted = run([RATE_LIMITED, RATE_LIMITED, RATE_LIMITED, undefined])
    // Pauses of 5 s, 10 s and 20 s.
    await vi.advanceTimersByTimeAsync(5_000)
    expect(accepted.sent).toHaveLength(2)
    await vi.advanceTimersByTimeAsync(10_000)
    expect(accepted.sent).toHaveLength(3)
    await vi.advanceTimersByTimeAsync(20_000)
    expect(await accepted.result).toEqual({ attestation, counter: 0 })
    // No counter was spent and nothing was proved again.
    expect(accepted.sent).toEqual(['0x000', '0x000', '0x000', '0x000'])
    expect(accepted.refreshed).toEqual([])

    const never = run(Array(100).fill(RATE_LIMITED))
    const failure = expect(never.result).rejects.toThrow(/too many staging passes/)
    await vi.advanceTimersByTimeAsync(5 * 60_000 + 60_000)
    await failure
  })

  /** Stage against a server that refuses with `refusal(n)` for attempt `n`; every send is stamped with the fake clock. */
  const timed = (refusal: (attempt: number, at: number) => Error | undefined, refreshTakes = 0, requestTakes = 0) => {
    const start = Date.now()
    const sentAt: number[] = []
    const result = stageWithNextPass({
      counter: 0,
      maxRequests: 4,
      prove: async () => ({ proof: '0x00', publicInputs: [] }),
      stage: async () => {
        const at = Date.now() - start
        sentAt.push(at)
        // The request itself takes time, as a real one does: its refusal arrives that much later.
        if (requestTakes > 0) await new Promise((resolve) => setTimeout(resolve, requestTakes))
        const error = refusal(sentAt.length, at)
        if (error) throw error
        return attestation
      },
      refresh: async () => void (await new Promise((resolve) => setTimeout(resolve, refreshTakes))),
    })

    return { sentAt, result, start }
  }

  it('never sends after the five-minute rationing window, even when a pause would end past it', async () => {
    vi.useFakeTimers()
    const { sentAt, result } = timed(() => RATE_LIMITED)
    const failure = expect(result).rejects.toThrow(/too many staging passes/)
    await vi.advanceTimersByTimeAsync(10 * 60_000)
    await failure
    // Pauses 5, 10, 20, 40, 60, 60, 60 s end at 255 s; the next 60 s pause is cut to the 45 s left, and nothing is sent at 300 s.
    expect(sentAt).toEqual([0, 5_000, 15_000, 35_000, 75_000, 135_000, 195_000, 255_000])
  })

  it('never sends after the three-minute root window, and ends the last pause at it', async () => {
    vi.useFakeTimers()
    // Each request takes 3 s, so the window (3 s + 180 s, from the first refusal) is not a multiple of the 5 s retry pause:
    // the last send is at 176 s, its refusal arrives at 179 s and the pause is cut to the 4 s left.
    const { sentAt, result, start } = timed(() => new Error(UNKNOWN_ROOT), 0, 3_000)
    const ended = result.then(
      () => ({ at: -1, message: '' }),
      (error: Error) => ({ at: Date.now() - start, message: error.message }),
    )
    await vi.advanceTimersByTimeAsync(10 * 60_000)
    expect(Math.max(...sentAt)).toBe(176_000)
    const { at, message } = await ended
    expect(message).toMatch(/has not had/)
    // Without the clamp the pause runs to 184 s.
    expect(at).toBe(183_000)
  })

  it('does not send a pass proved again after its window closed', async () => {
    vi.useFakeTimers()
    // Roots unread until 175 s; then the root is superseded, and reading the census again takes 10 s: past the 180 s window.
    const { sentAt, result } = timed((_, at) => new Error(at < 175_000 ? UNKNOWN_ROOT : STALE_ROOT), 10_000)
    const failure = expect(result).rejects.toThrow(/has superseded/)
    await vi.advanceTimersByTimeAsync(10 * 60_000)
    await failure
    expect(sentAt.at(-1)).toBe(175_000)
  })

  it('stops at any other refusal, and when every pass is used', async () => {
    await expect(run([refused('The staging pass proof is invalid')]).result).rejects.toThrow(/proof is invalid/)
    await expect(run([TAG_USED, TAG_USED], 2).result).rejects.toThrow(/used all 2 passes/)
    // A 400 that is not a rationing refusal is not retried.
    await expect(run([new ServerError('CRISP server input staging failed (400): nope', 400)]).result).rejects.toThrow(/nope/)
  })
})

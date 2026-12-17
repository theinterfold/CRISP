// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

import { CrispSDK, createAvailDaReader, registeredPreset } from '@crisp-e3/sdk'
import { bytesToHex, getAddress, keccak256, type Address, type Hex } from 'viem'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import {
  ciphertextStore,
  confirmSelection,
  resolveSlotHead,
  SlotHeadUnavailable,
  slotLastSeen,
  type ResolveSlotHeadInputs,
} from '../src/head'
import type { InputCommitted } from '../src/logs'
import { e3IdOf } from '../src/messages'

// Bytes starting with 0xff do not re-commit to anything: the stand-in for a ciphertext that is not what its commitment says.
vi.mock('@crisp-e3/sdk', async (importOriginal) => ({
  ...(await importOriginal<object>()),
  reproducesCommitment: (bytes: Uint8Array) => bytes[0] !== 0xff,
  createAvailDaReader: vi.fn(),
  registeredPreset: vi.fn(() => 'insecure-64'),
}))

const INTERFOLD = getAddress('0xdFa59d66c173A00643eBE80e172Af5a8Cf244b30')
const E3_ID = e3IdOf(INTERFOLD, 7n)
const SLOT: Address = getAddress('0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266')
const OTHER: Address = getAddress('0x70997970c51812dc3a010c7d01b50e0d17dc79c8')

const bytes = (fill: number) => new Uint8Array(32).fill(fill)
const unusable = (fill: number) => Uint8Array.from([0xff, ...new Uint8Array(31).fill(fill)])
const hashOf = (ciphertext: Uint8Array): Hex => keccak256(bytesToHex(ciphertext))

const input = (index: number, slot: Address, ciphertext: Uint8Array, parentIndexPlusOne: number): InputCommitted => ({
  kind: 'InputCommitted',
  e3Id: E3_ID,
  roundId: 7n,
  index,
  slot,
  ctCommitment: `0x${(index + 1).toString(16).padStart(64, '0')}`,
  encryptedVoteHash: hashOf(ciphertext),
  parentIndexPlusOne,
})

const memory = () => {
  const data = new Map<string, string>()
  return ciphertextStore({ get: (key) => data.get(key), set: (key, value) => void data.set(key, value) })
}

/** A server that has the given objects by hash and nothing else. */
const serverWith = (objects: Uint8Array[] = [], coordinates?: { index: number; ct_hash: string; avail_block_number: number | null }[]) =>
  vi.fn(async (url: string | URL | Request) => {
    const target = String(url)
    const object = objects.find((candidate) => target.endsWith(`/availability/objects/${hashOf(candidate)}`))
    if (object) return new Response(object, { status: 200 })
    if (coordinates && target.includes('/availability/coordinates/')) return Response.json({ leaves: coordinates, next: null })

    return new Response(null, { status: 404 })
  }) as unknown as typeof fetch

describe('resolveSlotHead', () => {
  const first = bytes(1)
  const second = bytes(2)
  // Slot's chain: input 0, then input 2 naming 0 as parent; another slot's input 1 sits between them.
  const logs = [input(0, SLOT, first, 0), input(1, OTHER, bytes(9), 0), input(2, SLOT, second, 1)]
  const previous = vi.spyOn(CrispSDK.prototype, 'getPreviousCiphertext')
  const resolve = (inputs: Partial<ResolveSlotHeadInputs> = {}, committed = logs) =>
    resolveSlotHead({
      client: { logs: async () => committed } as never,
      e3Id: E3_ID,
      slot: SLOT,
      serverUrl: 'http://x',
      fetch: serverWith(),
      ...inputs,
    })

  beforeEach(() => {
    previous.mockReset()
    previous.mockResolvedValue(undefined)
  })

  it('has no head and an empty guard for a slot without inputs', async () => {
    expect(await resolve({}, [input(1, OTHER, bytes(9), 0)])).toEqual({ head: undefined, lastSeenPlusOne: 0, preset: 'insecure-64' })
  })

  it('picks the latest usable input of the slot from the cache, with the guard at its own latest input', async () => {
    const cache = memory()
    await cache.set(E3_ID, first)
    await cache.set(E3_ID, second)
    const fetching = serverWith()
    expect(await resolve({ cache, fetch: fetching })).toEqual({
      head: { ciphertext: second, index: 2 },
      lastSeenPlusOne: 3,
      preset: 'insecure-64',
    })
    expect(fetching).not.toHaveBeenCalled()
    expect(previous).not.toHaveBeenCalled()
  })

  it('reads an input the cache lacks from the server by hash, and ignores cache bytes that hash to something else', async () => {
    const corrupt = ciphertextStore({ get: () => bytesToHex(bytes(7)), set: () => undefined })
    expect(await resolve({ cache: corrupt, fetch: serverWith([first, second]) })).toEqual({
      head: { ciphertext: second, index: 2 },
      lastSeenPlusOne: 3,
      preset: 'insecure-64',
    })
  })

  it('falls back to the server head it proved, then to Avail through the coordinates the server lists', async () => {
    previous.mockResolvedValue({ ciphertext: second, index: 2 })
    expect((await resolve({ cache: memory(), fetch: serverWith([first]) })).head).toEqual({ ciphertext: second, index: 2 })

    previous.mockResolvedValue(undefined)
    const read = vi.fn(async (entry: { availabilityBlock?: number }) => {
      if (entry.availabilityBlock !== 21) throw new Error('not here')

      return second
    })
    vi.mocked(createAvailDaReader).mockReturnValue({ read } as never)
    const coordinates = [{ index: 2, ct_hash: hashOf(second), avail_block_number: 21 }]
    const state = await resolve({ cache: memory(), fetch: serverWith([first], coordinates), availRpcUrl: 'http://avail' })
    expect(state.head).toEqual({ ciphertext: second, index: 2 })
    expect(read).toHaveBeenCalledOnce()
  })

  describe('an input whose bytes do not re-commit', () => {
    const cacheOf = async (...ciphertexts: Uint8Array[]) => {
      const cache = memory()
      for (const ciphertext of ciphertexts) await cache.set(E3_ID, ciphertext)

      return cache
    }

    // The sequences of the audit's H-1 follow-up: the head is the last usable entry, the guard the literal latest one.
    it('does not take the latest input as head after a vote: the vote stays, the guard moves on', async () => {
      const bad = unusable(5)
      const chain = [input(0, SLOT, first, 0), input(1, SLOT, bad, 1)]
      expect(await resolve({ cache: await cacheOf(first, bad) }, chain)).toEqual({
        head: { ciphertext: first, index: 0 },
        lastSeenPlusOne: 2,
        preset: 'insecure-64',
      })
    })

    it('leaves a slot writable that was poisoned before its first vote: the next input names no parent', async () => {
      const bad = unusable(5)
      const chain = [input(0, SLOT, bad, 0), input(1, SLOT, first, 0)]
      expect(await resolve({ cache: await cacheOf(first, bad) }, chain)).toEqual({
        head: { ciphertext: first, index: 1 },
        lastSeenPlusOne: 2,
        preset: 'insecure-64',
      })
      // Only the poisoned entry: nothing usable, so no head, and the guard still counts it.
      expect(await resolve({ cache: await cacheOf(bad) }, [chain[0]])).toEqual({
        head: undefined,
        lastSeenPlusOne: 1,
        preset: 'insecure-64',
      })
    })

    it('finds the last usable entry behind an unusable one, and a sibling naming it', async () => {
      const bad = unusable(5)
      const chain = [input(0, SLOT, first, 0), input(1, SLOT, second, 1), input(2, SLOT, bad, 2), input(3, SLOT, bytes(3), 2)]
      expect(await resolve({ cache: await cacheOf(first, second, bad, bytes(3)) }, chain)).toEqual({
        head: { ciphertext: bytes(3), index: 3 },
        lastSeenPlusOne: 4,
        preset: 'insecure-64',
      })
      expect(await resolve({ cache: await cacheOf(first, second, bad) }, chain.slice(0, 3))).toEqual({
        head: { ciphertext: second, index: 1 },
        lastSeenPlusOne: 3,
        preset: 'insecure-64',
      })
    })
  })

  it('throws, rather than guess, when no source has the bytes that decide the head, naming both candidates', async () => {
    const error = await resolve({ cache: memory() }, [input(0, SLOT, first, 0), input(1, SLOT, second, 1)]).catch((caught) => caught)
    // Input 0 is the first candidate and cannot be read at all: the head before it is empty.
    expect(error).toBeInstanceOf(SlotHeadUnavailable)
    expect(error.candidate).toMatchObject({ index: 0, encryptedVoteHash: hashOf(first) })
    expect(error.previous).toBeUndefined()
    expect(error.lastSeenPlusOne).toBe(2)

    // Input 0 is readable, input 1 is not: exactly one of the two is the head, so the error carries both.
    const partial = await resolve({ cache: memory(), fetch: serverWith([first]) }, [
      input(0, SLOT, first, 0),
      input(1, SLOT, second, 1),
    ]).catch((caught) => caught)
    expect(partial).toBeInstanceOf(SlotHeadUnavailable)
    expect(partial.candidate).toMatchObject({ index: 1, commitment: `0x${'2'.padStart(64, '0')}` })
    expect(partial.previous).toEqual({ ciphertext: first, index: 0 })
  })

  it('does not ask about bytes that cannot decide the head (a sibling of a poisoned entry names the older parent)', async () => {
    // Input 2 names input 0, which is not the head once input 1 is: its bytes are never needed.
    const chain = [input(0, SLOT, first, 0), input(1, SLOT, second, 1), input(2, SLOT, bytes(3), 1)]
    const state = await resolve({ cache: memory(), fetch: serverWith([first, second]) }, chain)
    expect(state.head).toEqual({ ciphertext: second, index: 1 })
    expect(state.lastSeenPlusOne).toBe(3)
  })

  it('throws when no circuit preset is registered, instead of judging every entry unusable', async () => {
    vi.mocked(registeredPreset).mockReturnValueOnce(null)
    await expect(resolve({ cache: memory() })).rejects.toThrow(/No circuit preset registered/)
  })

  it('reads the guard from logs alone', async () => {
    expect(await slotLastSeen({ client: { logs: async () => logs } as never, e3Id: E3_ID, slot: SLOT })).toBe(3)
    expect(await slotLastSeen({ client: { logs: async () => logs } as never, e3Id: E3_ID, slot: getAddress(`0x${'ab'.repeat(20)}`) })).toBe(
      0,
    )
  })
})

describe('confirmSelection', () => {
  const first = bytes(1)
  const mine = bytes(4)
  const base = (committed: InputCommitted[], cache = memory()): ResolveSlotHeadInputs => ({
    client: { logs: async () => committed } as never,
    e3Id: E3_ID,
    slot: SLOT,
    serverUrl: 'http://x',
    cache,
    fetch: serverWith(),
  })
  const stored = async (...ciphertexts: Uint8Array[]) => {
    const cache = memory()
    for (const ciphertext of ciphertexts) await cache.set(E3_ID, ciphertext)

    return cache
  }

  it('says the input is not committed when no log carries it', async () => {
    expect(await confirmSelection(base([input(0, SLOT, first, 0)]), { encryptedVoteHash: hashOf(mine), parentIndexPlusOne: 1 })).toEqual({
      committed: false,
      selected: false,
      superseded: false,
    })
  })

  it('selects an input that extends the end of the usable chain', async () => {
    const chain = [input(0, SLOT, first, 0), input(1, SLOT, mine, 1)]
    expect(
      await confirmSelection(base(chain, await stored(first, mine)), { encryptedVoteHash: hashOf(mine), parentIndexPlusOne: 1 }),
    ).toEqual({
      committed: true,
      index: 1,
      selected: true,
      superseded: false,
    })
  })

  it('reports a vote that a later input built on, a mask for one, as superseded: it still counts', async () => {
    const chain = [input(0, SLOT, first, 0), input(1, SLOT, mine, 1), input(2, SLOT, bytes(6), 2)]
    expect(
      await confirmSelection(base(chain, await stored(first, mine, bytes(6))), { encryptedVoteHash: hashOf(mine), parentIndexPlusOne: 1 }),
    ).toEqual({
      committed: true,
      index: 1,
      selected: false,
      superseded: true,
    })
  })

  it('reports a committed input that the tally would drop: it named an older parent than the end of the chain', async () => {
    const chain = [input(0, SLOT, first, 0), input(1, SLOT, bytes(2), 1), input(2, SLOT, mine, 1)]
    expect(
      await confirmSelection(base(chain, await stored(first, bytes(2), mine)), { encryptedVoteHash: hashOf(mine), parentIndexPlusOne: 1 }),
    ).toEqual({ committed: true, index: 2, selected: false, superseded: false })
  })
})

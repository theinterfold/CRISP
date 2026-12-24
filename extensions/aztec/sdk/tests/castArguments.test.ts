// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

import { describe, expect, it } from 'vitest'

import type { CastArguments } from '../src/cast'
import { castCallArguments, castGuardedCallArguments, castListCallArguments } from '../src/roundClient'

const args = {
  e3Id: 1n,
  encryptionVk: [],
  encryptionProof: [],
  encryptionPublicInputs: [],
  crispVk: [],
  crispProof: [],
  slot: '0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266',
  ctCommitment: `0x${'11'.repeat(32)}`,
  encryptedVoteHash: `0x${'22'.repeat(32)}`,
  parentIndexPlusOne: 4,
  lastSeenPlusOne: 9,
  prevCommitment: 5n,
  censusRoot: 6n,
  expiresAt: 7n,
  signature: `0x${'33'.repeat(64)}`,
} as unknown as CastArguments

describe('cast call arguments', () => {
  it('puts the last seen input right after the parent for CrispAztec, and leaves CrispAztecVotes without it', () => {
    const votes = castCallArguments(1n, args)
    const guarded = castGuardedCallArguments(1n, args)
    expect(guarded).toHaveLength(votes.length + 1)
    expect(guarded[9]).toBe(4)
    expect(guarded[10]).toBe(9)
    expect(guarded.slice(0, 10)).toEqual(votes.slice(0, 10))
    expect(guarded.slice(11)).toEqual(votes.slice(10))
  })

  it('leaves the census root out for CrispAztecList, which holds it', () => {
    const guarded = castGuardedCallArguments(1n, args)
    expect(castListCallArguments(1n, args)).toEqual([...guarded.slice(0, 12), ...guarded.slice(13)])
    expect(guarded[12]).toBe(6n)
    expect(() => castListCallArguments(1n, { ...args, lastSeenPlusOne: undefined })).toThrow(/last seen/)
  })

  it('refuses to build a CrispAztec cast without a slot state, which the contract would revert', () => {
    expect(() => castGuardedCallArguments(1n, { ...args, lastSeenPlusOne: undefined })).toThrow(/last seen/)
  })
})

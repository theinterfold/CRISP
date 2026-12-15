// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

import { getAddress, hashTypedData, recoverAddress, type Hex } from 'viem'
import { describe, expect, it } from 'vitest'

import { ballotTypedData } from '../src/ballot'
import { generateRoundKey } from '../src/roundKey'
import { e3IdOf } from '../src/messages'

const DIGEST: Hex = '0x00000000000000000000000000000000000000000000000000000000000abcde'
const PROGRAM = getAddress('0x25Df8D3C04D67efb6198E215963d19a8d119ADFF')

describe('generateRoundKey', () => {
  it('makes a different key every time', () => {
    const a = generateRoundKey()
    const b = generateRoundKey()
    expect(a.privateKey).toMatch(/^0x[0-9a-f]{64}$/)
    expect(a.privateKey).not.toBe(b.privateKey)
    expect(a.slot).not.toBe(b.slot)
  })

  it('signs the raw staging digest as the slot', async () => {
    const key = generateRoundKey()
    const signature = await key.digestSigner(DIGEST)
    expect((signature.length - 2) / 2).toBe(65)
    expect(await recoverAddress({ hash: DIGEST, signature })).toBe(key.slot)
  })

  it('signs typed data as the slot', async () => {
    const key = generateRoundKey()
    const typedData = ballotTypedData({
      l1ChainId: 11155111,
      program: PROGRAM,
      e3Id: e3IdOf(getAddress('0xdFa59d66c173A00643eBE80e172Af5a8Cf244b30'), 7n),
      slot: key.slot,
      ciphertextCommitment: '0x0000000000000000000000000000000000000000000000000000000000001234',
    })
    const signature = await key.typedDataSigner(typedData)
    expect(await recoverAddress({ hash: hashTypedData(typedData as never), signature })).toBe(key.slot)
  })
})

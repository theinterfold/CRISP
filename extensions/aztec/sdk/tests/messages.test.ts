// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'

import { pad, toHex } from 'viem'
import {
  encodeGatedRoundMessage,
  encodeListRoundMessage,
  encodeVotesRoundMessage,
  encodeKeyMessage,
  encodeRootMessage,
  encodeRoundMessage,
  e3IdOf,
  gatedRoundContent,
  keyContent,
  listRoundContent,
  rootContent,
  roundContent,
  roundIdOf,
  scopeHashOf,
  scopeOf,
  sha256ToField,
} from '../src/messages'
import { SECRET_HASH } from '../src/constants'
import { Fr } from '@aztec-labs/foundation/curves/bn254'
import { computeSecretHash } from '@aztec-labs/stdlib/hash'

// Produced by the L1 suite (`extensions/aztec/l1`) from the Solidity encoders: the same bytes the L2 contract hashes.
const vectors = JSON.parse(readFileSync(new URL('../../l1/tests/fixtures/message-vectors.json', import.meta.url), 'utf8'))

describe('L1 message vectors', () => {
  const roundConfig = (f: Record<string, string | number | boolean>) => ({
    roundId: BigInt(f.roundId as string),
    numOptions: BigInt(f.numOptions as string),
    credits: BigInt(f.credits as string),
    inputStart: BigInt(f.inputStart as string),
    inputEnd: BigInt(f.inputEnd as string),
    censusLimit: BigInt(f.censusLimit as string),
    scopeHash: BigInt(f.scopeHash as string),
    minAge: BigInt(f.minAge as string),
    allowMockDocuments: f.allowMockDocuments as boolean,
    nationalityMode: Number(f.nationalityMode),
    nationalityCommitment: BigInt(f.nationalityCommitment as string),
  })

  it.each(['round', 'roundNoRule'] as const)('encodes and hashes the 12-word ROUND message like CRISPRemoteMessages.round (%s)', (name) => {
    const config = roundConfig(vectors[name].fields)
    expect(encodeRoundMessage(config)).toBe(vectors[name].abiEncoded)
    expect(roundContent(config)).toBe(BigInt(vectors[name].contentDecimal))
  })

  it('covers a round with and a round without a nationality commitment in the vectors', () => {
    expect(BigInt(vectors.round.fields.nationalityCommitment)).toBeGreaterThan(0n)
    expect(vectors.roundNoRule.fields.nationalityMode).toBe(0)
    expect(BigInt(vectors.roundNoRule.fields.nationalityCommitment)).toBe(0n)
  })

  it('encodes and hashes the KEY message like CRISPRemoteMessages.committeeKey', () => {
    const { roundId, committeePublicKey } = vectors.key.fields
    expect(encodeKeyMessage(BigInt(roundId), committeePublicKey)).toBe(vectors.key.abiEncoded)
    expect(keyContent(BigInt(roundId), committeePublicKey)).toBe(BigInt(vectors.key.contentDecimal))
  })

  it('encodes and hashes the ROOT message like CRISPRemoteMessages.inputRoot', () => {
    const { roundId, inputRoot, numInputs } = vectors.root.fields
    expect(encodeRootMessage(BigInt(roundId), BigInt(inputRoot), BigInt(numInputs))).toBe(vectors.root.abiEncoded)
    expect(rootContent(BigInt(roundId), BigInt(inputRoot), BigInt(numInputs))).toBe(BigInt(vectors.root.contentDecimal))
  })

  it('splits an e3Id into the interfold and the round id the messages carry', () => {
    const { interfold, e3Id, roundId } = vectors.ids
    expect(roundIdOf(BigInt(e3Id))).toBe(BigInt(roundId))
    expect(e3IdOf(interfold, BigInt(roundId))).toBe(BigInt(e3Id))
    expect(() => e3IdOf(interfold, 1n << 96n)).toThrow(/96 bits/)
  })

  it('derives the scope string and hash like CRISPAztecProgram', () => {
    const { chainId, program, e3Id } = vectors.scope
    expect(scopeOf(chainId, program, BigInt(e3Id))).toBe(vectors.scope.string)
    expect(scopeHashOf(chainId, program, BigInt(e3Id))).toBe(BigInt(vectors.scope.hashDecimal))
  })

  it('keeps a message content inside the field', () => {
    expect(sha256ToField('0x00') < 1n << 248n).toBe(true)
  })

  it('uses the secret hash of secret 0 that the L1 program sends with every message', async () => {
    expect(SECRET_HASH).toBe(vectors.secretHash.value)
    expect((await computeSecretHash(Fr.ZERO)).toString()).toBe(SECRET_HASH)
  })
})

describe('votes messages', () => {
  it('encodes the 6-word ROUND message like CRISPAztecVotesMessages.round', () => {
    const word = (value: number): string => pad(toHex(value), { size: 32 }).slice(2)
    expect(encodeVotesRoundMessage({ roundId: 7n, numOptions: 3n, inputStart: 1000n, inputEnd: 2000n, inputLimit: 500n })).toBe(
      `0x${[1, 7, 3, 1000, 2000, 500].map(word).join('')}`,
    )
  })
})

describe('voter-list messages', () => {
  it('hashes the 7-word ROUND message to what `crisp_aztec_list` pins', () => {
    const config = {
      roundId: 7n,
      numOptions: 3n,
      inputStart: 1700000000n,
      inputEnd: 1700003600n,
      inputLimit: 65536n,
      censusRoot: 10171667482734343676250457260355035862904278849176822140610980340878992347210n,
    }
    expect(encodeListRoundMessage(config)).toHaveLength(2 + 7 * 64)
    expect(listRoundContent(config)).toBe(182164812019054131754673566397348046788012799548868593532335989945901769007n)
  })
})

describe('gated messages', () => {
  it('hashes the 20-word ROUND message to what `crisp_aztec_gated` pins', () => {
    const gate = (n: bigint) => ({ contractAddress: toHex(0xa0n + n), selector: 0xb0 + Number(n), config: 0xc0n + n, data: '0x' as const })
    const config = {
      roundId: 7n,
      numOptions: 3n,
      credits: 100n,
      inputStart: 1700000000n,
      inputEnd: 1700003600n,
      censusLimit: 65536n,
      scopeHash: 5n,
      gates: [gate(1n), gate(2n)],
    }
    expect(encodeGatedRoundMessage(config)).toHaveLength(2 + 20 * 64)
    expect(gatedRoundContent(config)).toBe(87075023613664355667951050362291631873488649599332947164476726439422516615n)
  })
})

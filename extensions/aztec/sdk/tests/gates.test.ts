// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

import { hashTypedData, pad } from 'viem'
import { privateKeyToAccount } from 'viem/accounts'
import { AztecAddress } from '@aztec-labs/aztec.js/addresses'
import { describe, expect, it, vi } from 'vitest'

import { censusFromList } from '../src/census'
import { decodeGatedParams, encodeGatedParams, type Gate } from '../src/gatedParams'
import { gateCapsuleSlot, listGate, listGatePass, listGateTypedData } from '../src/gates'
import { idGate, idGateRules, idRulesHash } from '../src/idGate'

// The bindings read the compiled contracts, which a checkout does not have. The gates take only the names of their functions from them.
const { artifactOf } = vi.hoisted(() => ({
  artifactOf: (name: string, functions: string[]) => ({
    artifact: { name, functions: functions.map((fn) => ({ name: fn, parameters: [] })) },
  }),
}))
vi.mock('../src/bindings/CrispGateList', () => ({ CrispGateListContract: artifactOf('CrispGateList', ['check']) }))
vi.mock('../src/bindings/CrispGateId', () => ({
  CrispGateIdContract: artifactOf('CrispGateId', ['check', 'check_age', 'check_nationality', 'check_age_and_nationality']),
}))

const wallet = (key: number) => privateKeyToAccount(pad(`0x${key}`, { size: 32 }))
const ADDRESS = pad('0xa1', { size: 32 })
const gate: Gate = { contractAddress: ADDRESS, selector: 7, config: 9n, data: '0x1234' }
const NO_RULES = { minAge: 0n, allowMockDocuments: false, nationalityMode: 0, countries: [] } as const
/** Poseidon2 of (18, 0, 0, 0); `crisp_aztec_test` pins the same. */
const RULES_HASH = 8764271505916685674895254306629289072329517379890468525285713693838479379178n

describe('gated round parameters', () => {
  it('round-trips and refuses what the L1 program refuses', () => {
    const params = { numOptions: 3n, credits: 1n, gates: [gate, { ...gate, config: 0n, data: '0x' as const }] }
    expect(decodeGatedParams(encodeGatedParams(params))).toEqual(params)
    expect(() => encodeGatedParams({ ...params, gates: [] })).toThrow(/1 to 4 gates/)
    expect(() => encodeGatedParams({ ...params, gates: Array(5).fill(gate) })).toThrow(/1 to 4 gates/)
    expect(() => encodeGatedParams({ ...params, gates: [{ ...gate, contractAddress: pad('0x0', { size: 32 }) }] })).toThrow(/address/)
  })
})

describe('the voter-list gate', () => {
  const census = censusFromList([wallet(1).address, wallet(2).address])
  const request = {
    e3Id: 7n,
    roundId: 7n,
    votingContract: AztecAddress.fromStringUnsafe(pad('0xc0', { size: 32 })),
    account: AztecAddress.fromStringUnsafe(pad('0xacc0', { size: 32 })),
    slot: '0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266',
    session: { node: { getChainId: async () => 11155111 } } as never,
  } as const

  it('signs the digest `crisp_gate_list` pins', () => {
    const typedData = listGateTypedData({
      chainId: 11155111n,
      votingContract: pad('0xc0', { size: 32 }),
      roundId: 7n,
      votingKey: request.slot,
      account: pad('0xacc0', { size: 32 }),
    })
    expect(hashTypedData(typedData)).toBe('0xd3675d7fd1e1b60aa8ddcf0d502722fbe1af32db84b1d3c53b8e4711b430efc2')
  })

  it('hands the gate the wallet, its place in the list and its signature', async () => {
    const list = await listGate(ADDRESS, census)
    const [capsule] = await listGatePass({ census, voter: wallet(2).address, signer: wallet(2) }).capsules({ ...request, gate: list })
    // The layout of `Witness`: depth, 20 path bits, 20 siblings, then four bytes32 as halves.
    expect(capsule.data).toHaveLength(49)
    expect(capsule.data[0].toBigInt()).toBe(1n)
    expect(capsule.data[1].toBigInt()).toBe(1n)
    expect(capsule.data[21].toBigInt()).toBe(census.leaves[0])
    expect(capsule.data[41].toBigInt()).toBe(0xc6047f9441ed7d6d3045406e95c07cd8n)
    expect(capsule.contractAddress.toString()).toBe(ADDRESS)
    expect(capsule.storageSlot.equals(await gateCapsuleSlot(census.root))).toBe(true)
  })

  it('asks an unlisted wallet, or one with another list, for no signature', async () => {
    const signer = { signTypedData: async () => expect.unreachable('the wallet was asked') }
    const list = await listGate(ADDRESS, census)
    await expect(listGatePass({ census, voter: wallet(3).address, signer }).capsules({ ...request, gate: list })).rejects.toThrow(
      /not found/,
    )
    const other = censusFromList([wallet(1).address, wallet(3).address])
    await expect(listGatePass({ census: other, voter: wallet(1).address, signer }).capsules({ ...request, gate: list })).rejects.toThrow(
      /root differs/,
    )
  })
})

describe('the ID gate', () => {
  it('names the entry point that checks every rule', async () => {
    const shapes = [
      NO_RULES,
      { ...NO_RULES, minAge: 18n },
      { ...NO_RULES, nationalityMode: 1, countries: ['FRA'] },
      { ...NO_RULES, minAge: 18n, nationalityMode: 1, countries: ['FRA'] },
    ] as const
    const gates = await Promise.all(shapes.map((rules) => idGate(ADDRESS, { ...rules, countries: [...rules.countries] })))
    expect(new Set(gates.map((g) => g.selector)).size).toBe(4)
    expect(new Set(gates.map((g) => g.config)).size).toBe(4)
    for (const [i, g] of gates.entries()) expect(await idGateRules(g)).toEqual(shapes[i])
  })

  it('hashes the rules like `crisp_gate_id`', async () => {
    expect(await idRulesHash({ ...NO_RULES, countries: [], minAge: 18n })).toBe(RULES_HASH)
  })

  it('refuses announced rules the round does not check', async () => {
    const adults = await idGate(ADDRESS, { ...NO_RULES, countries: [], minAge: 18n })
    const anyone = await idGate(ADDRESS, { ...NO_RULES, countries: [] })
    await expect(idGateRules({ ...anyone, data: adults.data })).rejects.toThrow(/not the ones/)
    await expect(idGateRules({ ...adults, selector: anyone.selector })).rejects.toThrow(/not the ones/)
  })
})

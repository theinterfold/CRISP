// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

import { describe, expect, it } from 'vitest'
import { hexToBytes, recoverPublicKey } from 'viem'
import { privateKeyToAccount } from 'viem/accounts'

import { feeTicketDigest, policySignerHalves, randomTicketId, signFeeTicket } from '../src/fpc-ticket'

const KEY = '0x1f2e3d4c5b6a79881f2e3d4c5b6a79881f2e3d4c5b6a79881f2e3d4c5b6a7988'
const request = { fpc: '0x1111', chainId: 11155111n, version: 679261766n, account: '0x2222', ticketId: 0x33n, expiresAt: 1900000000n } as const

describe('fee tickets', () => {
  it('digests like the contract (crisp_fpc/src/ticket.nr pins this value)', () => {
    expect(feeTicketDigest(request)).toBe('0xf4df2d5baf0bd6e37bd7f6d36dc4c70d89069a6e356e2d239c08d48379c7ea0f')
  })

  it('binds every field', () => {
    const base = feeTicketDigest(request)
    expect(feeTicketDigest({ ...request, fpc: '0x1112' })).not.toBe(base)
    expect(feeTicketDigest({ ...request, chainId: 1n })).not.toBe(base)
    expect(feeTicketDigest({ ...request, version: 2070860440n })).not.toBe(base)
    expect(feeTicketDigest({ ...request, account: '0x2223' })).not.toBe(base)
    expect(feeTicketDigest({ ...request, ticketId: 0x34n })).not.toBe(base)
    expect(feeTicketDigest({ ...request, expiresAt: 1900000001n })).not.toBe(base)
  })

  it('signs a low-s 64-byte r ‖ s that recovers to the operator key', async () => {
    const ticket = await signFeeTicket(KEY, request)
    expect(hexToBytes(ticket.signature)).toHaveLength(64)
    // low s: below half the curve order
    const s = BigInt(`0x${ticket.signature.slice(66)}`)
    expect(s <= 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0n).toBe(true)
    const r = ticket.signature.slice(0, 66) as `0x${string}`
    const recovered = await Promise.all(
      [0, 1].map((yParity) => recoverPublicKey({ hash: feeTicketDigest(request), signature: { r, s: `0x${ticket.signature.slice(66)}`, yParity } })),
    )
    expect(recovered).toContain(privateKeyToAccount(KEY).publicKey)
  })

  it('splits a public key into the policy halves', () => {
    const halves = policySignerHalves(privateKeyToAccount(KEY).publicKey)
    const key = privateKeyToAccount(KEY).publicKey.slice(4)
    expect(halves.signer_x[0]).toBe(BigInt(`0x${key.slice(0, 32)}`))
    expect(halves.signer_x[1]).toBe(BigInt(`0x${key.slice(32, 64)}`))
    expect(halves.signer_y[0]).toBe(BigInt(`0x${key.slice(64, 96)}`))
    expect(halves.signer_y[1]).toBe(BigInt(`0x${key.slice(96, 128)}`))
  })

  it('draws ticket ids below the field modulus', () => {
    const modulus = 21888242871839275222246405745257275088548364400416034343698204186575808495617n
    for (let i = 0; i < 20; i++) expect(randomTicketId() < modulus).toBe(true)
  })
})

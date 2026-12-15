// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

import { describe, expect, it, vi } from 'vitest'
import { hexToBytes, recoverPublicKey } from 'viem'
import { privateKeyToAccount } from 'viem/accounts'

import { AztecAddress } from '@aztec-labs/aztec.js/addresses'

import { CrispFpcFeePaymentMethod, gasSettingsForTicket } from '../src/fpc'
import {
  FeeTicketError,
  type FeeTicket,
  feeTicketDigest,
  getFeeTicketConfig,
  policySignerHalves,
  randomTicketId,
  requestFeeTicket,
  roundedExpiry,
  signFeeTicket,
} from '../src/fpc-ticket'

const KEY = '0x1f2e3d4c5b6a79881f2e3d4c5b6a79881f2e3d4c5b6a79881f2e3d4c5b6a7988'
const request = { fpc: '0x1111', chainId: 11155111n, version: 679261766n, account: '0x2222', ticketId: 0x33n, expiresAt: 1900000000n, maxL2Gas: 5_000_000, maxDaGas: 8192 } as const

describe('fee tickets', () => {
  it('digests like the contract (crisp_fpc/src/ticket.nr pins this value)', () => {
    expect(feeTicketDigest(request)).toBe('0xa606952396760cd99485ffd5c3d2b3c2451b404377283c6b4126738ab7c9b6a2')
  })

  it('binds every field', () => {
    const base = feeTicketDigest(request)
    expect(feeTicketDigest({ ...request, fpc: '0x1112' })).not.toBe(base)
    expect(feeTicketDigest({ ...request, chainId: 1n })).not.toBe(base)
    expect(feeTicketDigest({ ...request, version: 2070860440n })).not.toBe(base)
    expect(feeTicketDigest({ ...request, account: '0x2223' })).not.toBe(base)
    expect(feeTicketDigest({ ...request, ticketId: 0x34n })).not.toBe(base)
    expect(feeTicketDigest({ ...request, expiresAt: 1900000001n })).not.toBe(base)
    expect(feeTicketDigest({ ...request, maxL2Gas: 5_000_001 })).not.toBe(base)
    expect(feeTicketDigest({ ...request, maxDaGas: 8193 })).not.toBe(base)
  })

  it('signs a low-s 64-byte r ‖ s that recovers to the operator key', async () => {
    const ticket = await signFeeTicket(KEY, request)
    expect(ticket.maxL2Gas).toBe(5_000_000)
    expect(ticket.maxDaGas).toBe(8192)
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

describe('roundedExpiry', () => {
  it('rounds down to a 10-minute boundary', () => {
    expect(roundedExpiry(1_900_000_000n, 1500n)).toBe(1_900_001_400n)
    expect(roundedExpiry(1_900_000_000, 1500) % 600n).toBe(0n)
    expect(roundedExpiry(0n, 600n)).toBe(600n)
    expect(roundedExpiry(599n, 1n)).toBe(600n)
    expect(roundedExpiry(598n, 1n)).toBe(0n)
  })

  it('leaves at least ttl - 10 minutes', () => {
    for (let now = 1_900_000_000n; now < 1_900_001_300n; now += 37n) {
      const left = roundedExpiry(now, 1500n) - now
      expect(left > 900n && left <= 1500n).toBe(true)
    }
  })
})

describe('requestFeeTicket', () => {
  const signature = `0x${'ab'.repeat(64)}`
  const ok = (body: unknown) => new Response(JSON.stringify(body), { status: 200 })

  it('posts a cast request and parses the ticket', async () => {
    const fetchImpl = vi.fn(async () => ok({ ticketId: '123', expiresAt: '1900001400', maxL2Gas: '1200000', maxDaGas: '1500', signature }))
    const ticket = await requestFeeTicket(
      'http://server/',
      { kind: 'cast', e3Id: 7n, tag: '0x01', account: '0x02' },
      fetchImpl as unknown as typeof fetch,
    )
    expect(ticket).toEqual({ ticketId: 123n, expiresAt: 1900001400n, maxL2Gas: 1_200_000, maxDaGas: 1500, signature })
    const [url, init] = fetchImpl.mock.calls[0] as unknown as [string, RequestInit]
    expect(url).toBe('http://server/voting/remote-input/fee-ticket')
    expect(JSON.parse(init.body as string)).toEqual({ kind: 'cast', e3Id: '7', tag: '0x01', account: '0x02' })
  })

  it('posts a register request with the proof', async () => {
    const fetchImpl = vi.fn(async () => ok({ ticketId: '1', expiresAt: '600', maxL2Gas: '1', maxDaGas: '1', signature }))
    await requestFeeTicket('http://server', { kind: 'register', e3Id: '9', proof: '0xdead', account: '0x02' }, fetchImpl as unknown as typeof fetch)
    const [, init] = fetchImpl.mock.calls[0] as unknown as [string, RequestInit]
    expect(JSON.parse(init.body as string)).toEqual({ kind: 'register', e3Id: '9', proof: '0xdead', account: '0x02' })
  })

  it('surfaces the status and error of a refusal', async () => {
    for (const status of [403, 429, 503]) {
      const fetchImpl = async () => new Response(JSON.stringify({ error: 'nope' }), { status })
      const error = await requestFeeTicket('http://server', { kind: 'cast', e3Id: 1n, tag: '0x01', account: '0x02' }, fetchImpl).catch((e) => e)
      expect(error).toBeInstanceOf(FeeTicketError)
      expect(error.status).toBe(status)
      expect(error.message).toContain('nope')
    }
  })

  it('refuses a malformed signature', async () => {
    const fetchImpl = async () => ok({ ticketId: '1', expiresAt: '600', maxL2Gas: '1', maxDaGas: '1', signature: '0x00' })
    await expect(requestFeeTicket('http://server', { kind: 'cast', e3Id: 1n, tag: '0x01', account: '0x02' }, fetchImpl)).rejects.toThrow(/malformed/)
  })

  it('reads the config', async () => {
    const fetchImpl = vi.fn(async () => ok({ fpc: '0x01', chainId: 1, rollupVersion: 2 }))
    expect(await getFeeTicketConfig('http://server/', fetchImpl as unknown as typeof fetch)).toEqual({ fpc: '0x01', chainId: 1, rollupVersion: 2 })
    expect((fetchImpl.mock.calls[0] as unknown as [string])[0]).toBe('http://server/voting/remote-input/fee-ticket/config')
  })
})

describe('CrispFpcFeePaymentMethod', () => {
  const fpc = AztecAddress.fromStringUnsafe('0x0000000000000000000000000000000000000000000000000000000000001111')
  const account = AztecAddress.fromStringUnsafe('0x0000000000000000000000000000000000000000000000000000000000002222')
  const signature = `0x${'cd'.repeat(64)}` as const
  const make = (now: { value: number }) => {
    let next = 1n
    const getTicket = vi.fn(async (): Promise<FeeTicket> => ({ ticketId: next++, expiresAt: BigInt(now.value + 1500), maxL2Gas: 1_000_000, maxDaGas: 1_000, signature }))
    return { getTicket, method: new CrispFpcFeePaymentMethod(fpc, account, getTicket, 300, () => now.value) }
  }

  it('builds one ticket for the simulation and the send', async () => {
    const { method, getTicket } = make({ value: 1000 })
    const first = await method.getExecutionPayload()
    const second = await method.getExecutionPayload()
    expect(getTicket).toHaveBeenCalledTimes(1)
    expect(first.calls[0]?.args[0]?.toBigInt()).toBe(second.calls[0]?.args[0]?.toBigInt())
    expect(first.feePayer?.toString()).toBe(fpc.toString())
  })

  it('passes the ticket limits to sponsor and fixes the transaction gas limits to them', async () => {
    const { method } = make({ value: 1000 })
    const payload = await method.getExecutionPayload()
    const args = payload.calls[0]!.args.map((arg) => arg.toBigInt())
    expect(args.slice(0, 4)).toEqual([1n, 1500n + 1000n, 1_000_000n, 1_000n])
    expect(args).toHaveLength(4 + 64)
    const settings = gasSettingsForTicket(await method.currentTicket())
    expect(settings.gasLimits.l2Gas).toBe(1_000_000)
    expect(settings.gasLimits.daGas).toBe(1_000)
    expect(settings.teardownGasLimits.l2Gas).toBe(0)
    expect(settings.teardownGasLimits.daGas).toBe(0)
  })

  it('shares one request between concurrent builds', async () => {
    const { method, getTicket } = make({ value: 1000 })
    await Promise.all([method.getExecutionPayload(), method.getExecutionPayload()])
    expect(getTicket).toHaveBeenCalledTimes(1)
  })

  it('asks again after invalidate()', async () => {
    const { method, getTicket } = make({ value: 1000 })
    await method.getExecutionPayload()
    method.invalidate()
    const next = await method.getExecutionPayload()
    expect(getTicket).toHaveBeenCalledTimes(2)
    expect(next.calls[0]?.args[0]?.toBigInt()).toBe(2n)
  })

  it('replaces a ticket about to expire', async () => {
    const now = { value: 1000 }
    const { method, getTicket } = make(now)
    await method.getExecutionPayload()
    now.value += 1500 - 299
    await method.getExecutionPayload()
    expect(getTicket).toHaveBeenCalledTimes(2)
  })

  it('does not cache a failed request', async () => {
    let calls = 0
    const getTicket = async (): Promise<FeeTicket> => {
      if (calls++ === 0) throw new Error('down')
      return { ticketId: 5n, expiresAt: 10_000n, maxL2Gas: 1, maxDaGas: 1, signature }
    }
    const method = new CrispFpcFeePaymentMethod(fpc, account, getTicket, 300, () => 1000)
    await expect(method.getExecutionPayload()).rejects.toThrow('down')
    expect((await method.getExecutionPayload()).calls[0]?.args[0]?.toBigInt()).toBe(5n)
  })
})

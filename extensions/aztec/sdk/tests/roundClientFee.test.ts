// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

import { describe, expect, it, vi } from 'vitest'
import type { AztecAddress } from '@aztec-labs/aztec.js/addresses'
import type { ContractFunctionInteraction } from '@aztec-labs/aztec.js/contracts'

// roundClient pulls in the census module, which needs the built @crisp-e3/sdk: this test needs neither.
vi.mock('../src/census', () => ({ censusFromLogs: () => ({}) }))

const { RoundClient } = await import('../src/roundClient')
import type { AztecSession } from '../src/session'

class Probe extends RoundClient {
  get address(): AztecAddress {
    throw new Error('not needed')
  }
  sendOne(call: ContractFunctionInteraction) {
    return this.send(call)
  }
}

const interfold = '0x0000000000000000000000000000000000000001'
const call = () => {
  const send = vi.fn(async () => ({ receipt: { txHash: { toString: () => '0xaa' }, blockNumber: 7n } }))
  return { send, interaction: { send } as unknown as ContractFunctionInteraction }
}

describe('RoundClient.send fees', () => {
  it('sends with session.fee when a hand-built session has no nextFee', async () => {
    const fee = { paymentMethod: undefined }
    const { send, interaction } = call()
    const session = { address: 'me', fee } as unknown as AztecSession
    await new Probe(session, interfold).sendOne(interaction)
    expect((send.mock.calls[0] as unknown as [{ fee: unknown }])[0].fee).toBe(fee)
  })

  it('sends with nextFee() and spends the ticket afterwards when the session has one', async () => {
    const next = { paymentMethod: undefined, gasSettings: undefined }
    const ticketSpent = vi.fn()
    const { send, interaction } = call()
    const session = { address: 'me', fee: {}, nextFee: async () => next, ticketSpent } as unknown as AztecSession
    await new Probe(session, interfold).sendOne(interaction)
    expect((send.mock.calls[0] as unknown as [{ fee: unknown }])[0].fee).toBe(next)
    expect(ticketSpent).toHaveBeenCalledTimes(1)
  })
})

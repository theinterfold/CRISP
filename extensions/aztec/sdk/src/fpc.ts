// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

// The fee payment method a voter's account uses with `CrispFpc` (`contracts/crisp_fpc`); the tickets are in `fpc-ticket.ts`.

import type { AztecAddress } from '@aztec-labs/aztec.js/addresses'
import type { FeePaymentMethod } from '@aztec-labs/aztec.js/fee'
import { FunctionCall, FunctionSelector, FunctionType } from '@aztec-labs/stdlib/abi'
import { ExecutionPayload } from '@aztec-labs/stdlib/tx'
import { Fr } from '@aztec-labs/foundation/curves/bn254'
import { hexToBytes } from 'viem'

import type { FeeTicket } from './fpc-ticket'

/**
 * The gas limits a session declares with a `CrispFpc`: the caps of the policy `pnpm fpc deploy` schedules (`contracts/crisp_fpc/README.md`,
 * "Sizing"). L2 gas covers the worst `register*` / `cast` (the last census leaf of a 65,536-voter round, ~4.5M) with headroom; teardown is zero.
 */
export const FPC_DEFAULT_GAS_LIMITS = { l2Gas: 5_000_000, daGas: 8_192 } as const

const SPONSOR_SIGNATURE = 'sponsor(Field,u64,[u8;64])'

/**
 * Pays a transaction's fee through a `CrispFpc`.
 *
 * The wallet builds the payment twice per transaction (the simulation and the send), and a ticket is single-use, so the ticket of an
 * account is fetched once (`getTicket`) and reused until `invalidate()`: call it after a send, which spends the ticket whether or not the
 * transaction succeeded (`RoundClient` does). A cached ticket with less than `minRemainingSeconds` left is replaced: proving takes
 * a while, and a transaction is dropped after the ticket's `expiresAt`.
 */
export class CrispFpcFeePaymentMethod implements FeePaymentMethod {
  private readonly tickets = new Map<string, Promise<FeeTicket>>()

  constructor(
    private readonly fpc: AztecAddress,
    private readonly account: AztecAddress,
    private readonly getTicket: (account: AztecAddress) => Promise<FeeTicket>,
    private readonly minRemainingSeconds = 300,
    private readonly now: () => number = () => Math.floor(Date.now() / 1000),
  ) {}

  /** Forget the cached ticket: the next payment asks for a new one. Call it when the ticket was spent (a send), or turned out unusable. */
  invalidate(): void {
    this.tickets.delete(this.account.toString())
  }

  private async ticket(): Promise<FeeTicket> {
    const key = this.account.toString()
    const cached = this.tickets.get(key)
    if (cached) {
      try {
        const ticket = await cached
        if (ticket.expiresAt > BigInt(this.now() + this.minRemainingSeconds)) return ticket
      } catch {
        // a failed request is not cached: ask again below
      }
      if (this.tickets.get(key) === cached) this.tickets.delete(key)
    }
    const fresh = this.getTicket(this.account)
    this.tickets.set(key, fresh)
    fresh.catch(() => {
      if (this.tickets.get(key) === fresh) this.tickets.delete(key)
    })
    return fresh
  }

  getAsset(): Promise<AztecAddress> {
    throw new Error('CrispFpc pays in Fee Juice and takes no asset')
  }

  getFeePayer(): Promise<AztecAddress> {
    return Promise.resolve(this.fpc)
  }

  async getExecutionPayload(): Promise<ExecutionPayload> {
    const ticket = await this.ticket()
    const signature = [...hexToBytes(ticket.signature)]
    if (signature.length !== 64) throw new Error('a fee ticket signature is 64 bytes (r ‖ s)')
    return new ExecutionPayload(
      [
        FunctionCall.from({
          name: 'sponsor',
          to: this.fpc,
          selector: await FunctionSelector.fromSignature(SPONSOR_SIGNATURE),
          type: FunctionType.PRIVATE,
          hideMsgSender: false,
          isStatic: false,
          args: [new Fr(ticket.ticketId), new Fr(ticket.expiresAt), ...signature.map((byte) => new Fr(byte))],
        }),
      ],
      [],
      [],
      [],
      this.fpc,
    )
  }

  getGasSettings(): undefined {
    return undefined
  }
}

// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

// The fee payment method a voter's account uses with `CrispFpc` (`contracts/crisp_fpc`); the tickets are in `fpc-ticket.ts`.

import type { AztecAddress } from '@aztec-labs/aztec.js/addresses'
import type { FeePaymentMethod } from '@aztec-labs/aztec.js/fee'
import { FunctionCall, FunctionSelector, FunctionType } from '@aztec-labs/stdlib/abi'
import { Gas } from '@aztec-labs/stdlib/gas'
import { ExecutionPayload } from '@aztec-labs/stdlib/tx'
import { Fr } from '@aztec-labs/foundation/curves/bn254'
import { hexToBytes } from 'viem'

import type { FeeTicket } from './fpc-ticket'

/**
 * The caps of the policy `pnpm fpc deploy` schedules: the hard ceiling of every ticket's gas limits (`contracts/crisp_fpc/README.md`, "Sizing"). L2 gas
 * covers the worst `register*` / `cast` (the last leaf of a 65,536-voter round: ~5.13M, derived in the README) with ~27% headroom, just under
 * the node's 6.54M per-transaction maximum. A ticket carries its own, smaller limits (the issuer sizes them to the action); teardown is zero.
 */
export const FPC_POLICY_CAPS = { l2Gas: 6_500_000, daGas: 2_560 } as const

/** The gas settings a transaction paid by `ticket` must declare: the ticket's limits, no teardown. */
export const gasSettingsForTicket = (ticket: Pick<FeeTicket, 'maxL2Gas' | 'maxDaGas'>) => ({
  gasLimits: new Gas(ticket.maxDaGas, ticket.maxL2Gas),
  teardownGasLimits: new Gas(0, 0),
})

const SPONSOR_SIGNATURE = 'sponsor(Field,u64,u32,u32,[u8;64])'

/**
 * Pays a transaction's fee through a `CrispFpc`. The ticket also fixes the transaction's gas limits (`gasSettingsForTicket(await currentTicket())`).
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

  /** The account's ticket: the cached one, or a new one. Its limits are the gas limits the transaction must declare (`gasSettingsForTicket`). */
  async currentTicket(): Promise<FeeTicket> {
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
    const ticket = await this.currentTicket()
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
          args: [new Fr(ticket.ticketId), new Fr(ticket.expiresAt), new Fr(ticket.maxL2Gas), new Fr(ticket.maxDaGas), ...signature.map((byte) => new Fr(byte))],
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

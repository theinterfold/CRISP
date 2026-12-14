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

const SPONSOR_SIGNATURE = 'sponsor(Field,u64,[u8;64])'

/**
 * Pays a transaction's fee through a `CrispFpc`. `getTicket` is asked for a ticket for `account` every time the wallet builds the
 * payment (a simulation and the send each build one), so it should return a fresh one each time; an unspent ticket costs nothing.
 */
export class CrispFpcFeePaymentMethod implements FeePaymentMethod {
  constructor(
    private readonly fpc: AztecAddress,
    private readonly account: AztecAddress,
    private readonly getTicket: (account: AztecAddress) => Promise<FeeTicket>,
  ) {}

  getAsset(): Promise<AztecAddress> {
    throw new Error('CrispFpc pays in Fee Juice and takes no asset')
  }

  getFeePayer(): Promise<AztecAddress> {
    return Promise.resolve(this.fpc)
  }

  async getExecutionPayload(): Promise<ExecutionPayload> {
    const ticket = await this.getTicket(this.account)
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

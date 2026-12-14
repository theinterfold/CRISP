// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

// The tickets `CrispFpc` (`contracts/crisp_fpc`) sponsors on: the digest the contract checks and the operator's signer. Nothing here
// imports the Aztec stack, so the test-vector script runs it directly.

import { concat, hexToBytes, pad, sha256, toHex, type Hex } from 'viem'
import { sign } from 'viem/accounts'

/** `"crisp-fpc-ticket-v1"` as a big-endian integer: the first word of a ticket's preimage (`ticket.nr`'s `TICKET_TAG`). */
export const FEE_TICKET_TAG = 0x63726973702d6670632d7469636b65742d7631n

/** What `CrispFpc.sponsor` takes: a single-use voucher for one account on one network. */
export type FeeTicket = {
  /** Unique per ticket, below the field modulus (31 random bytes do); spent by a nullifier on first use. */
  ticketId: bigint
  /** Unix seconds: the transaction must be included by then, so keep it beyond proving time and well inside 24 hours. */
  expiresAt: bigint
  /** 64-byte `r ‖ s` (low `s`) over `feeTicketDigest`. */
  signature: Hex
}

export type FeeTicketRequest = {
  /** The `CrispFpc` that will pay. */
  fpc: { toString(): string } | Hex
  /** The L1 chain the rollup settles on (`node.getChainId()`). */
  chainId: number | bigint
  /** The rollup version (`node.getVersion()`). */
  version: number | bigint
  /** The account the transaction is sent from. */
  account: { toString(): string } | Hex
  ticketId: bigint
  expiresAt: bigint
}

const word = (value: bigint | number | Hex | { toString(): string }): Hex =>
  pad(typeof value === 'bigint' || typeof value === 'number' ? toHex(value) : (value.toString() as Hex), { size: 32 })

/** What the operator signs: `sha256` of the seven 32-byte words `tag ‖ fpc ‖ chain id ‖ version ‖ account ‖ ticket id ‖ expires at`. */
export const feeTicketDigest = (request: FeeTicketRequest): Hex =>
  sha256(
    concat([
      word(FEE_TICKET_TAG),
      word(request.fpc),
      word(request.chainId),
      word(request.version),
      word(request.account),
      word(request.ticketId),
      word(request.expiresAt),
    ]),
  )

/** The operator's signature of a ticket; `operatorKey` is the secp256k1 key whose public key the policy holds. */
export const signFeeTicket = async (operatorKey: Hex, request: FeeTicketRequest): Promise<FeeTicket> => {
  const { r, s } = await sign({ hash: feeTicketDigest(request), privateKey: operatorKey })
  return { ticketId: request.ticketId, expiresAt: request.expiresAt, signature: concat([pad(r, { size: 32 }), pad(s, { size: 32 })]) }
}

/** A random ticket id: 31 bytes, so that it is a field element. */
export const randomTicketId = (): bigint => {
  const bytes = new Uint8Array(31)
  crypto.getRandomValues(bytes)
  return BigInt(toHex(bytes))
}

/** The `CrispFpc` policy's signer key in the form the constructor and `set_policy` take: `x` and `y` as 128-bit halves. */
export const policySignerHalves = (publicKey: Hex): { signer_x: [bigint, bigint]; signer_y: [bigint, bigint] } => {
  const key = hexToBytes(publicKey.length === 132 ? (`0x${publicKey.slice(4)}` as Hex) : publicKey)
  if (key.length !== 64) throw new Error('expected an uncompressed secp256k1 public key (x ‖ y, 64 bytes)')
  const half = (bytes: Uint8Array) => BigInt(toHex(bytes))
  return {
    signer_x: [half(key.slice(0, 16)), half(key.slice(16, 32))],
    signer_y: [half(key.slice(32, 48)), half(key.slice(48, 64))],
  }
}

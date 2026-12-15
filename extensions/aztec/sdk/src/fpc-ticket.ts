// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

// The tickets `CrispFpc` (`contracts/crisp_fpc`) sponsors on: the digest the contract checks and the operator's signer. Nothing here
// imports the Aztec stack, so the test-vector script runs it directly.

import { concat, hexToBytes, pad, sha256, toHex, type Hex } from 'viem'
import { sign } from 'viem/accounts'

/** `"crisp-fpc-ticket-v2"` as a big-endian integer: the first word of a ticket's preimage (`ticket.nr`'s `TICKET_TAG`). */
export const FEE_TICKET_TAG = 0x63726973702d6670632d7469636b65742d7632n

/** What `CrispFpc.sponsor` takes: a single-use voucher for one account on one network. */
export type FeeTicket = {
  /** Unique per ticket, below the field modulus (31 random bytes do); spent by a nullifier on first use. */
  ticketId: bigint
  /** Unix seconds: the transaction must be included by then, so keep it beyond proving time and well inside 24 hours. */
  expiresAt: bigint
  /** The most L2 gas the sponsored transaction may declare as its limit (a `u32`): signed, so the issuer sizes it to the action. */
  maxL2Gas: number
  /** The most DA gas it may declare (a `u32`). */
  maxDaGas: number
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
  maxL2Gas: number | bigint
  maxDaGas: number | bigint
}

const word = (value: bigint | number | Hex | { toString(): string }): Hex =>
  pad(typeof value === 'bigint' || typeof value === 'number' ? toHex(value) : (value.toString() as Hex), { size: 32 })

/** What the operator signs: `sha256` of the nine 32-byte words `tag ‖ fpc ‖ chain id ‖ version ‖ account ‖ ticket id ‖ expires at ‖ max l2 gas ‖ max da gas`. */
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
      word(request.maxL2Gas),
      word(request.maxDaGas),
    ]),
  )

/** The operator's signature of a ticket; `operatorKey` is the secp256k1 key whose public key the policy holds. */
export const signFeeTicket = async (operatorKey: Hex, request: FeeTicketRequest): Promise<FeeTicket> => {
  const { r, s } = await sign({ hash: feeTicketDigest(request), privateKey: operatorKey })
  return {
    ticketId: request.ticketId,
    expiresAt: request.expiresAt,
    maxL2Gas: Number(request.maxL2Gas),
    maxDaGas: Number(request.maxDaGas),
    signature: concat([pad(r, { size: 32 }), pad(s, { size: 32 })]),
  }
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

/** Tickets expire on these boundaries (seconds): a precise `expires_at` would single out a transaction among the others in the pool. */
export const FEE_TICKET_EXPIRY_GRANULARITY = 600

/**
 * The `expires_at` of a ticket issued at `nowSeconds` and valid for about `ttlSeconds`: the instant rounded **down** to a 10-minute
 * boundary, so every ticket issued in a window shares an expiry and the field does not tell transactions apart. The ticket's real
 * lifetime is therefore `ttl - (0..10 min)`: choose a TTL of at least 10 minutes plus the proving time (25 minutes is the default).
 */
export const roundedExpiry = (nowSeconds: bigint | number, ttlSeconds: bigint | number): bigint => {
  const granularity = BigInt(FEE_TICKET_EXPIRY_GRANULARITY)
  const at = BigInt(nowSeconds) + BigInt(ttlSeconds)
  return at - (at % granularity)
}

/** What the CRISP server's `GET voting/remote-input/fee-ticket/config` answers: the fee payer it issues tickets for. */
export type FeeTicketConfig = { fpc: Hex; chainId: number; rollupVersion: number }

/**
 * Asks the CRISP server for a ticket (`POST voting/remote-input/fee-ticket`). The server decides from the credential:
 *  - `cast`: the staging-pass `tag` of an accepted staging for this round (a few tickets per pass);
 *  - `register`: the ZKPassport proof the registration will carry (a couple of tickets per person and round).
 * `account` is the throwaway account the transaction is sent from, and only that one: the ticket is bound to it.
 */
export type FeeTicketServerRequest =
  | { kind: 'cast'; e3Id: bigint | string; tag: Hex; account: { toString(): string } | Hex }
  | { kind: 'register'; e3Id: bigint | string; proof: string; account: { toString(): string } | Hex }

/** The server refused or failed a ticket request. `status`: 403 refused credential, 429 limit or budget, 503 no fee configuration. */
export class FeeTicketError extends Error {
  // Not a parameter property: the test-vector script runs this file with Node's type stripping, which does not support them.
  readonly status: number

  constructor(message: string, status: number) {
    super(message)
    this.name = 'FeeTicketError'
    this.status = status
  }
}

const SERVER_PATH = 'voting/remote-input/fee-ticket'
const trimSlash = (url: string) => url.replace(/\/+$/, '')

const refusal = async (what: string, response: Response) => {
  let detail = await response.text()
  try {
    detail = (JSON.parse(detail) as { error?: string }).error ?? detail
  } catch {
    // not JSON: keep the text
  }
  return new FeeTicketError(`CRISP server ${what} failed (${response.status}): ${detail}`, response.status)
}

/** The fee payer, L1 chain and rollup version the server issues for, so a client can check what sponsors it. */
export const getFeeTicketConfig = async (serverUrl: string, fetchImpl: typeof fetch = fetch): Promise<FeeTicketConfig> => {
  const response = await fetchImpl(`${trimSlash(serverUrl)}/${SERVER_PATH}/config`)
  if (!response.ok) throw await refusal('fee ticket config', response)
  return (await response.json()) as FeeTicketConfig
}

/** Requests one ticket from the CRISP server for `request.account`. */
export const requestFeeTicket = async (serverUrl: string, request: FeeTicketServerRequest, fetchImpl: typeof fetch = fetch): Promise<FeeTicket> => {
  const common = { e3Id: request.e3Id.toString(), account: request.account.toString() }
  const body = request.kind === 'cast' ? { kind: 'cast', ...common, tag: request.tag } : { kind: 'register', ...common, proof: request.proof }
  const response = await fetchImpl(`${trimSlash(serverUrl)}/${SERVER_PATH}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  })
  if (!response.ok) throw await refusal('fee ticket request', response)

  const ticket = (await response.json()) as { ticketId: string; expiresAt: string | number; maxL2Gas: string | number; maxDaGas: string | number; signature: Hex }
  if (hexToBytes(ticket.signature).length !== 64) throw new FeeTicketError('the server returned a malformed ticket signature', 502)
  return { ticketId: BigInt(ticket.ticketId), expiresAt: BigInt(ticket.expiresAt), maxL2Gas: Number(ticket.maxL2Gas), maxDaGas: Number(ticket.maxDaGas), signature: ticket.signature }
}

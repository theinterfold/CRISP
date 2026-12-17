// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

import { bytesToHex, type Address, type Hex } from 'viem'

import type { StagingPass } from './staging-pass'

/** `GET voting/remote-input/config`: how the CRISP server is wired for rounds collected on an L2. */
export type RemoteInputConfig = {
  kind: string
  chain_id: number
  program: Address
  /** The node the operator lets clients use (`AZTEC_PUBLIC_NODE_URL`); absent when none is named: clients use their own. */
  aztec_node_url?: string
  aztec_contract: Hex
  signer: Address
  /** The signer's secp256k1 public key, `0x` + 64 bytes (`x ‖ y`): what `deployCrispAztec` takes as `availabilitySignerPublicKey`. */
  signer_public_key: Hex
  /** Staging passes one slot key may use per round (`STAGING_MAX_REQUESTS_PER_SLOT`); the circuit's `max_requests`. */
  staging_max_requests: number
}

/** The server's availability attestation for one staged ciphertext. */
export type InputAttestation = {
  inputId: Hex
  encryptedVoteHash: Hex
  /** Unix seconds; the contract refuses an attestation older than the block it lands in. */
  expiresAt: bigint
  /** 64-byte `r ‖ s` ECDSA signature (low-s) over the EIP-712 `InputAvailability` digest. */
  signature: Hex
  signer: Address
}

export type StageInputRequest = {
  e3Id: bigint
  slot: Address
  ciphertext: Uint8Array
  ciphertextCommitment: Hex
  parentIndexPlusOne: number
  /** Proves the sender holds a registered slot key without saying which (`buildStagingPass`); required for every request. */
  stagingPass: StagingPass
}

/** A refusal of the CRISP server; `status` is the HTTP status, so a caller can tell "slow down" (429) from "no". */
export class ServerError extends Error {
  constructor(
    message: string,
    readonly status: number,
  ) {
    super(message)
    this.name = 'ServerError'
  }
}

const failure = async (what: string, response: Response): Promise<Error> => {
  const body = await response.text()
  return new ServerError(`CRISP server ${what} failed (${response.status}): ${body}`, response.status)
}

/** Read how the server is wired to the Aztec network, so a client needs only the server URL. */
export const getRemoteInputConfig = async (serverUrl: string, fetchImpl: typeof fetch = fetch): Promise<RemoteInputConfig> => {
  const response = await fetchImpl(`${serverUrl}/voting/remote-input/config`)
  if (!response.ok) throw await failure('remote-input config', response)

  return (await response.json()) as RemoteInputConfig
}

/**
 * Stage a ciphertext with the CRISP server and receive the availability attestation the Aztec contract checks.
 *
 * The server stores the bytes durably before it signs, which is what lets the Secure Process read an input that
 * only its leaf is committed on chain. It does not see or verify the ballot proof: Aztec does. It verifies the staging
 * pass, which proves the request comes from some registered slot (see `staging-pass.ts`).
 */
export const stageInput = async (
  serverUrl: string,
  request: StageInputRequest,
  fetchImpl: typeof fetch = fetch,
): Promise<InputAttestation> => {
  const response = await fetchImpl(`${serverUrl}/voting/remote-input`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      round_id: request.e3Id.toString(),
      slot: request.slot,
      ciphertext: bytesToHex(request.ciphertext),
      ciphertext_commitment: request.ciphertextCommitment,
      parent_index_plus_one: request.parentIndexPlusOne,
      staging_pass: { proof: request.stagingPass.proof, public_inputs: request.stagingPass.publicInputs },
    }),
  })
  if (!response.ok) throw await failure('input staging', response)

  const body = (await response.json()) as {
    input_id: Hex
    encrypted_vote_hash: Hex
    expires_at: number | string
    signature: Hex
    signer: Address
  }

  return {
    inputId: body.input_id,
    encryptedVoteHash: body.encrypted_vote_hash,
    expiresAt: BigInt(body.expires_at),
    signature: body.signature,
    signer: body.signer,
  }
}

/** What `POST /voting/remote-input/enroll` answers. */
export type EnrollmentResult = {
  /** The L1 transaction the server's relayer sent; `undefined` when every slot was skipped. */
  txHash?: Hex
  enrolled: Address[]
  skipped: { slot: Address; reason: string }[]
}

/**
 * Ask the CRISP server to enroll `slots` in a votes round: it sends the L1 `enroll` (the voter pays nothing). The server drops
 * slots that are enrolled or below the weight floor and says why. Anyone may also call `enroll` on L1 directly.
 */
export const requestEnrollment = async (
  serverUrl: string,
  e3Id: bigint,
  slots: readonly Address[],
  fetchImpl: typeof fetch = fetch,
): Promise<EnrollmentResult> => {
  const response = await fetchImpl(`${serverUrl}/voting/remote-input/enroll`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ round_id: e3Id.toString(), slots }),
  })
  if (!response.ok) throw await failure('enrollment', response)

  const body = (await response.json()) as { tx_hash?: Hex | null; enrolled: Address[]; skipped: { slot: Address; reason: string }[] }

  return { txHash: body.tx_hash ?? undefined, enrolled: body.enrolled, skipped: body.skipped }
}

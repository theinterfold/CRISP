// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

import type { AztecAddress } from '@aztec-labs/aztec.js/addresses'
import { Fr } from '@aztec-labs/foundation/curves/bn254'
import { Capsule } from '@aztec-labs/stdlib/tx'
import { PROOF_CAPSULE_SLOT, PROOF_FIELDS, VK_FIELDS, fetchOuterVk } from '@zkpassport/aztec'
import { ProofType, getCountryParameterCommitment, getProofData } from '@zkpassport/utils'

import { NATIONALITY_MODE, assertCountries } from './rules'

/** The part of a ZKPassport SDK `ProofResult` (mode `compressed`) that registration needs. */
export type CompressedProofResult = { proof?: string; vkeyHash?: string; version?: string }

/**
 * Subproofs the outer circuit aggregates for a query: 4 for one that only binds the proof to the sender (`register`),
 * 5 when it also proves a minimum age (`register_with_age`) or a nationality rule (`register_with_nationality`), 6 for both
 * (`register_with_age_and_nationality`). See `registrationSubproofs`.
 */
export type OuterSubproofCount = 4 | 5 | 6

/**
 * Public inputs of an `outer_count_K` proof of ZKPassport circuits 0.23.0: `K + 6`, the last being the verification method
 * (`100` for an eMRTD chip read). `@zkpassport/aztec` counts `K + 5`, the 0.22.0 layout, so the count is kept here.
 */
export const outerPublicInputCount = (subproofs: OuterSubproofCount): number => subproofs + 6

/**
 * A circuits release (`ProofResult.version`, such as "0.23.0") as the registry keys verification keys by it: major, minor and
 * patch as 2-byte big-endian numbers, left-aligned in 32 bytes. "0.23.0" is `0x0000001700…00`.
 */
export const packCircuitVersion = (version: string): bigint => {
  const parts = version.split('.').map(Number)
  if (parts.length !== 3 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 0xffff)) throw new Error(`Invalid circuits version: ${version}`)
  const [major, minor, patch] = parts as [number, number, number]

  return (BigInt(major) << 240n) | (BigInt(minor) << 224n) | (BigInt(patch) << 208n)
}

/**
 * The proof capsule blob the verifier loads: `vk(115) ‖ proof(458) ‖ public_inputs(K + 6) ‖ circuit_version`, one field per
 * element; the version is the circuits release that made the proof, packed by `packCircuitVersion`. A wrong-shaped blob would
 * only surface on chain as "missing zkpassport proof capsule", so the shape is checked here.
 * The SDK emits field elements as bare hex, which `Fr.fromString` would misread, so each is parsed as hex.
 */
export const assembleProofCapsule = (
  parts: { vk: string[]; proof: string[]; publicInputs: string[]; version: string },
  subproofs: OuterSubproofCount,
): Fr[] => {
  const want = outerPublicInputCount(subproofs)
  if (parts.vk.length !== VK_FIELDS || parts.proof.length !== PROOF_FIELDS || parts.publicInputs.length !== want) {
    throw new Error(
      `ZKPassport outer proof shape mismatch: vk ${parts.vk.length}/${VK_FIELDS}, proof ${parts.proof.length}/${PROOF_FIELDS}, ` +
        `public inputs ${parts.publicInputs.length}/${want} for outer_count_${subproofs}; this contract verifies circuits 0.23.0`,
    )
  }

  return [...parts.vk, ...parts.proof, ...parts.publicInputs].map((field) => Fr.fromHexString(field)).concat(new Fr(packCircuitVersion(parts.version)))
}

/**
 * Turn the outer proof of a ZKPassport `compressed` result into the capsule `register` consumes.
 *
 * The verifier library loads the proof from a capsule scoped to the account that sends the transaction, and the
 * circuit constrains every field it reads, so a wrong capsule makes the proof fail instead of being trusted.
 *
 * The proof must have been requested bound to the voter's address **and the network** (`.bind('chain', 'aztec_testnet')` or
 * `'aztec'` in the ZKPassport SDK): the contract rebuilds the bind commitment from the caller and its own rollup version.
 */
export const registrationCapsule = async (
  contract: AztecAddress,
  sender: AztecAddress,
  result: CompressedProofResult,
  subproofs: OuterSubproofCount,
): Promise<Capsule> => {
  if (!result.proof || !result.vkeyHash || !result.version) {
    throw new Error('A compressed ZKPassport proof result carries the outer proof, its vkey hash and the circuits version')
  }
  const { proof, publicInputs } = getProofData(result.proof, outerPublicInputCount(subproofs))
  const vk = await fetchOuterVk(result.vkeyHash)
  const fields = assembleProofCapsule({ vk, proof, publicInputs, version: result.version }, subproofs)

  return new Capsule(contract, new Fr(PROOF_CAPSULE_SLOT), fields, sender)
}

/**
 * ZKPassport's Poseidon2 parameter commitment of a nationality list: what the proof of a `nationality in` (mode 1) or
 * `nationality not in` (mode 2) request commits to, and what `open_round` stores. An inclusion list
 * keeps the order given, an exclusion list is sorted the way ZKPassport sorts it, so any order works for mode 2.
 */
export const nationalityCommitment = async (mode: typeof NATIONALITY_MODE.IN | typeof NATIONALITY_MODE.OUT, countries: readonly string[]): Promise<bigint> => {
  assertCountries(countries)
  const exclusion = mode === NATIONALITY_MODE.OUT
  const commitment = await getCountryParameterCommitment(
    exclusion ? ProofType.NATIONALITY_EXCLUSION : ProofType.NATIONALITY_INCLUSION,
    [...countries] as Parameters<typeof getCountryParameterCommitment>[1],
    exclusion,
  )

  return commitment
}

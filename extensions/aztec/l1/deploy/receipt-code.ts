// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

import hre from 'hardhat'
import { keccak256 } from 'ethers'

type References = Record<string, { start: number; length: number }[]>

/** `code` with every immutable set to zero, so that two deployments can be compared by what they run, not by what they were built with. */
export function withoutImmutables(code: string, references: References): string {
  const bytes = Buffer.from(code.replace(/^0x/, ''), 'hex')
  // Code too short to hold the immutables is not the contract at all: leave it as it is, so that it hashes differently.
  if (Object.values(references).some((spots) => spots.some(({ start, length }) => start + length > bytes.length))) return code
  for (const spots of Object.values(references)) for (const { start, length } of spots) bytes.fill(0, start, start + length)
  return `0x${bytes.toString('hex')}`
}

/**
 * The runtime code of the compiled `OpenVmReceiptVerifier` (the contract of the audited compute verifier: same source, compiler and
 * settings) as a hash with its four immutables zeroed, and a function that hashes the code at an address the same way. A contract
 * with the right getters but other code (one that accepts any proof) hashes differently.
 */
export async function receiptVerifierCode(): Promise<{
  /** Why the compiled artifact cannot serve as a reference, if it cannot. */
  problem?: string
  compiledHash: string
  hashOf: (code: string) => string
}> {
  const artifact = await hre.artifacts.readArtifact('OpenVmReceiptVerifier')
  const references = (artifact as unknown as { immutableReferences?: References }).immutableReferences
  if (!references || Object.keys(references).length !== 4) {
    return { problem: 'The compiled OpenVmReceiptVerifier does not report its four immutables', compiledHash: '', hashOf: () => '' }
  }
  const hashOf = (code: string) => keccak256(withoutImmutables(code, references))
  return { compiledHash: hashOf(artifact.deployedBytecode), hashOf }
}

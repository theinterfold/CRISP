// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

import hre from 'hardhat'
import { AbiCoder, keccak256 } from 'ethers'

/** The three constructor arguments of `OpenVmReceiptVerifier`: its identity is these and nothing else. */
export interface ReceiptPins {
  halo2Verifier: string
  appExeCommit: string
  appVmCommit: string
}

export interface CodeCheck {
  /** The code at the address is, byte for byte, what the constructor returns for the pins. */
  matches: boolean
  expectedHash: string
  actualHash: string
}

/**
 * The runtime code the compiled `OpenVmReceiptVerifier` constructor produces for `pins`, obtained by running the creation code
 * (with the constructor arguments) in an `eth_call`: the immutables are filled in at every offset they have, the getters' and
 * `verify`'s alike, so nothing is masked and nothing is assumed about where they are. Needs code at the Halo2 verifier (the
 * constructor checks), so it is run against the chain the verifier lives on.
 */
export async function expectedReceiptVerifierCode(
  provider: { call(tx: { data: string }): Promise<string> },
  pins: ReceiptPins,
): Promise<string> {
  const artifact = await hre.artifacts.readArtifact('OpenVmReceiptVerifier')
  const args = AbiCoder.defaultAbiCoder().encode(
    ['address', 'bytes32', 'bytes32'],
    [pins.halo2Verifier, pins.appExeCommit, pins.appVmCommit],
  )
  const code = await provider.call({ data: artifact.bytecode + args.slice(2) })
  if (code === '0x') throw new Error(`The OpenVmReceiptVerifier constructor reverts for ${JSON.stringify(pins)}`)
  return code
}

/** Whether the code at `address` is exactly what `OpenVmReceiptVerifier` built from `pins` runs: not only that its getters answer. */
export async function checkReceiptVerifierCode(
  provider: { call(tx: { data: string }): Promise<string>; getCode(address: string): Promise<string> },
  address: string,
  pins: ReceiptPins,
): Promise<CodeCheck> {
  const expected = await expectedReceiptVerifierCode(provider, pins)
  const actual = await provider.getCode(address)
  return {
    matches: expected.toLowerCase() === actual.toLowerCase(),
    expectedHash: keccak256(expected),
    actualHash: keccak256(actual),
  }
}

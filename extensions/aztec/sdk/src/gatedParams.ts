// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

import { decodeAbiParameters, encodeAbiParameters, pad, parseAbiParameters, toHex, type Hex } from 'viem'

import { SNARK_SCALAR_FIELD } from './constants'

// Apart from `gates.ts`, which needs the compiled gate contracts: reading a round from L1 does not.

/** The most gates a round names (`CRISPAztecGatedProgram.MAX_GATES`). */
export const MAX_GATES = 4

/** A gate of a round (`CRISPAztecGatedProgram.Gate`): the Aztec contract that decides whether a voter may register, and its setting. */
export type Gate = {
  /** The gate contract's Aztec address. */
  contractAddress: Hex
  /** The selector of its check function (`gateSelector`). */
  selector: number
  /** The setting that function gets: one field element, whose meaning is the gate's. */
  config: bigint
  /** What `config` stands for, in the gate's own encoding. Nothing on L1 checks that the two agree: recompute `config` from it. */
  data: Hex
}

const GATED_PARAMS = parseAbiParameters([
  'uint256 numOptions, uint256 credits, Gate[] gates',
  'struct Gate { bytes32 contractAddress; uint32 selector; bytes32 config; bytes data; }',
])

export type GatedParams = { numOptions: bigint; credits: bigint; gates: Gate[] }

/** The custom parameters of a round with gates (`CRISPAztecGatedProgram`), checked the way the program checks them. */
export const encodeGatedParams = ({ numOptions, credits, gates }: GatedParams): Hex => {
  if (gates.length === 0 || gates.length > MAX_GATES) throw new Error(`A round has 1 to ${MAX_GATES} gates`)
  for (const gate of gates) {
    const address = BigInt(gate.contractAddress)
    if (address === 0n || address >= SNARK_SCALAR_FIELD) throw new Error(`${gate.contractAddress} is not the Aztec address of a gate`)
    if (gate.config < 0n || gate.config >= SNARK_SCALAR_FIELD) throw new Error("A gate's setting must be a field element")
  }

  return encodeAbiParameters(GATED_PARAMS, [
    numOptions,
    credits,
    gates.map((gate) => ({ ...gate, contractAddress: pad(gate.contractAddress, { size: 32 }), config: toHex(gate.config, { size: 32 }) })),
  ])
}

export const decodeGatedParams = (customParams: Hex): GatedParams => {
  const [numOptions, credits, gates] = decodeAbiParameters(GATED_PARAMS, customParams)

  return { numOptions, credits, gates: gates.map((gate) => ({ ...gate, config: BigInt(gate.config) })) }
}

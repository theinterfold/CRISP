// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

import { AztecAddress } from '@aztec-labs/aztec.js/addresses'
import { poseidon2Hash } from '@aztec-labs/foundation/crypto/poseidon'
import { Fr } from '@aztec-labs/foundation/curves/bn254'
import { Capsule } from '@aztec-labs/stdlib/tx'
import { registerZKPassportRegistry } from '@zkpassport/aztec'
import { decodeAbiParameters, encodeAbiParameters, parseAbiParameters, type Hex } from 'viem'

import { CrispGateIdContract } from './bindings/CrispGateId'
import { gateCapsuleSlot, gateSelector, type Gate, type GatePass } from './gates'
import { assertRules, NATIONALITY_MODE, registrationSubproofs, type NationalityMode, type RoundRules } from './rules'
import type { AztecSession } from './session'
import { nationalityCommitment, registrationCapsule, type CompressedProofResult } from './zkpassport'

/** What the ID gate (`crisp_gate_id`) asks of a document. */
export type IdRules = Pick<RoundRules, 'minAge' | 'allowMockDocuments' | 'nationalityMode' | 'countries'>

export type IdGateDeployParams = {
  zkpassportDomainHash: bigint
  /** The ZKPassport circuits release, packed (`packCircuitVersion`). */
  zkpassportCircuitVersion: bigint
  zkpassportValiditySeconds: bigint
  zkpassportRegistry: AztecAddress
  /** Whether rounds may accept ZKPassport mock documents, which anyone can mint: testnets only. */
  allowMockDocuments: boolean
}

export const deployIdGate = async (session: AztecSession, params: IdGateDeployParams): Promise<AztecAddress> => {
  const { contract } = await CrispGateIdContract.deploy(
    session.wallet,
    new Fr(params.zkpassportDomainHash),
    new Fr(params.zkpassportCircuitVersion),
    params.zkpassportValiditySeconds,
    params.zkpassportRegistry,
    params.allowMockDocuments,
  ).send({ from: session.address, fee: (await session.nextFee?.()) ?? session.fee })

  return contract.address
}

const commitmentOf = async (rules: IdRules): Promise<bigint> =>
  rules.nationalityMode === NATIONALITY_MODE.NONE ? 0n : nationalityCommitment(rules.nationalityMode, rules.countries)

/** The rules as the contract's `Rules` has them, and their hash: the gate's setting. */
const ruleFields = async (rules: IdRules): Promise<Fr[]> => {
  const commitment = await commitmentOf(rules)
  assertRules({ ...rules, numOptions: 2n, credits: 1n, nationalityCommitment: commitment })

  return [rules.minAge, BigInt(rules.allowMockDocuments), BigInt(rules.nationalityMode), commitment].map((value) => new Fr(value))
}

/** `Rules::hash` of `crisp_gate_id`. */
export const idRulesHash = async (rules: IdRules): Promise<bigint> => (await poseidon2Hash(await ruleFields(rules))).toBigInt()

const ID_DATA = parseAbiParameters('uint256 minAge, bool allowMockDocuments, uint8 nationalityMode, string[] countries')

/** A gate for people with an identity document that meets `rules`, one registration per document. */
export const idGate = async (contractAddress: Hex, rules: IdRules): Promise<Gate> => ({
  contractAddress,
  // A proof's size depends on what it shows, so each shape of rules has its own function.
  selector: await gateSelector(
    CrispGateIdContract.artifact,
    [
      'check',
      rules.minAge > 0n && 'age',
      rules.minAge > 0n && rules.nationalityMode !== 0 && 'and',
      rules.nationalityMode !== 0 && 'nationality',
    ]
      .filter(Boolean)
      .join('_'),
  ),
  config: await idRulesHash(rules),
  data: encodeAbiParameters(ID_DATA, [rules.minAge, rules.allowMockDocuments, rules.nationalityMode, rules.countries]),
})

/** The rules of an ID gate as a round announces them, or an error if they are not the ones its setting stands for. */
export const idGateRules = async (gate: Gate): Promise<IdRules> => {
  const [minAge, allowMockDocuments, nationalityMode, countries] = decodeAbiParameters(ID_DATA, gate.data)
  const rules: IdRules = { minAge, allowMockDocuments, nationalityMode: nationalityMode as NationalityMode, countries: [...countries] }
  const expected = await idGate(gate.contractAddress, rules)
  if (expected.config !== gate.config || expected.selector !== gate.selector)
    throw new Error('The announced ID rules are not the ones the round checks')

  return rules
}

/**
 * Pass an ID gate with the `compressed` result of the ZKPassport SDK, requested for the round's scope (`gatedScopeOf`) and bound to the session's account and network. The voter's document stays private.
 */
export const idGatePass = (proof: CompressedProofResult): GatePass => ({
  artifact: CrispGateIdContract.artifact,
  async capsules({ gate, account, session }) {
    const address = AztecAddress.fromStringUnsafe(gate.contractAddress)
    const rules = await idGateRules(gate)
    // The gate asks ZKPassport's registry privately, so this wallet has to know its artifact.
    const { result } = await CrispGateIdContract.at(address, session.wallet).methods.get_service().simulate({ from: account })
    await registerZKPassportRegistry(session.wallet, session.node, (result as { registry: AztecAddress }).registry)

    return [
      await registrationCapsule(address, account, proof, registrationSubproofs(rules)),
      new Capsule(address, await gateCapsuleSlot(gate.config), await ruleFields(rules), account),
    ]
  },
})

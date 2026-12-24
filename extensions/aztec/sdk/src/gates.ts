// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

import type { ContractArtifact } from '@aztec-labs/aztec.js/abi'
import { AztecAddress } from '@aztec-labs/aztec.js/addresses'
import { poseidon2Hash } from '@aztec-labs/foundation/crypto/poseidon'
import { Fr } from '@aztec-labs/foundation/curves/bn254'
import { FunctionSelector } from '@aztec-labs/stdlib/abi'
import { Capsule } from '@aztec-labs/stdlib/tx'
import { generateMerkleProof } from '@crisp-e3/sdk'
import { bytesToHex, hashTypedData, hexToBytes, recoverPublicKey, type Address, type Hex } from 'viem'

import { CrispGateListContract } from './bindings/CrispGateList'
import { LIST_CREDITS, type Census } from './census'
import type { Gate } from './gatedParams'
import type { AztecSession } from './session'
import { halves } from './staging-pass'

/** The selector of a gate's check function, by its name in the contract. */
export const gateSelector = async (artifact: ContractArtifact, name = 'check'): Promise<number> => {
  const check = artifact.functions.find((fn) => fn.name === name)
  if (!check) throw new Error(`The gate ${artifact.name} has no function ${name}`)

  return (await FunctionSelector.fromNameAndParameters(check.name, check.parameters)).toField().toNumber()
}

/** `"crisp gate"`, the domain of `capsule_slot` in `crisp_aztec_lib/src/gate.nr`. */
const CAPSULE_DOMAIN = 0x63726973702067617465n

/** Where the gates of this repository find what a voter hands them for `config`. */
export const gateCapsuleSlot = async (config: bigint): Promise<Fr> => poseidon2Hash([new Fr(CAPSULE_DOMAIN), new Fr(config)])

/** The registration a gate is asked about. */
export type GateRequest = {
  gate: Gate
  e3Id: bigint
  roundId: bigint
  /** The voting contract, which is the gate's `msg_sender`. */
  votingContract: AztecAddress
  /** The voter's Aztec account, which sends the registration. */
  account: AztecAddress
  /** The voting key being registered. */
  slot: Address
  session: AztecSession
}

/**
 * How a voter passes one gate of a round. To support a gate of your own, implement this: the wallet needs the gate's artifact to
 * run it, and the gate reads what the voter gives it from capsules (stored for the gate's address, scoped to the account).
 */
export type GatePass = {
  artifact: ContractArtifact
  capsules(request: GateRequest): Promise<Capsule[]>
}

// ---------------------------------------------------------------------------------------------------------
// The voter-list gate (`crisp_gate_list`)
// ---------------------------------------------------------------------------------------------------------

/** Deploy `crisp_gate_list`. It has no settings of its own, so one deployment serves every voting contract. */
export const deployListGate = async (session: AztecSession): Promise<AztecAddress> => {
  const { contract } = await CrispGateListContract.deploy(session.wallet).send({
    from: session.address,
    fee: (await session.nextFee?.()) ?? session.fee,
  })

  return contract.address
}

/**
 * A gate for the Ethereum addresses of `census` (`censusFromList`), deployed at `contractAddress`. `data` is for the app: say there
 * where the list is, for nobody can vote without it.
 */
export const listGate = async (contractAddress: Hex, census: Pick<Census, 'root'>, data: Hex = '0x'): Promise<Gate> => ({
  contractAddress,
  selector: await gateSelector(CrispGateListContract.artifact),
  config: census.root,
  data,
})

/** What a listed wallet signs to register a voting key (`registration_digest` in `crisp_gate_list`). */
export const listGateTypedData = (message: { chainId: bigint; votingContract: Hex; roundId: bigint; votingKey: Address; account: Hex }) =>
  ({
    domain: { name: 'CRISP voter list', version: '1', chainId: message.chainId },
    types: {
      RegisterVoter: [
        { name: 'votingContract', type: 'bytes32' },
        { name: 'roundId', type: 'uint256' },
        { name: 'votingKey', type: 'address' },
        { name: 'account', type: 'bytes32' },
      ],
    },
    primaryType: 'RegisterVoter',
    message: {
      votingContract: message.votingContract,
      roundId: message.roundId,
      votingKey: message.votingKey,
      account: message.account,
    },
  }) as const

/** The listed wallet; a viem local account is one. */
export type ListGateSigner = { signTypedData(typedData: ReturnType<typeof listGateTypedData>): Promise<Hex> }

/** Pass a voter-list gate: `voter`, an address of `census`, signs the registration. Free, but it links the voting key to the wallet in public. */
export const listGatePass = ({ census, voter, signer }: { census: Census; voter: Address; signer: ListGateSigner }): GatePass => ({
  artifact: CrispGateListContract.artifact,
  async capsules({ gate, roundId, votingContract, account, slot, session }) {
    if (census.root !== gate.config) throw new Error("The voter list is not the round's: its root differs")
    // Before the wallet is asked, so that an unlisted one is told instead.
    const { length, indices, proof } = generateMerkleProof(LIST_CREDITS, voter, census.leaves)

    const typedData = listGateTypedData({
      chainId: BigInt(await session.node.getChainId()),
      votingContract: votingContract.toString(),
      roundId,
      votingKey: slot,
      account: account.toString(),
    })
    const signature = await signer.signTypedData(typedData)
    const publicKey = hexToBytes(await recoverPublicKey({ hash: hashTypedData(typedData), signature }))
    const rs = hexToBytes(signature)
    const word = (bytes: Uint8Array) => halves(bytesToHex(bytes))
    const fields = [
      length,
      ...indices,
      ...proof.siblings,
      ...word(publicKey.slice(1, 33)),
      ...word(publicKey.slice(33, 65)),
      ...word(rs.slice(0, 32)),
      ...word(rs.slice(32, 64)),
    ].map((value) => new Fr(BigInt(value)))

    return [new Capsule(AztecAddress.fromStringUnsafe(gate.contractAddress), await gateCapsuleSlot(gate.config), fields, account)]
  },
})

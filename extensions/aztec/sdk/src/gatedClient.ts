// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

import { AztecAddress, EthAddress } from '@aztec-labs/aztec.js/addresses'
import type { Capsule } from '@aztec-labs/stdlib/tx'
import { getAddress, type Address, type Hex } from 'viem'

import { CrispAztecGatedContract } from './bindings/CrispAztecGated'
import type { CastArguments } from './cast'
import { MAX_GATES, type Gate } from './gatedParams'
import type { GatePass } from './gates'
import type { L1ToL2Message } from './l1'
import type { GatedRoundConfig } from './messages'
import { castGuardedCallArguments, RoundClient, sharedDeployArguments, type SentTx, type SharedDeployParams } from './roundClient'
import type { AztecSession } from './session'

/** Deploy `crisp_aztec_gated`. Deploy the `CRISPAztecGatedProgram` on L1 first, then `setL2Program` with the result. */
export const deployCrispAztecGated = async (session: AztecSession, params: SharedDeployParams): Promise<CrispAztecGated> => {
  const { contract } = await CrispAztecGatedContract.deploy(session.wallet, ...sharedDeployArguments(params)).send({
    from: session.address,
    fee: (await session.nextFee?.()) ?? session.fee,
  })

  return new CrispAztecGated(session, contract, getAddress(params.interfold))
}

/** The gates as `open_round` takes them, zeros for the unused ones. */
const gateArguments = (gates: readonly Gate[]) =>
  Array.from({ length: MAX_GATES }, (_, i) => ({
    contract_address: gates[i] ? AztecAddress.fromStringUnsafe(gates[i].contractAddress) : AztecAddress.ZERO,
    selector: BigInt(gates[i]?.selector ?? 0),
    config: gates[i]?.config ?? 0n,
  }))

/**
 * The `crisp_aztec_gated` contract as a voter or a keeper uses it. Rounds name the gates that decide who may register: a voter
 * passes them once, with a voting key made for the round, and votes with that key.
 */
export class CrispAztecGated extends RoundClient {
  constructor(
    session: AztecSession,
    readonly contract: CrispAztecGatedContract,
    interfold: Address,
  ) {
    super(session, interfold)
  }

  get address(): AztecAddress {
    return this.contract.address
  }

  /** Attach to a deployed contract: the wallet has to be told its instance and artifact before it can call it. */
  static async connect(session: AztecSession, address: AztecAddress | string): Promise<CrispAztecGated> {
    const contractAddress = typeof address === 'string' ? AztecAddress.fromStringUnsafe(address) : address
    const instance = await session.node.getContract(contractAddress)
    if (!instance) throw new Error(`No contract is deployed at ${contractAddress} on this network`)
    await session.wallet.registerContract(instance, CrispAztecGatedContract.artifact)

    const contract = CrispAztecGatedContract.at(contractAddress, session.wallet)
    const { result } = await contract.methods.get_config().simulate({ from: session.address })

    return new CrispAztecGated(session, contract, getAddress((result as { interfold: EthAddress }).interfold.toString()))
  }

  async isSlotRegistered(e3Id: bigint, slot: Address): Promise<boolean> {
    return this.view<boolean>(this.contract.methods.is_slot_registered(this.roundIdFor(e3Id), BigInt(slot)))
  }

  /** Consume the ROUND message the gated program sent (`getGatedRound` rebuilds `config` from L1). */
  async openRound(config: GatedRoundConfig, message: L1ToL2Message): Promise<SentTx> {
    return this.send(
      this.contract.methods.open_round(
        config.roundId,
        config.numOptions,
        config.credits,
        config.inputStart,
        config.inputEnd,
        config.censusLimit,
        config.scopeHash,
        gateArguments(config.gates),
        await this.messageLeafIndex(message),
      ),
    )
  }

  /** Consume the KEY message `publishCommitteeKey` sent. */
  async publishKey(e3Id: bigint, committeePublicKey: Hex, message: L1ToL2Message): Promise<SentTx> {
    return this.send(
      this.contract.methods.publish_key(this.roundIdFor(e3Id), BigInt(committeePublicKey), await this.messageLeafIndex(message)),
    )
  }

  /**
   * Register the voting key `slot`: `passes` has one entry for each of the round's `gates`, in order. The gates run in this
   * session's account, and a gate that refuses the voter fails the call before anything is sent.
   */
  async register(args: { e3Id: bigint; slot: Address; gates: readonly Gate[]; passes: readonly GatePass[] }): Promise<SentTx> {
    if (args.passes.length !== args.gates.length) throw new Error(`The round has ${args.gates.length} gates, not ${args.passes.length}`)
    const roundId = this.roundIdFor(args.e3Id)
    const capsules: Capsule[] = []
    for (const [i, gate] of args.gates.entries()) {
      const address = AztecAddress.fromStringUnsafe(gate.contractAddress)
      const instance = await this.session.node.getContract(address)
      if (!instance) throw new Error(`No gate is deployed at ${gate.contractAddress} on this network`)
      await this.session.wallet.registerContract(instance, args.passes[i].artifact)
      const request = {
        gate,
        e3Id: args.e3Id,
        roundId,
        votingContract: this.address,
        account: this.session.address,
        slot: args.slot,
        session: this.session,
      }
      capsules.push(...(await args.passes[i].capsules(request)))
    }

    return this.send(this.contract.methods.register(roundId, BigInt(args.slot)), capsules)
  }

  /** Commit a ballot (a vote or a mask) built by `buildCast`. */
  async cast(args: CastArguments): Promise<SentTx> {
    return this.send(this.contract.methods.cast(...castGuardedCallArguments(this.roundIdFor(args.e3Id), args)))
  }

  /** Seal the round and send its input root to L1. Possible once the input window has ended. */
  async closeRound(e3Id: bigint): Promise<SentTx> {
    return this.send(this.contract.methods.close_round(this.roundIdFor(e3Id)))
  }
}

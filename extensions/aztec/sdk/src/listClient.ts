// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

import { AztecAddress, EthAddress } from '@aztec-labs/aztec.js/addresses'
import { getAddress, type Address, type Hex } from 'viem'

import { CrispAztecListContract } from './bindings/CrispAztecList'
import type { CastArguments } from './cast'
import type { L1ToL2Message } from './l1'
import type { ListRoundConfig } from './messages'
import { castListCallArguments, RoundClient, sharedDeployArguments, type SentTx, type SharedDeployParams } from './roundClient'
import type { AztecSession } from './session'

/** Deploy `crisp_aztec_list`. Deploy the `CRISPAztecListProgram` on L1 first, then `setL2Program` with the result. */
export const deployCrispAztecList = async (session: AztecSession, params: SharedDeployParams): Promise<CrispAztecList> => {
  const { contract } = await CrispAztecListContract.deploy(session.wallet, ...sharedDeployArguments(params)).send({
    from: session.address,
    fee: (await session.nextFee?.()) ?? session.fee,
  })

  return new CrispAztecList(session, contract, getAddress(params.interfold))
}

/**
 * The `crisp_aztec_list` contract as a voter or a keeper uses it. The voter list's root arrives with the round and nobody
 * registers: the client gets the list from whoever requested the round and checks it against `getCensusRoot` (`censusFromList`).
 */
export class CrispAztecList extends RoundClient {
  constructor(
    session: AztecSession,
    readonly contract: CrispAztecListContract,
    interfold: Address,
  ) {
    super(session, interfold)
  }

  get address(): AztecAddress {
    return this.contract.address
  }

  /** Attach to a deployed contract: the wallet has to be told its instance and artifact before it can call it. */
  static async connect(session: AztecSession, address: AztecAddress | string): Promise<CrispAztecList> {
    const contractAddress = typeof address === 'string' ? AztecAddress.fromStringUnsafe(address) : address
    const instance = await session.node.getContract(contractAddress)
    if (!instance) throw new Error(`No contract is deployed at ${contractAddress} on this network`)
    await session.wallet.registerContract(instance, CrispAztecListContract.artifact)

    const contract = CrispAztecListContract.at(contractAddress, session.wallet)
    const { result } = await contract.methods.get_config().simulate({ from: session.address })

    return new CrispAztecList(session, contract, getAddress((result as { interfold: EthAddress }).interfold.toString()))
  }

  /** The root a ballot is checked against; `undefined` until `open_round` has consumed the ROUND message. */
  async getCensusRoot(e3Id: bigint): Promise<bigint | undefined> {
    const [opened] = await this.logs('CensusRoot', { e3Id })

    return opened?.root
  }

  /** Consume the ROUND message the voter-list program sent (`getListRound` rebuilds `config` from L1). */
  async openRound(config: ListRoundConfig, message: L1ToL2Message): Promise<SentTx> {
    return this.send(
      this.contract.methods.open_round(
        config.roundId,
        config.numOptions,
        config.inputStart,
        config.inputEnd,
        config.inputLimit,
        config.censusRoot,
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

  /** Commit a ballot (a vote or a mask) built by `buildCast`, with the slot's votes on the list as `credits` (`LIST_CREDITS`) and a wallet as `staging.signer`. */
  async cast(args: CastArguments): Promise<SentTx> {
    return this.send(this.contract.methods.cast(...castListCallArguments(this.roundIdFor(args.e3Id), args)))
  }

  /** Seal the round and send its input root to L1. Possible once the input window has ended. */
  async closeRound(e3Id: bigint): Promise<SentTx> {
    return this.send(this.contract.methods.close_round(this.roundIdFor(e3Id)))
  }
}

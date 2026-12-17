// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

import { AztecAddress, EthAddress } from '@aztec-labs/aztec.js/addresses'
import { Fr } from '@aztec-labs/foundation/curves/bn254'
import { registerZKPassportRegistry } from '@zkpassport/aztec'
import { getAddress, type Address, type Hex } from 'viem'

import { CrispAztecContract } from './bindings/CrispAztec'
import type { CastArguments } from './cast'
import type { L1ToL2Message } from './l1'
import type { RoundConfig } from './messages'
import { castGuardedCallArguments, RoundClient, sharedDeployArguments, type SentTx, type SharedDeployParams } from './roundClient'
import type { AztecSession } from './session'
import { registrationSubproofs } from './rules'
import { type CompressedProofResult, registrationCapsule } from './zkpassport'

/** The round parameters the contract stored from the ROUND message. */
export type RoundParams = {
  numOptions: bigint
  credits: bigint
  inputStart: bigint
  inputEnd: bigint
  /** The most census slots (registrations) the round takes; inputs are bounded by the input tree. */
  censusLimit: bigint
  scopeHash: bigint
  minAge: bigint
  allowMockDocuments: boolean
  /** `NATIONALITY_MODE`: 0 none, 1 nationality in the list, 2 not in it. */
  nationalityMode: number
  /** ZKPassport commitment of the nationality list the round's proof is checked against; 0 without a nationality rule. */
  nationalityCommitment: bigint
}

/** The values the contract is deployed with; see `deployCrispAztec`. */
export type DeployParams = SharedDeployParams & {
  zkpassportDomainHash: bigint
  /** The ZKPassport circuits release, packed (`0x17` in the top byte for 0.23.0, the only release the contract verifies). */
  zkpassportCircuitVersion: bigint
  zkpassportValiditySeconds: bigint
  zkpassportRegistry: AztecAddress
  /** Whether rounds that accept ZKPassport mock documents may be opened: testnets only (the L1 program refuses it on mainnet). */
  allowMockDocuments: boolean
}

export type DeployCrispAztecOptions = {
  /** Salt of the address preimage (default: random). Fix it to know the address before sending. */
  salt?: Fr
  /** Fee options of the deploying transaction (default: the session's), e.g. a `FeeJuicePaymentMethodWithClaim`. */
  fee?: AztecSession['fee']
}

/**
 * The deployment of `crisp_aztec` with the session's account as deployer: `getInstance()` gives the contract class id and the address
 * a `send` will produce, `simulate` runs it without sending.
 */
export const crispAztecDeployMethod = (session: AztecSession, params: DeployParams, options: Pick<DeployCrispAztecOptions, 'salt'> = {}) =>
  CrispAztecContract.deploy(
    session.wallet,
    ...sharedDeployArguments(params),
    new Fr(params.zkpassportDomainHash),
    new Fr(params.zkpassportCircuitVersion),
    params.zkpassportValiditySeconds,
    params.zkpassportRegistry,
    params.allowMockDocuments,
    { deployer: session.address, ...(options.salt && { salt: options.salt }) },
  )

/** Deploy `crisp_aztec`. Deploy the L1 program first (its address is a constructor argument), then call `setL2Program` with the result. */
export const deployCrispAztec = async (
  session: AztecSession,
  params: DeployParams,
  options: DeployCrispAztecOptions = {},
): Promise<CrispAztec> => {
  const { contract } = await crispAztecDeployMethod(session, params, options).send({
    from: session.address,
    fee: options.fee ?? (await session.nextFee?.()) ?? session.fee,
  })

  return new CrispAztec(session, contract, getAddress(params.interfold))
}

/**
 * The `crisp_aztec` contract as a voter or a keeper uses it. Every method that sends a transaction waits for its
 * inclusion; none of them needs the round to be known in advance, because each reads what it needs.
 */
export class CrispAztec extends RoundClient {
  constructor(
    session: AztecSession,
    readonly contract: CrispAztecContract,
    interfold: Address,
  ) {
    super(session, interfold)
  }

  get address(): AztecAddress {
    return this.contract.address
  }

  /** Attach to a deployed contract: the wallet has to be told its instance and artifact before it can call it. */
  static async connect(session: AztecSession, address: AztecAddress | string): Promise<CrispAztec> {
    const contractAddress = typeof address === 'string' ? AztecAddress.fromStringUnsafe(address) : address
    const instance = await session.node.getContract(contractAddress)
    if (!instance) throw new Error(`No contract is deployed at ${contractAddress} on this network`)
    await session.wallet.registerContract(instance, CrispAztecContract.artifact)

    const contract = CrispAztecContract.at(contractAddress, session.wallet)
    const { result } = await contract.methods.get_config().simulate({ from: session.address })

    return new CrispAztec(session, contract, getAddress((result as { interfold: EthAddress }).interfold.toString()))
  }

  // ---------------------------------------------------------------------------------------------------------
  // Reads
  // ---------------------------------------------------------------------------------------------------------

  /** `undefined` until `open_round` has consumed the ROUND message. */
  async getRound(e3Id: bigint): Promise<RoundParams | undefined> {
    if ((await this.logs('RoundOpened', { e3Id })).length === 0) return undefined
    const round = await this.view<{
      num_options: bigint
      credits: bigint
      input_start: bigint
      input_end: bigint
      census_limit: bigint
      scope_hash: bigint
      min_age: bigint
      allow_mock_documents: boolean
      nationality_mode: bigint
      nationality_commitment: bigint
    }>(this.contract.methods.get_round(this.roundIdFor(e3Id)))

    return {
      numOptions: BigInt(round.num_options),
      credits: BigInt(round.credits),
      inputStart: BigInt(round.input_start),
      inputEnd: BigInt(round.input_end),
      censusLimit: BigInt(round.census_limit),
      scopeHash: BigInt(round.scope_hash),
      minAge: BigInt(round.min_age),
      allowMockDocuments: round.allow_mock_documents,
      nationalityMode: Number(round.nationality_mode),
      nationalityCommitment: BigInt(round.nationality_commitment),
    }
  }

  async getInputCount(e3Id: bigint): Promise<number> {
    return Number(await this.view<bigint>(this.contract.methods.get_input_count(this.roundIdFor(e3Id))))
  }

  async isSlotRegistered(e3Id: bigint, slot: Address): Promise<boolean> {
    return this.view<boolean>(this.contract.methods.is_slot_registered(this.roundIdFor(e3Id), BigInt(slot)))
  }

  // ---------------------------------------------------------------------------------------------------------
  // Transactions
  // ---------------------------------------------------------------------------------------------------------

  /** Consume the ROUND message `Interfold.request` sent. `config` is rebuilt from L1 (`getRoundConfig`) and must hash to `message.content`. */
  async openRound(config: RoundConfig, message: L1ToL2Message): Promise<SentTx> {
    return this.send(
      this.contract.methods.open_round(
        config.roundId,
        config.numOptions,
        config.credits,
        config.inputStart,
        config.inputEnd,
        config.censusLimit,
        config.scopeHash,
        config.minAge,
        config.allowMockDocuments,
        config.nationalityMode,
        config.nationalityCommitment,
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
   * Register `slot` for a round with a ZKPassport proof bound to this session's account
   * (`session.address`) and to the round's scope. The proof is the `compressed`-mode result of the ZKPassport SDK; it must
   * show what the round asks (its minimum age and nationality rule), which also selects the entry point: `register`,
   * `register_with_age`, `register_with_nationality` or `register_with_age_and_nationality`.
   */
  async register(args: { e3Id: bigint; slot: Address; proof: CompressedProofResult }): Promise<SentTx> {
    const round = await this.getRound(args.e3Id)
    if (!round) throw new Error(`Round ${args.e3Id} is not open on Aztec yet`)

    // The verifier library `.view()`s the registry privately, so this wallet's PXE has to know its artifact.
    const { zkpassport_registry } = await this.view<{ zkpassport_registry: AztecAddress }>(this.contract.methods.get_config())
    await registerZKPassportRegistry(this.session.wallet, this.session.node, zkpassport_registry)

    // A query's size is fixed at compile time, so each combination of rules has its own entry point.
    const roundId = this.roundIdFor(args.e3Id)
    const slot = BigInt(args.slot)
    const withAge = round.minAge > 0n
    const withNationality = round.nationalityMode !== 0
    const capsule = await registrationCapsule(this.contract.address, this.session.address, args.proof, registrationSubproofs(round))
    const methods = this.contract.methods
    const call =
      withAge && withNationality
        ? methods.register_with_age_and_nationality(roundId, slot)
        : withAge
          ? methods.register_with_age(roundId, slot)
          : withNationality
            ? methods.register_with_nationality(roundId, slot)
            : methods.register(roundId, slot)

    return this.send(call, [capsule])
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

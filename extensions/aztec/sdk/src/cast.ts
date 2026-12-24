// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

import { CrispSDK, getZeroVote, prepareBallot, registeredPreset, type ProofOptions, type SlotHead, type Vote } from '@crisp-e3/sdk'
import { bytesToHex, hexToBytes, keccak256, recoverAddress, type Address, type Hex } from 'viem'

import { availabilityDigest, ballotDigest, ballotTypedData, inputId, type TypedDataSigner } from './ballot'
import type { Census } from './census'
import { stageInput, type InputAttestation } from './server'
import { buildStagingPass, type DigestSigner, type StagingPass, type WalletStagingSigner } from './staging-pass'
import type { ParentCommitment, SlotState } from './head'
import { buildVotesStagingPass, stageWithNextPass } from './votes-staging'

export type BuildCastInputs = {
  serverUrl: string
  /** The CRISP program on L1: the EIP-712 verifying contract of the ballot and of the attestation. */
  program: Address
  l1ChainId: number
  e3Id: bigint
  /** The voter's slot: an EVM address registered in the census. */
  slot: Address
  /** Credits `slot` holds in this round. */
  credits: bigint
  numOptions: number
  census: Census
  /**
   * The committee's BFV public key, as the CRISP server serves it: untrusted until `committeeKeyCommitment` has vouched for it.
   * The contract checks that the ballot is encrypted to the key it stored from the KEY message, from the commitments the two
   * encryption proofs expose.
   */
  committeePublicKey: Uint8Array
  /**
   * The round's committee key commitment, which the ballot is checked to be encrypted under BEFORE the ciphertext goes to the
   * server: a server that serves a key of its own would otherwise receive a ballot it can decrypt, and the transaction would
   * only fail afterwards. It must come from L1 through the user's OWN RPC (`getL1CommitteeKeyCommitment`, or the E3's
   * `committeePublicKey` read some other way you trust). `CrispAztec.getCommitteeKey` is not enough on its own: it is read from
   * an Aztec node whose URL an app usually takes from the server's configuration, which is the party the check is about.
   */
  committeeKeyCommitment: Hex
  /** The availability signer the server is configured with; an attestation by anyone else is refused. */
  availabilitySigner: Address
  /** Omit for a mask: a mask carries no signature and is indistinguishable from a vote on chain. */
  ballot?: { vote: Vote; sign: TypedDataSigner }
  /**
   * The staging pass of this request, made by the voter's OWN slot for a vote and a mask alike, so the server cannot tell them
   * apart (for a mask `slot` is the masked slot and this is the masker's). ZKPassport rounds sign the request digest with the
   * slot key (`staging-pass.ts`); votes rounds prove the slot's bound staging secret (`votes-staging.ts`). In a voter-list round
   * the slot key is a wallet's: the server can tell them apart there (`WalletStagingSigner`).
   */
  staging:
    | {
        signer: DigestSigner | WalletStagingSigner
        /** Credits the signer's own slot holds, when `slot` may hold others. A mask in a voter-list round must name them. */
        credits?: bigint
        /** The server's `staging_max_requests`. */
        maxRequests: number
        /** The first pass counter to try; a pass the server already holds moves on to the next one (`stagingCounter`). */
        counter: number
      }
    | {
        /** The slot's staging secret and the round's staging tree (`CrispAztecVotes.stagingKey`). */
        secret: bigint
        stagingTree: Census
        maxRequests: number
        /** The first pass counter to try. A pass the server already holds moves on to the next one (`stagingCounter`). */
        counter: number
      }
  /**
   * Where the slot stands (`resolveSlotHead`): the entry this input names as its parent (the end of the slot's chain of
   * usable entries; none when the slot holds nothing usable) and the slot's latest committed input, which `CrispAztec.cast`
   * checks so that a lost race reverts. The parent may be given by its on-chain commitment (`ParentCommitment`) when its bytes
   * cannot be read yet: enough for a vote, never for a mask. A parent other than the tally's head is committed and dropped
   * (`CrispAztecVotes` too), so never guess one.
   * Omitted, the server names the parent from its proven view, which on Aztec lags by the ~1-2 h an epoch takes to be proven,
   * and `CrispAztec.cast` cannot be sent (it needs the guard).
   */
  slotState?: { head: SlotHead | ParentCommitment | undefined; lastSeenPlusOne: SlotState['lastSeenPlusOne']; preset?: SlotState['preset'] }
  /**
   * The newest census (passport rounds) or staging tree (votes rounds), read again: called when the server refuses the staging
   * pass because a member registered since the census it was proved against. Only the pass is proved again; the ballot keeps
   * the census it was made against, which the contract accepts on its own terms. Without it that refusal is reported.
   */
  refreshStagingCensus?: () => Promise<Census>
  /** Called each time staging waits for the server to read a root, for example of a staging key that was bound a moment ago. */
  onStagingWait?: () => void
  onProgress?: ProofOptions['onProgress']
}

/** Everything `cast` takes, in contract terms. */
export type CastArguments = {
  e3Id: bigint
  /**
   * The two base proofs of the ballot, which `cast` verifies in place of L1's fold: each a 115-field verification
   * key and a 410-field `noir-recursive-no-zk` proof, with the public inputs of the encryption proof
   * (`pk_commitment, ct_commitment, k1_commitment`).
   */
  encryptionVk: bigint[]
  encryptionProof: bigint[]
  encryptionPublicInputs: bigint[]
  crispVk: bigint[]
  crispProof: bigint[]
  slot: Address
  ctCommitment: Hex
  encryptedVoteHash: Hex
  parentIndexPlusOne: number
  /** The slot's latest committed input (index + 1) the sender saw; `CrispAztec.cast` reverts unless it is current. Unset without `slotState`. */
  lastSeenPlusOne?: number
  prevCommitment: bigint
  censusRoot: bigint
  expiresAt: bigint
  /** 64-byte `r ‖ s`. */
  signature: Hex
  /** The ciphertext, staged with the server; kept for the caller's own bookkeeping. */
  encryptedVote: Uint8Array
  attestation: InputAttestation
  /** The pass counter that staged the ciphertext. The next pass of the same key starts after it. */
  stagingCounter: number
}

// Public inputs of the crisp ballot proof, in the order the circuit declares them (the first eight are the fold's too).
const PI = { PREV_COMMITMENT: 0, SLOT: 3, CENSUS_ROOT: 4, NUM_OPTIONS: 6, CT_COMMITMENT: 7 } as const

/**
 * Build the arguments of one `cast` call: encrypt, sign, prove the two base circuits (no aggregation: the contract
 * verifies them itself), stage the ciphertext with the server, and check each value the contract will check so a mistake
 * fails here, not in a rejected transaction. The proofs stay on this device: only the ciphertext and its commitment go
 * to the server, and the proofs are arguments of a private function, hidden by the Aztec transaction proof.
 *
 * The circuit preset must be registered first (`setCircuits(await loadCircuits())` from the preset subpath of
 * `@crisp-e3/sdk` that matches the round).
 */
export const buildCast = async (inputs: BuildCastInputs): Promise<CastArguments> => {
  const { serverUrl, program, l1ChainId, e3Id, slot, census, staging, refreshStagingCensus } = inputs
  // The addresses of a voter list may have different votes, and the staging pass of a mask is not for the masked one.
  if (!inputs.ballot && !('secret' in staging) && typeof staging.signer !== 'function' && staging.credits === undefined) {
    throw new Error('A mask in a voter-list round needs the credits of the wallet that signs it (`staging.credits`)')
  }
  const crisp = new CrispSDK(serverUrl)

  const prepareRequest = {
    censusMode: 'merkle',
    slotAddress: slot,
    publicKey: inputs.committeePublicKey,
    merkleLeaves: census.leaves,
    balance: inputs.credits,
    numOptions: inputs.numOptions,
    isMaskVote: !inputs.ballot,
    vote: inputs.ballot?.vote ?? getZeroVote(inputs.numOptions),
  } as const
  // With a slot state the ballot is prepared against its head directly (none: no parent); without one the server names it
  // (`CrispSDK.prepareBallot`). The halves of a parent only mean something together, so they are passed as a pair.
  const parent = inputs.slotState?.head
  // The slot state was judged under one preset's commitments; a ballot built under another would name the wrong parent.
  if (inputs.slotState?.preset !== undefined && inputs.slotState.preset !== registeredPreset()) {
    throw new Error(
      `The slot state was resolved under the ${inputs.slotState.preset} preset, but ${registeredPreset() ?? 'no preset'} is registered: resolve it again`,
    )
  }
  if (parent && !('ciphertext' in parent) && !inputs.ballot) {
    throw new Error("A mask adds to its parent, so it needs the parent's bytes; a parent known only by its commitment serves a vote")
  }
  const prepared = inputs.slotState
    ? await prepareBallot({
        ...prepareRequest,
        ...(!parent
          ? {}
          : 'ciphertext' in parent
            ? { previousCiphertext: parent.ciphertext, previousIndex: parent.index }
            : { previousCommitment: parent.commitment, previousIndex: parent.index }),
      })
    : await crisp.prepareBallot({ ...prepareRequest, e3Id })

  const ballotRequest = { l1ChainId, program, e3Id, slot, ciphertextCommitment: prepared.ctCommitment }
  const digest = ballotDigest(ballotRequest)
  const signature = inputs.ballot ? await inputs.ballot.sign(ballotTypedData(ballotRequest)) : undefined
  const result = await crisp.finishBallotBase(prepared, digest, signature, { onProgress: inputs.onProgress })

  const pi = result.crisp.publicInputs.map((value) => BigInt(value))
  if (pi.length !== 10) throw new Error(`The crisp proof has ${pi.length} public inputs, expected 10`)
  if (result.encryption.publicInputs.length !== 3) {
    throw new Error('The encryption proof has an unexpected number of public inputs')
  }
  // Before anything leaves the device: the key the proof was made under is the one Aztec stored, whatever the server served.
  if (BigInt(result.encryption.publicInputs[0]) !== BigInt(inputs.committeeKeyCommitment)) {
    throw new Error(
      "The ballot is encrypted to a committee key other than the one on Aztec: the key served is not the round's. Nothing was sent to the server",
    )
  }
  if (pi[PI.CENSUS_ROOT] !== census.root)
    throw new Error('The proof was made against a different census root than the one rebuilt from the logs')
  if (pi[PI.CT_COMMITMENT] !== BigInt(prepared.ctCommitment))
    throw new Error('The proof commits to a different ciphertext than the one prepared')

  const encryptedVoteHash = keccak256(bytesToHex(result.encryptedVote))
  const staged = {
    e3Id,
    slot,
    ciphertext: result.encryptedVote,
    ciphertextCommitment: prepared.ctCommitment,
    parentIndexPlusOne: result.parentIndexPlusOne,
  }
  const request = { l1ChainId, program, ...staged }
  const stage = (stagingPass: StagingPass) => stageInput(serverUrl, { ...staged, stagingPass })
  // What the staging pass proves membership of: the round's census, or its staging tree. A refusal for a superseded root replaces it.
  let passCensus = 'secret' in staging ? staging.stagingTree : census
  // A pass refused for its counter is proved again for the same request: ask a wallet for that signature once.
  const signer = 'secret' in staging ? undefined : typeof staging.signer === 'function' ? staging.signer : signedOnce(staging.signer)
  const { attestation, counter: stagingCounter } = await stageWithNextPass({
    counter: staging.counter,
    maxRequests: staging.maxRequests,
    prove: (counter) =>
      'secret' in staging
        ? buildVotesStagingPass({ ...staging, stagingTree: passCensus, counter, request })
        : buildStagingPass({
            ...staging,
            signer: signer!,
            census: passCensus,
            credits: staging.credits ?? inputs.credits,
            request,
            counter,
          }),
    stage,
    refresh: refreshStagingCensus && (async () => void (passCensus = await refreshStagingCensus())),
    onWait: inputs.onStagingWait,
  })

  const id = inputId({
    program,
    e3Id,
    encryptedVoteHash,
    commitment: prepared.ctCommitment,
    slot,
    parentIndexPlusOne: result.parentIndexPlusOne,
  })
  if (attestation.inputId !== id || attestation.encryptedVoteHash !== encryptedVoteHash) {
    throw new Error('The server attested a different input than the one built')
  }
  const digestSigned = availabilityDigest({ l1ChainId, program, e3Id, inputId: id, expiresAt: attestation.expiresAt })
  if (!(await isSignedBy(digestSigned, attestation.signature, inputs.availabilitySigner))) {
    throw new Error('The attestation is not signed by the availability signer')
  }

  return {
    e3Id,
    encryptionVk: toBigints(result.encryption.vkFields),
    encryptionProof: toBigints(result.encryption.proofFields),
    encryptionPublicInputs: toBigints(result.encryption.publicInputs),
    crispVk: toBigints(result.crisp.vkFields),
    crispProof: toBigints(result.crisp.proofFields),
    slot,
    ctCommitment: prepared.ctCommitment,
    encryptedVoteHash,
    parentIndexPlusOne: result.parentIndexPlusOne,
    lastSeenPlusOne: inputs.slotState?.lastSeenPlusOne,
    prevCommitment: pi[PI.PREV_COMMITMENT],
    censusRoot: census.root,
    expiresAt: attestation.expiresAt,
    signature: attestation.signature,
    encryptedVote: result.encryptedVote,
    attestation,
    stagingCounter,
  }
}

/** `signer`, for the one request it signs: later calls return the first signature. */
const signedOnce = (signer: WalletStagingSigner): WalletStagingSigner => {
  let signature: Promise<Hex> | undefined

  return { signTypedData: (typedData) => (signature ??= signer.signTypedData(typedData)) }
}

const toBigints = (fields: string[]): bigint[] => fields.map((field) => BigInt(field))

/** A 64-byte `r ‖ s` signature carries no recovery id, so try both parities. */
const isSignedBy = async (digest: Hex, compact: Hex, signer: Address): Promise<boolean> => {
  if (hexToBytes(compact).length !== 64) throw new Error('The attestation signature must be 64 bytes (r ‖ s)')
  for (const v of ['1b', '1c']) {
    const recovered = await recoverAddress({ hash: digest, signature: `${compact}${v}` })
    if (recovered.toLowerCase() === signer.toLowerCase()) return true
  }
  return false
}

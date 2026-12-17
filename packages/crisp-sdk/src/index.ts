// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

export { setCircuits, getRegisteredCircuits, registeredPreset, requireCircuits, type CircuitBundle, type CircuitPreset } from './circuits'
export * from './token'
export * from './state'
export * from './api'
export {
  MAX_MSG_NON_ZERO_COEFFS,
  MAX_VOTE_OPTIONS,
  MERKLE_TREE_MAX_DEPTH,
  PROOF_STAGES,
  SIGNATURE_MESSAGE,
  SIGNATURE_MESSAGE_HASH,
} from './constants'
export { hashLeaf, generateMerkleProof, generateMerkleTree, getAddressFromSignature, getZeroVote } from './utils'
export {
  encodeVote,
  decodeTally,
  decryptVote,
  prepareBallot,
  prepareCircuitInputs,
  finishBallotProof,
  finishMaskProof,
  finishBallotBaseProofs,
  finishMaskBaseProofs,
  generateBaseProofs,
  getBaseVerificationKeys,
  verifyBaseProofs,
  splitDigest,
  verifyProof,
  getFoldRecursiveVerificationKey,
  generateBFVKeys,
  encryptVote,
  validateVote,
  destroyBBApi,
} from './vote'
export { encodeSolidityProof, decodeInputIdentity } from './envelope'
export { getSubmissionStage } from './submission'
export { blockAtTimestamp, scanLogs } from './logs'
export {
  MAX_COMMITTEE_KEY_CANDIDATES,
  ROUND_STAGES,
  getCommitteePublicKeyCandidates,
  getInputStartBlock,
  getRoundBfvParams,
  getRoundState,
  getSlotStatus,
} from './round'
export { getCommitteePublicKey, isCommitteeKeyAuthentic } from './committeeKey'
export type { ScanLogsParams } from './logs'
export type {
  ChainReadOptions,
  CommitteePublicKeyCandidate,
  RoundBfvParams,
  RoundReadOptions,
  RoundStage,
  RoundState,
  SlotStatus,
} from './round'
export { chainHeadPerSlot, slotHeadIndex } from './headRule'
export { MAX_DA_OBJECT_BYTES, createAvailDaReader, createFallbackDaReader, createHttpDaReader, readVerified } from './da'
export { getSlotEntries, getSlotHead, reproducesCommitment } from './slotHead'
export type { HeadEntry, IsUsable } from './headRule'
export type { AvailDaReaderOptions, DaEntry, DaReader, HttpDaReaderOptions } from './da'
export type { GetSlotHeadParams, SlotEntry } from './slotHead'
export { CrispSDK, SERVER_RPC, type CrispSDKOptions } from './sdk'

export type {
  ChainHead,
  ContractRead,
  ContractReadResult,
  IndexedLog,
  LogQuery,
  OnChainRoundData,
  InputIdentity,
  InputSelectionStatus,
  InputExclusionReason,
  InputSelectionResponse,
  SubmissionStage,
  SubmissionStageInputs,
  SubmissionStatus,
  RoundDetails,
  TokenDetails,
  Vote,
  CensusVariant,
  PrepareBallotInputs,
  PrepareBallotRequest,
  PreparedBallot,
  ProofData,
  BallotBaseProofs,
  BaseProof,
  BaseProofs,
  BaseVerificationKeys,
  FoldVerifierTarget,
  RecursiveFoldArtifacts,
  ProofOptions,
  ProofProgress,
  ProofStage,
  SlotHead,
  TallyResult,
  CurrentRoundResponse,
  E3StateLiteResponse,
  JsonResponse,
  NewRoundRequest,
  BroadcastVoteRequest,
  BroadcastVoteResponse,
  VoteResponseStatus,
  VoteStatusResponse,
  WebResultResponse,
  TokenHolder,
} from './types'
export { CreditMode } from './types'

// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.
pragma solidity >=0.8.27;

import { Ownable, Ownable2Step } from "@openzeppelin/contracts/access/Ownable2Step.sol";
import { IERC165 } from "@openzeppelin/contracts/utils/introspection/IERC165.sol";
import { IE3Program } from "@interfold/contracts/contracts/interfaces/IE3Program.sol";
import { IInterfold } from "@interfold/contracts/contracts/interfaces/IInterfold.sol";
import { ICiphernodeRegistry } from "@interfold/contracts/contracts/interfaces/ICiphernodeRegistry.sol";
import { IOpenVmReceiptVerifier } from "@interfold/contracts/contracts/interfaces/IOpenVmReceiptVerifier.sol";
import { E3 } from "@interfold/contracts/contracts/interfaces/IE3.sol";
import { OpenVmComputeProof } from "@interfold/contracts/contracts/lib/OpenVmComputeProof.sol";
import { IDataAvailabilityVerifier, IE3ProgramDataAvailability } from "@interfold/contracts/contracts/interfaces/IDataAvailabilityVerifier.sol";
import { PoseidonT3 } from "poseidon-solidity/PoseidonT3.sol";
import { CRISPRemoteMessages } from "./CRISPRemoteMessages.sol";

interface IInterfoldProgramRegistry {
  function e3Programs(IE3Program e3Program) external view returns (bool);
}

interface IInterfoldRegistryView {
  function ciphernodeRegistry() external view returns (ICiphernodeRegistry);
}

/// @notice The BFV parameter blob Interfold passes to `validate` as `e3ProgramParams`.
/// @dev Field order must match `CRISPProgram.sol` and `encode_bfv_params` (`crates/fhe-params/src/encoding.rs`).
struct BfvParameters {
  uint256 degree;
  uint256 plaintextModulus;
  uint256[] moduli;
  string error1Variance;
}

/// @notice One leaf of the input tree, as `CRISPProgram.inputLeaf` and the Noir `input_leaf` define it, with the Avail
/// receipt for its ciphertext.
struct InputEntry {
  /// @notice `keccak256` of the serialized ciphertext: the Avail content hash.
  bytes32 ctHash;
  bytes32 commitment;
  address slotAddress;
  uint40 parentIndexPlusOne;
  /// @notice Receipt for `ctHash` accepted by `dataAvailabilityVerifier`. Empty: the entry only supplies its leaf to the
  /// subtree hash (an already-finalized input, or one whose receipt is not ready) and is not finalized.
  bytes availabilityProof;
}

/// @title CRISPRemoteProgram
/// @notice A CRISP E3 program whose ballots are collected on another chain (an L2).
/// @dev Interfold only talks to L1, so this contract is the L1 face of a round that lives on an L2:
///
/// - `validate` configures the round on L1 and hands the same configuration to the L2 ({_sendToRemote});
/// - the committee key is relayed to the L2 once Interfold has published it ({publishCommitteeKey});
/// - when the L2 closes the round it reports the root of the input tree back, and the adapter delivers it to
///   {_acceptInputRoot} after authenticating it through the L2's own bridge;
/// - `verify` checks the OpenVM compute proof against that delivered root, exactly as `CRISPProgram.verify` does
///   against its on-chain tree.
///
/// The tree the L2 builds MUST be byte-identical to `CRISPProgram`'s input tree, because the compute side (OpenVM
/// guest, program server) is shared; see `extensions/README.md`. This contract has no input tree and takes no
/// inputs on L1, so `publishInput` always reverts.
///
/// Availability: every leaf of that tree is a ballot ciphertext the compute side must read, so `verify` refuses a round until
/// every leaf has been finalized on L1 with an Avail receipt ({finalizeInputs}), as `CRISPProgram` does per input. The
/// receipt binds `keccak256(ciphertext)`, the leaf preimage binds that hash to the leaf, and a Poseidon path binds the leaf to
/// the root the L2 delivered. Receipts are poster-agnostic: whoever posted the bytes to Avail, anyone may finalize them.
///
/// Voter admission rules (identity proofs, token census, ...) are the adapter's: they travel in `customParams`.
///
/// An adapter supplies only transport: {_sendToRemote}, {scopeOf}, and an entry point that authenticates the L2's
/// root message and calls {_acceptInputRoot}. Everything else is chain-agnostic.
abstract contract CRISPRemoteProgram is IE3Program, IE3ProgramDataAvailability, IERC165, Ownable2Step {
  /// @notice Per-round state kept on L1.
  struct Round {
    bytes32 paramsHash;
    uint256 numOptions;
    /// @notice The most inputs the L2 contract accepts for this round.
    uint256 inputLimit;
    bool keyRelayed;
    bool rootSubmitted;
    uint256 inputRoot;
    uint256 numInputs;
  }

  /// @notice Encryption scheme ID used for the CRISP program.
  bytes32 public constant ENCRYPTION_SCHEME_ID = keccak256("fhe.rs:BFV");
  /// @notice Minimum time available to vote after a worst-case key setup.
  uint256 public constant MIN_VOTING_DURATION = 1 hours;
  /// @notice Number of leading plaintext coefficients that carry the tally.
  /// @dev Must stay aligned with `CRISPProgram` and `@crisp-e3/sdk` (`MAX_MSG_NON_ZERO_COEFFS`).
  uint256 public constant MAX_MSG_NON_ZERO_COEFFS = 50;
  /// @notice Maximum number of vote options a round may configure (`circuits/lib/src/constants.nr`).
  uint256 public constant MAX_VOTE_OPTIONS = 10;
  /// @notice The most inputs a remote round accepts.
  /// @dev Bounds the L2 input tree (2^16 leaves): each L2 insert recomputes at most 16 Poseidon hashes, which is what
  /// fits a transaction on Aztec. Below `CRISPProgram.MAX_INPUTS_PER_ROUND`, so the BFV noise budget still holds.
  uint256 public constant MAX_INPUTS_PER_ROUND = 65_536;
  /// @notice The most leaves one {finalizeInputs} call takes. A power of two that divides the 256 inputs of a bitmap word, so a
  /// chunk touches one word; 256 hashes already fill a transaction (about 16M gas), so larger chunks are unusable anyway.
  uint256 public constant MAX_FINALIZE_CHUNK = 256;
  /// @notice The BN254 scalar field every tree node lives in.
  uint256 internal constant SNARK_SCALAR_FIELD = 21888242871839275222246405745257275088548364400416034343698204186575808495617;

  /// @notice The Interfold controller. Zero until {bindInterfold}.
  IInterfold public interfold;
  /// @notice Receipt verifier for the OpenVM compute proof.
  IOpenVmReceiptVerifier public immutable openVmVerifier;
  /// @notice The receipt identity `openVmVerifier` accepts.
  bytes32 public immutable imageId;
  /// @notice Receipt verifier for the aggregate ciphertext output, same one `CRISPProgram` uses.
  IDataAvailabilityVerifier public immutable dataAvailabilityVerifier;
  /// @notice Shortest voting window accepted, and the switch for the key-deadline check. Zero disables both timing
  /// checks, which is only for a local network whose rounds last minutes; production deployments set
  /// {MIN_VOTING_DURATION}.
  uint256 public immutable minVotingDuration;
  /// @notice Time the remote chain needs between the end of voting and the input root being deliverable to L1
  /// (closing the round, then finality of that transaction on the remote chain's settlement). `validate` refuses a
  /// round whose Interfold compute window is shorter, because the root could then arrive after the compute deadline
  /// and the round would fail as a requester-paid compute timeout. Zero disables the check.
  uint256 public immutable remoteFinalityWindow;
  /// @notice Time the compute side needs after the input root arrives on L1: the availability server re-ingests, the FHE sum
  /// and OpenVM proof run, the data-availability attestation lands and `publishCiphertextOutput` is mined. `validate`
  /// requires `computeWindow >= remoteFinalityWindow + outputPipelineBudget`, so a round that only just clears finality
  /// is refused instead of ending as a requester-paid compute timeout.
  uint256 public immutable outputPipelineBudget;

  mapping(uint256 e3Id => Round) internal rounds;
  /// @dev Kept out of {Round}, whose ABI (`getRound`) is consumed off chain.
  /// Number of inputs finalized per round: the popcount of `finalizedBitmap`.
  mapping(uint256 e3Id => uint256) internal finalizedCount;
  /// @dev Bit `index % 256` of word `index / 256`: the input at `index` has its receipt verified.
  mapping(uint256 e3Id => mapping(uint256 word => uint256)) internal finalizedBitmap;

  error CallerNotAuthorized();
  error E3AlreadyInitialized();
  error E3NotAssignedToProgram(uint256 e3Id);
  /// @notice The E3 id does not carry the bound Interfold address in its high 160 bits, so it has no remote round id.
  error E3NotOfBoundInterfold(uint256 e3Id);
  error InterfoldAddressZero();
  error InterfoldAlreadyBound();
  error InterfoldNotContract();
  error ProgramNotRegistered();
  error OpenVmVerifierAddressZero();
  error InvalidImageId();
  error InvalidDataAvailabilityVerifier();
  error InvalidMinVotingDuration(uint256 minVotingDuration);
  /// @notice The compute window leaves no budget for the remote chain to finalize the round's input root.
  error ComputeWindowTooShort(uint256 e3Id, uint256 computeWindow, uint256 required);
  /// @notice The input window is empty (`inputWindow[0] >= inputWindow[1]`), so the round could never take an input.
  error EmptyInputWindow(uint256 e3Id, uint256 start, uint256 end);
  /// @notice On Ethereum mainnet a zero `minVotingDuration`, `remoteFinalityWindow` or `outputPipelineBudget` (which switch the
  /// timing checks off) is refused.
  error MainnetRequiresTimingChecks();
  /// @notice The adapter pins a parameter set and `e3ProgramParams` hashes to another one.
  error UnexpectedParamsHash(bytes32 expected, bytes32 actual);
  error VotingStartsBeforeKeyDeadline(uint256 e3Id, uint256 earliestStart, uint256 actualStart);
  error VotingWindowTooShort(uint256 e3Id, uint256 votingStartsAt, uint256 votingEndsAt, uint256 required);
  error KeyNotPublished(uint256 e3Id);
  error CommitteeKeyAlreadyRelayed(uint256 e3Id);
  error InputRootAlreadySubmitted(uint256 e3Id);
  error InputRootNotSubmitted(uint256 e3Id);
  error InvalidInputRoot();
  error InputCountExceedsLimit(uint256 e3Id, uint256 numInputs, uint256 limit);
  error InvalidComputeContext();
  error InvalidRoundId(uint256 roundId);
  error InvalidTallyLength();
  error DataAvailabilityHashMismatch(bytes32 expected, bytes32 actual);
  /// @notice Inputs live on the remote chain; there is nothing to publish on L1.
  error InputsLiveOnRemoteChain();
  /// @notice `missing` inputs of the round have no verified Avail receipt yet, so its tally cannot be accepted.
  error InputAvailabilityPending(uint256 e3Id, uint256 missing);
  /// @notice {finalizeInputs} was called with no entries.
  error EmptyInputChunk();
  /// @notice {finalizeInputs} was called with more than {MAX_FINALIZE_CHUNK} entries.
  error InputChunkTooLarge(uint256 length);
  /// @notice `startIndex` is not a multiple of `chunkSize`, the entries rounded up to a power of two.
  error ChunkMisaligned(uint256 startIndex, uint256 chunkSize);
  /// @notice The entries run past the last input of the round.
  error InputIndexOutOfRange(uint256 e3Id, uint256 endIndex, uint256 numInputs);
  /// @notice A chunk that is not a power of two long must end at the last input, where the tree is zero-padded.
  error PartialChunkNotFinal(uint256 e3Id, uint256 startIndex, uint256 length, uint256 numInputs);
  /// @notice `upperPath` must hold one sibling per tree level above the chunk.
  error WrongPathLength(uint256 expected, uint256 actual);
  /// @notice The entries and path do not hash to the round's input root.
  error InvalidInputPath(uint256 e3Id);

  event InterfoldBound(address indexed interfold);
  /// @notice The round configuration was handed to the remote chain. `content` is what the bridge carries.
  event RoundConfigSent(uint256 indexed e3Id, bytes32 content);
  /// @notice The committee key was handed to the remote chain.
  event CommitteeKeyRelayed(uint256 indexed e3Id, bytes32 committeePublicKey);
  /// @notice The remote chain's input root was authenticated and recorded.
  event InputRootSubmitted(uint256 indexed e3Id, uint256 inputRoot, uint256 numInputs);
  /// @notice The input at `index` was proven available on Avail; `blockNumber` and `leafIndex` locate its bytes.
  event InputPublished(uint256 indexed e3Id, uint256 indexed index, bytes32 ctHash, uint32 blockNumber, uint128 leafIndex);

  /// @param _initialOwner Account that wires this program (bind Interfold, set the remote contract).
  /// @param _openVmVerifier OpenVM receipt verifier.
  /// @param _imageId Receipt identity; refused unless it equals `_openVmVerifier.imageId()`, because `verify` would
  /// otherwise reject every proof.
  /// @param _dataAvailabilityVerifier Verifier for the aggregate ciphertext output.
  /// @param _minVotingDuration 0 or {MIN_VOTING_DURATION}-or-more seconds; see {minVotingDuration}.
  /// @param _remoteFinalityWindow Seconds; see {remoteFinalityWindow}.
  /// @param _outputPipelineBudget Seconds; see {outputPipelineBudget}.
  constructor(
    address _initialOwner,
    IOpenVmReceiptVerifier _openVmVerifier,
    bytes32 _imageId,
    IDataAvailabilityVerifier _dataAvailabilityVerifier,
    uint256 _minVotingDuration,
    uint256 _remoteFinalityWindow,
    uint256 _outputPipelineBudget
  ) Ownable(_initialOwner) {
    if (address(_openVmVerifier) == address(0)) revert OpenVmVerifierAddressZero();
    if (_imageId != _openVmVerifier.imageId()) revert InvalidImageId();
    if (address(_dataAvailabilityVerifier).code.length == 0) revert InvalidDataAvailabilityVerifier();
    if (_minVotingDuration != 0 && _minVotingDuration < MIN_VOTING_DURATION) revert InvalidMinVotingDuration(_minVotingDuration);
    // Zero switches the timing checks off, which is for local networks only.
    if (block.chainid == 1 && (_minVotingDuration == 0 || _remoteFinalityWindow == 0 || _outputPipelineBudget == 0)) {
      revert MainnetRequiresTimingChecks();
    }

    openVmVerifier = _openVmVerifier;
    imageId = _imageId;
    dataAvailabilityVerifier = _dataAvailabilityVerifier;
    minVotingDuration = _minVotingDuration;
    remoteFinalityWindow = _remoteFinalityWindow;
    outputPipelineBudget = _outputPipelineBudget;
  }

  // ---------------------------------------------------------------------------------------------
  // Adapter hooks
  // ---------------------------------------------------------------------------------------------

  /// @notice Decode and validate the adapter's `customParams` and build the round's ROUND message.
  /// @dev Called once from {validate}, after the caller and E3-assignment checks and the timing checks, before the
  /// round is stored. May emit adapter events. The message layout is the adapter's own: {CRISPRemoteMessages.round}
  /// is the Aztec/ZKPassport layout.
  /// @param e3Id Full Interfold E3 id; {validate} has checked that its program is this contract.
  /// @param e3 The provisional E3 record (`requestBlock` is a timestamp, `inputWindow` is set).
  /// @param plaintextModulus BFV `t`, decoded from `e3ProgramParams`.
  /// @param customParams Opaque adapter bytes from `Interfold.request`.
  /// @return message The exact bytes handed to {_sendToRemote}.
  /// @return numOptions Stored in the round; bounds {decodeTally}.
  /// @return inputLimit Stored in the round; the most inputs {_acceptInputRoot} accepts, at most {MAX_INPUTS_PER_ROUND}.
  function _initRound(
    uint256 e3Id,
    E3 memory e3,
    uint256 plaintextModulus,
    bytes calldata customParams
  ) internal virtual returns (bytes memory message, uint256 numOptions, uint256 inputLimit);

  /// @notice Deliver `message` (one of the {CRISPRemoteMessages} layouts) to the remote contract.
  /// @return content The value the bridge carries for this message; reported in events.
  function _sendToRemote(uint256 e3Id, bytes memory message) internal virtual returns (bytes32 content);

  /// @notice The scope string a voter's identity proof is bound to for this round.
  /// @dev Must be unique per program, chain, and round so a proof cannot be replayed into another round.
  function scopeOf(uint256 e3Id) public view virtual returns (string memory);

  /// @notice Refuse a round whose BFV parameters the remote side cannot serve.
  /// @dev Called from {validate} with `keccak256(e3ProgramParams)`, before the round is configured. The default accepts any
  /// set; an adapter whose remote contract is pinned to one preset (verification keys) overrides it.
  function _validateParams(bytes32) internal view virtual {}

  // ---------------------------------------------------------------------------------------------
  // Wiring
  // ---------------------------------------------------------------------------------------------

  /// @notice Bind this program to its permanent Interfold controller.
  /// @dev Interfold must register this program before the owner calls this function.
  function bindInterfold(IInterfold _interfold) external onlyOwner {
    if (address(interfold) != address(0)) revert InterfoldAlreadyBound();
    if (address(_interfold) == address(0)) revert InterfoldAddressZero();
    if (address(_interfold).code.length == 0) revert InterfoldNotContract();
    if (!IInterfoldProgramRegistry(address(_interfold)).e3Programs(IE3Program(address(this)))) revert ProgramNotRegistered();

    interfold = _interfold;
    emit InterfoldBound(address(_interfold));
  }

  // ---------------------------------------------------------------------------------------------
  // Round lifecycle
  // ---------------------------------------------------------------------------------------------

  /// @inheritdoc IE3Program
  /// @dev Sends the round configuration to the remote chain inside the requester's transaction, so the requester
  /// pays the bridge fee and no further L1 action is needed to open the round.
  function validate(
    uint256 e3Id,
    uint256,
    bytes calldata e3ProgramParams,
    bytes calldata,
    bytes calldata customParams
  ) external returns (bytes32) {
    if (msg.sender != address(interfold)) revert CallerNotAuthorized();
    Round storage round = rounds[e3Id];
    if (round.paramsHash != bytes32(0)) revert E3AlreadyInitialized();
    // Interfold stores the provisional E3 before calling `validate`; refuse one assigned to another program.
    E3 memory e3 = interfold.getE3(e3Id);
    if (address(e3.e3Program) != address(this)) revert E3NotAssignedToProgram(e3Id);
    // The remote chain keys a round by its low 96 bits: that is only unambiguous for ids this Interfold issued.
    if (e3Id >> 96 != uint256(uint160(address(interfold)))) revert E3NotOfBoundInterfold(e3Id);

    _validateInputTiming(e3Id, e3);
    _validateParams(keccak256(e3ProgramParams));

    (bytes memory message, uint256 numOptions, uint256 inputLimit) = _initRound(
      e3Id,
      e3,
      abi.decode(e3ProgramParams, (BfvParameters)).plaintextModulus,
      customParams
    );

    round.paramsHash = keccak256(e3ProgramParams);
    round.numOptions = numOptions;
    round.inputLimit = inputLimit;

    bytes32 content = _sendToRemote(e3Id, message);
    emit RoundConfigSent(e3Id, content);

    return ENCRYPTION_SCHEME_ID;
  }

  /// @notice Relay the committee public key to the remote chain once Interfold has published it.
  /// @dev Permissionless: the key is read from Interfold, so the caller cannot influence it. Only while the E3 is in
  /// `KeyPublished`, because the key is useless to the remote chain after the output stage.
  function publishCommitteeKey(uint256 e3Id) external {
    Round storage round = rounds[e3Id];
    if (round.paramsHash == bytes32(0)) revert E3NotAssignedToProgram(e3Id);
    if (round.keyRelayed) revert CommitteeKeyAlreadyRelayed(e3Id);
    if (interfold.getE3Stage(e3Id) != IInterfold.E3Stage.KeyPublished) revert KeyNotPublished(e3Id);

    bytes32 committeePublicKey = interfold.getE3(e3Id).committeePublicKey;
    round.keyRelayed = true;
    _sendToRemote(e3Id, CRISPRemoteMessages.committeeKey(remoteRoundId(e3Id), committeePublicKey));

    emit CommitteeKeyRelayed(e3Id, committeePublicKey);
  }

  /// @notice Record the input root the remote chain reported for a round.
  /// @dev Adapter entry points call this only after the bridge has authenticated that the remote contract sent
  /// exactly `CRISPRemoteMessages.inputRoot(e3Id, root, numInputs)`.
  function _acceptInputRoot(uint256 e3Id, uint256 root, uint256 numInputs) internal {
    Round storage round = rounds[e3Id];
    if (round.paramsHash == bytes32(0)) revert E3NotAssignedToProgram(e3Id);
    if (round.rootSubmitted) revert InputRootAlreadySubmitted(e3Id);
    if (root == 0) revert InvalidInputRoot();
    if (numInputs > round.inputLimit) revert InputCountExceedsLimit(e3Id, numInputs, round.inputLimit);
    // A root arriving after the round left `KeyPublished` is useless and would only mask a failed round.
    if (interfold.getE3Stage(e3Id) != IInterfold.E3Stage.KeyPublished) revert KeyNotPublished(e3Id);

    round.rootSubmitted = true;
    round.inputRoot = root;
    round.numInputs = numInputs;

    emit InputRootSubmitted(e3Id, root, numInputs);
  }

  /// @inheritdoc IE3Program
  /// @dev Inputs are collected on the remote chain.
  function publishInput(uint256, bytes memory) external pure {
    revert InputsLiveOnRemoteChain();
  }

  /// @notice Finalize inputs `startIndex ..` of a round: prove their ciphertexts are on Avail and that they are the leaves of
  /// the input tree the L2 delivered.
  /// @dev Permissionless and idempotent per input, so a front-run or a replay cannot block or double count anything. The
  /// entries must be a whole aligned subtree of `chunkSize = nextPowerOfTwo(entries.length)` leaves (`startIndex` a multiple
  /// of it); a length that is not a power of two is only accepted at the end of the tree, where the missing leaves are zero.
  /// An already-finalized input skips the receipt check and the event but its entry is still needed for the subtree hash; an
  /// entry with an empty `availabilityProof` is used the same way and is not finalized. Any subset of an aligned range is
  /// therefore one transaction. `upperPath` lists the siblings from the subtree root to the tree root (leaf-side first). A
  /// call that finalizes nothing new returns without checking the path.
  /// @param e3Id The round.
  /// @param startIndex Index of `entries[0]` in the input tree.
  /// @param entries Leaf preimages and receipts, in index order.
  /// @param upperPath `depth(numInputs) - log2(chunkSize)` siblings, with `depth(n) = max(ceil(log2 n), 1)` as the L2 builds it.
  function finalizeInputs(uint256 e3Id, uint256 startIndex, InputEntry[] calldata entries, uint256[] calldata upperPath) external {
    Round storage round = rounds[e3Id];
    uint256 chunkLevels = _checkChunk(e3Id, round, startIndex, entries.length, upperPath.length);

    (uint256[] memory nodes, uint256 newlyFinalized) = _finalizeEntries(e3Id, startIndex, entries, 1 << chunkLevels);
    if (newlyFinalized == 0) return;

    // The bitmap written above is reverted with the call when the path is wrong, so the root check can come last.
    if (_rootOf(nodes, startIndex >> chunkLevels, upperPath) != round.inputRoot) revert InvalidInputPath(e3Id);
    finalizedCount[e3Id] += newlyFinalized;
  }

  /// @dev Validates the shape of a chunk and returns `log2(chunkSize)`.
  function _checkChunk(
    uint256 e3Id,
    Round storage round,
    uint256 startIndex,
    uint256 length,
    uint256 pathLength
  ) internal view returns (uint256 chunkLevels) {
    if (!round.rootSubmitted) revert InputRootNotSubmitted(e3Id);
    if (interfold.getE3Stage(e3Id) != IInterfold.E3Stage.KeyPublished) revert KeyNotPublished(e3Id);
    if (length == 0) revert EmptyInputChunk();
    if (length > MAX_FINALIZE_CHUNK) revert InputChunkTooLarge(length);
    uint256 numInputs = round.numInputs;
    if (startIndex + length > numInputs) revert InputIndexOutOfRange(e3Id, startIndex + length, numInputs);

    chunkLevels = _ceilLog2(length);
    uint256 chunkSize = 1 << chunkLevels;
    if (startIndex % chunkSize != 0) revert ChunkMisaligned(startIndex, chunkSize);
    if (length != chunkSize && startIndex + length != numInputs) revert PartialChunkNotFinal(e3Id, startIndex, length, numInputs);
    uint256 expectedPath = _treeDepth(numInputs) - chunkLevels;
    if (pathLength != expectedPath) revert WrongPathLength(expectedPath, pathLength);
  }

  /// @dev Computes every entry's leaf (zero-padded to `chunkSize`) and finalizes the ones with a receipt that are not yet
  /// finalized. An aligned chunk of at most {MAX_FINALIZE_CHUNK} lies within one bitmap word.
  function _finalizeEntries(
    uint256 e3Id,
    uint256 startIndex,
    InputEntry[] calldata entries,
    uint256 chunkSize
  ) internal returns (uint256[] memory nodes, uint256 newlyFinalized) {
    nodes = new uint256[](chunkSize);
    uint256 wordIndex = startIndex >> 8;
    uint256 word = finalizedBitmap[e3Id][wordIndex];
    uint256 wordBefore = word;
    for (uint256 i = 0; i < entries.length; i++) {
      InputEntry calldata entry = entries[i];
      nodes[i] = inputLeaf(entry.ctHash, entry.commitment, entry.slotAddress, entry.parentIndexPlusOne);
      if (entry.availabilityProof.length == 0) continue;

      uint256 index = startIndex + i;
      uint256 bit = 1 << (index & 0xff);
      if (word & bit != 0) continue;

      IDataAvailabilityVerifier.DataReference memory receipt = dataAvailabilityVerifier.verifyDataAvailability(
        entry.ctHash,
        entry.availabilityProof
      );
      if (receipt.contentHash != entry.ctHash) revert DataAvailabilityHashMismatch(entry.ctHash, receipt.contentHash);
      word |= bit;
      newlyFinalized++;
      emit InputPublished(e3Id, index, entry.ctHash, receipt.blockNumber, receipt.leafIndex);
    }
    if (word != wordBefore) finalizedBitmap[e3Id][wordIndex] = word;
  }

  /// @dev Hashes the `nodes` (a power-of-two number of leaves, consumed in place) to their subtree root, then up
  /// `upperPath` from the subtree at `position` of its level.
  function _rootOf(uint256[] memory nodes, uint256 position, uint256[] calldata upperPath) internal pure returns (uint256 node) {
    for (uint256 width = nodes.length; width > 1; width >>= 1) {
      for (uint256 i = 0; i < width; i += 2) nodes[i >> 1] = PoseidonT3.hash([nodes[i], nodes[i + 1]]);
    }
    node = nodes[0];
    for (uint256 level = 0; level < upperPath.length; level++) {
      node = (position >> level) & 1 == 0 ? PoseidonT3.hash([node, upperPath[level]]) : PoseidonT3.hash([upperPath[level], node]);
    }
  }

  /// @inheritdoc IE3Program
  /// @dev Reverts {InputAvailabilityPending} until every input of the round is finalized.
  function verify(
    uint256 e3Id,
    bytes32 ciphertextOutputHash,
    bytes32 ciphertextCommitment,
    bytes memory proof
  ) external view override returns (bool) {
    Round storage round = rounds[e3Id];
    if (!round.rootSubmitted) revert InputRootNotSubmitted(e3Id);
    _requireInputsAvailable(e3Id, round.numInputs);

    E3 memory e3 = interfold.getE3(e3Id);
    bytes32 paramsHash = round.paramsHash;
    bytes32 root = bytes32(round.inputRoot);
    OpenVmComputeProof.Proof memory computeProof = OpenVmComputeProof.decode(proof);
    if (computeProof.paramsHash != paramsHash || computeProof.inputRoot != root) revert InvalidComputeContext();

    bytes memory journal = OpenVmComputeProof.journal(
      bytes32(block.chainid),
      bytes32(uint256(uint160(address(interfold)))),
      bytes32(e3Id),
      e3.encryptionSchemeId,
      e3.committeePublicKey,
      ciphertextOutputHash,
      ciphertextCommitment,
      paramsHash,
      root
    );

    openVmVerifier.verify(computeProof.seal, imageId, sha256(journal));
    return true;
  }

  /// @notice Verify availability of an aggregate ciphertext for Interfold.
  /// @dev Interfold independently checks the returned content hash before recording it.
  function verifyDataAvailability(
    bytes32 expectedContentHash,
    bytes calldata proof
  ) external view returns (IDataAvailabilityVerifier.DataReference memory receipt) {
    receipt = dataAvailabilityVerifier.verifyDataAvailability(expectedContentHash, proof);
    if (receipt.contentHash != expectedContentHash) revert DataAvailabilityHashMismatch(expectedContentHash, receipt.contentHash);
  }

  // ---------------------------------------------------------------------------------------------
  // Views
  // ---------------------------------------------------------------------------------------------

  /// @notice The id the remote chain knows a round by: the low 96 bits of the E3 id.
  /// @dev Interfold issues `e3Id = uint160(interfold) << 96 | sequence`, which does not fit a field element. A remote
  /// contract serves one program, which serves one Interfold, so the sequence alone is unambiguous.
  function remoteRoundId(uint256 e3Id) public pure returns (uint256) {
    return uint256(uint96(e3Id));
  }

  /// @notice The inverse of {remoteRoundId} for the bound Interfold: `uint160(interfold) << 96 | roundId`.
  function e3IdOf(uint256 roundId) public view returns (uint256) {
    if (roundId >> 96 != 0) revert InvalidRoundId(roundId);
    return (uint256(uint160(address(interfold))) << 96) | roundId;
  }

  /// @notice `uint256(sha256(bytes(scopeOf(e3Id)))) >> 8`: the scope string as a BN254 field element.
  function scopeHashOf(uint256 e3Id) public view returns (uint256) {
    return uint256(sha256(bytes(scopeOf(e3Id)))) >> 8;
  }

  /// @notice Inputs of a round still without a verified Avail receipt. Meaningful once the input root is submitted; zero
  /// before, when the round has no inputs on L1 yet.
  function pendingInputCount(uint256 e3Id) external view returns (uint256) {
    return rounds[e3Id].numInputs - finalizedCount[e3Id];
  }

  /// @notice Whether the input at `index` has a verified Avail receipt.
  function isInputFinalized(uint256 e3Id, uint256 index) external view returns (bool) {
    return finalizedBitmap[e3Id][index >> 8] & (1 << (index & 0xff)) != 0;
  }

  /// @notice Word `wordIndex` of the finalized-input bitmap: bit `i` is input `wordIndex * 256 + i`. Lets a finalizer see 256
  /// inputs in one call.
  function finalizedBitmapWord(uint256 e3Id, uint256 wordIndex) external view returns (uint256) {
    return finalizedBitmap[e3Id][wordIndex];
  }

  /// @notice The leaf the L2 inserts for an input: `sha256(ctHash ‖ commitment ‖ slot ‖ parentIndexPlusOne) mod p`.
  /// @dev Identical to `CRISPProgram.inputLeaf` and the Noir `input_leaf`.
  function inputLeaf(bytes32 ctHash, bytes32 commitment, address slotAddress, uint40 parentIndexPlusOne) public pure returns (uint256) {
    return uint256(sha256(abi.encodePacked(ctHash, commitment, slotAddress, parentIndexPlusOne))) % SNARK_SCALAR_FIELD;
  }

  /// @notice The L1 record of a round. All zero for an unknown E3.
  function getRound(uint256 e3Id) external view returns (Round memory) {
    return rounds[e3Id];
  }

  /// @notice Params hash of an E3: `keccak256(e3ProgramParams)`.
  function getParamsHash(uint256 e3Id) external view returns (bytes32) {
    return rounds[e3Id].paramsHash;
  }

  /// @notice Earliest voting start under the current committee timeouts.
  /// @dev The E3 request snapshots these settings. Add time for the transaction to be mined when picking a fixed start.
  function earliestVotingStart() external view returns (uint256) {
    return block.timestamp + _committeeReservation(interfold.getTimeoutConfig());
  }

  /// @notice Decode the tally from the plaintext output.
  /// @dev Coefficient `o` is the total weight on option `o`, as one little-endian uint64.
  function decodeTally(uint256 e3Id) public view returns (uint256[] memory votes) {
    bytes memory output = interfold.getE3(e3Id).plaintextOutput;
    uint256 numOptions = rounds[e3Id].numOptions;

    // A round that was never configured has nothing to decode.
    if (numOptions == 0) return new uint256[](0);

    if (output.length % 8 != 0 || output.length < MAX_MSG_NON_ZERO_COEFFS * 8) revert InvalidTallyLength();

    votes = new uint256[](numOptions);
    for (uint256 o = 0; o < numOptions; o++) {
      for (uint256 j = 0; j < 8; j++) votes[o] |= uint256(uint8(output[o * 8 + j])) << (j * 8);
    }
  }

  /// @inheritdoc IERC165
  /// @dev Interfold probes these interfaces before it registers a program.
  function supportsInterface(bytes4 interfaceId) external pure returns (bool) {
    return
      interfaceId == type(IE3Program).interfaceId ||
      interfaceId == type(IE3ProgramDataAvailability).interfaceId ||
      interfaceId == type(IERC165).interfaceId;
  }

  // ---------------------------------------------------------------------------------------------
  // Internals
  // ---------------------------------------------------------------------------------------------

  function _requireInputsAvailable(uint256 e3Id, uint256 numInputs) internal view {
    uint256 missing = numInputs - finalizedCount[e3Id];
    if (missing != 0) revert InputAvailabilityPending(e3Id, missing);
  }

  /// @dev `ceil(log2 n)`, for `n >= 1`.
  function _ceilLog2(uint256 n) internal pure returns (uint256 levels) {
    while ((1 << levels) < n) levels++;
  }

  /// @dev Depth of the L2 input tree: `max(ceil(log2 n), 1)`.
  function _treeDepth(uint256 n) internal pure returns (uint256) {
    uint256 levels = _ceilLog2(n);
    return levels == 0 ? 1 : levels;
  }

  /// @notice The worst-case time from an E3 request to its published committee key.
  function _committeeReservation(IInterfold.E3TimeoutConfig memory timeouts) internal view returns (uint256) {
    ICiphernodeRegistry registry = IInterfoldRegistryView(address(interfold)).ciphernodeRegistry();
    return registry.randomnessRequestTimeout() + registry.sortitionSubmissionWindow() + timeouts.dkgWindow;
  }

  /// @notice Refuse a round that starts before the worst-case key deadline, leaves less than {minVotingDuration} to vote,
  /// or leaves the remote chain less than {remoteFinalityWindow} to deliver the input root.
  /// @dev Same rules as `CRISPProgram`, with the remote finality tail in place of its availability-finalization tail:
  /// ballots are accepted by the remote chain until `inputWindow[1]`, and the root can only be submitted on L1 after
  /// the remote chain has closed the round and settled. Interfold derives `computeDeadline` from `inputWindow[1]`, so
  /// the compute window is the whole budget for that.
  function _validateInputTiming(uint256 e3Id, E3 memory e3) internal view {
    // Interfold accepts an equal window; the L2 contract asserts `input_start < input_end`, so such a round is dead.
    if (e3.inputWindow[0] >= e3.inputWindow[1]) revert EmptyInputWindow(e3Id, e3.inputWindow[0], e3.inputWindow[1]);

    IInterfold.E3TimeoutConfig memory timeouts = interfold.getE3TimeoutConfig(e3Id);
    uint256 requiredComputeWindow = remoteFinalityWindow + outputPipelineBudget;
    if (timeouts.computeWindow < requiredComputeWindow) {
      revert ComputeWindowTooShort(e3Id, timeouts.computeWindow, requiredComputeWindow);
    }
    if (minVotingDuration == 0) return;

    uint256 latestKeyAt = e3.requestBlock + _committeeReservation(timeouts);
    uint256 votingStartsAt = e3.inputWindow[0];
    if (votingStartsAt < latestKeyAt) revert VotingStartsBeforeKeyDeadline(e3Id, latestKeyAt, votingStartsAt);
    if (e3.inputWindow[1] < votingStartsAt + minVotingDuration) {
      revert VotingWindowTooShort(e3Id, votingStartsAt, e3.inputWindow[1], minVotingDuration);
    }
  }
}

// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.
pragma solidity >=0.8.27;

import { Strings } from "@openzeppelin/contracts/utils/Strings.sol";
import { IOpenVmReceiptVerifier } from "@interfold/contracts/contracts/interfaces/IOpenVmReceiptVerifier.sol";
import { IDataAvailabilityVerifier } from "@interfold/contracts/contracts/interfaces/IDataAvailabilityVerifier.sol";
import { E3 } from "@interfold/contracts/contracts/interfaces/IE3.sol";
import { CRISPRemoteMessages } from "@crisp-e3/extension-core/contracts/CRISPRemoteMessages.sol";
import { AvailConfig } from "@crisp-e3/extension-core/contracts/CRISPRemoteProgram.sol";
import { CRISPAztecTransport } from "./CRISPAztecTransport.sol";
import { AztecBridgeConfig } from "./interfaces/IAztecMessageBridge.sol";

/// @title CRISPAztecGatedProgram
/// @notice CRISP E3 program whose rounds name the Aztec contracts that decide who may vote, and whose ballots are cast on Aztec
/// (`crisp_aztec_gated`). A voter passes every gate of a round to register.
/// @dev Gates are not checked here: this program cannot tell a gate that lets each person in once from one that lets anybody in, or
/// one that lets nobody in. Whoever shows a round to voters has to know its gates.
contract CRISPAztecGatedProgram is CRISPAztecTransport {
  /// @notice The most gates a round names (`MAX_GATES` of `crisp_aztec_lib`).
  uint256 public constant MAX_GATES = 4;

  /// @notice A gate of a round.
  /// @param contractAddress The gate's Aztec address.
  /// @param selector The selector of its check function.
  /// @param config The setting that function gets: a field element, whose meaning is the gate's.
  /// @param data What `config` stands for, in the gate's own encoding, for clients. Nothing checks that the two agree, so a client
  /// recomputes `config` from it.
  struct Gate {
    bytes32 contractAddress;
    uint32 selector;
    bytes32 config;
    bytes data;
  }

  /// @notice `keccak256(e3ProgramParams)` of the one BFV parameter set the L2 contract's verification keys serve.
  bytes32 public immutable expectedParamsHash;
  /// @notice The most census slots (registrations) a round takes: `(t - 1) / credits`, at most {MAX_INPUTS_PER_ROUND}.
  /// @dev Zero for an unknown E3. It keeps every option total below the plaintext modulus `t`, as in {CRISPAztecProgram}.
  mapping(uint256 e3Id => uint256) public censusLimitOf;

  error InvalidNumOptions();
  /// @notice A round with `credits == 0` has zero-weight census leaves and counts nothing.
  error InvalidCredits();
  error CreditsExceedPlaintextModulus(uint256 credits, uint256 plaintextModulus);
  error InvalidGateCount(uint256 count);
  /// @notice The gate's address is zero, or its address or config is not a field element.
  error InvalidGate(uint256 index);
  error InvalidExpectedParamsHash();

  /// @notice Who may join a round.
  event RoundGates(uint256 indexed e3Id, Gate[] gates);

  /// @param _expectedParamsHash See {expectedParamsHash}; non-zero.
  /// @dev Remaining parameters: see {CRISPAztecTransport}.
  constructor(
    address _initialOwner,
    IOpenVmReceiptVerifier _openVmVerifier,
    bytes32 _imageId,
    IDataAvailabilityVerifier _dataAvailabilityVerifier,
    uint256 _minVotingDuration,
    uint256 _remoteFinalityWindow,
    uint256 _outputPipelineBudget,
    AvailConfig memory _avail,
    AztecBridgeConfig memory _aztec,
    bytes32 _expectedParamsHash
  )
    CRISPAztecTransport(
      _initialOwner,
      _openVmVerifier,
      _imageId,
      _dataAvailabilityVerifier,
      _minVotingDuration,
      _remoteFinalityWindow,
      _outputPipelineBudget,
      _avail,
      _aztec
    )
  {
    if (_expectedParamsHash == bytes32(0)) revert InvalidExpectedParamsHash();
    expectedParamsHash = _expectedParamsHash;
  }

  /// @notice Scope string of a round, for proofs a voter makes elsewhere (ZKPassport's scope):
  /// `crisp-aztec-gated:<chainId>:<lowercase program address>:<e3Id>`.
  function scopeOf(uint256 e3Id) public view override returns (string memory) {
    return
      string.concat(
        "crisp-aztec-gated:",
        Strings.toString(block.chainid),
        ":",
        Strings.toHexString(address(this)),
        ":",
        Strings.toString(e3Id)
      );
  }

  /// @notice Decode `customParams` (`abi.encode(uint256 numOptions, uint256 credits, Gate[] gates)`) and build the ROUND message.
  function _initRound(
    uint256 e3Id,
    E3 memory e3,
    uint256 plaintextModulus,
    bytes calldata customParams
  ) internal override returns (bytes memory message, uint256 numOptions, uint256 inputLimit) {
    uint256 credits;
    Gate[] memory gates;
    (numOptions, credits, gates) = abi.decode(customParams, (uint256, uint256, Gate[]));
    if (numOptions < 2 || numOptions > MAX_VOTE_OPTIONS) revert InvalidNumOptions();
    if (credits == 0) revert InvalidCredits();
    if (credits >= plaintextModulus) revert CreditsExceedPlaintextModulus(credits, plaintextModulus);

    uint256 censusLimit = (plaintextModulus - 1) / credits;
    censusLimitOf[e3Id] = censusLimit < MAX_INPUTS_PER_ROUND ? censusLimit : MAX_INPUTS_PER_ROUND;
    emit RoundGates(e3Id, gates);

    message = bytes.concat(_roundWords(e3Id, e3, numOptions, credits), abi.encode(_gateWords(gates)));
    inputLimit = MAX_INPUTS_PER_ROUND;
  }

  /// @dev ROUND: `abi.encode(1, roundId, numOptions, credits, inputStart, inputEnd, censusLimit, scopeHash)`, followed by the address,
  /// selector and config of each of the {MAX_GATES} gates ({_gateWords}); the Noir contract and the SDK mirror it.
  function _roundWords(uint256 e3Id, E3 memory e3, uint256 numOptions, uint256 credits) internal view returns (bytes memory) {
    return
      abi.encode(
        CRISPRemoteMessages.KIND_ROUND,
        remoteRoundId(e3Id),
        numOptions,
        credits,
        e3.inputWindow[0],
        e3.inputWindow[1],
        censusLimitOf[e3Id],
        scopeHashOf(e3Id)
      );
  }

  /// @dev The gates as the ROUND message has them, zeros for the unused ones.
  function _gateWords(Gate[] memory gates) internal pure returns (bytes32[3 * MAX_GATES] memory words) {
    if (gates.length == 0 || gates.length > MAX_GATES) revert InvalidGateCount(gates.length);
    for (uint256 i = 0; i < gates.length; i++) {
      Gate memory gate = gates[i];
      if (gate.contractAddress == 0 || uint256(gate.contractAddress) >= FIELD_MODULUS || uint256(gate.config) >= FIELD_MODULUS) {
        revert InvalidGate(i);
      }
      words[3 * i] = gate.contractAddress;
      words[3 * i + 1] = bytes32(uint256(gate.selector));
      words[3 * i + 2] = gate.config;
    }
  }

  /// @dev Only the one parameter set the L2 contract's verification keys were built for.
  function _validateParams(bytes32 paramsHash) internal view override {
    if (paramsHash != expectedParamsHash) revert UnexpectedParamsHash(expectedParamsHash, paramsHash);
  }
}

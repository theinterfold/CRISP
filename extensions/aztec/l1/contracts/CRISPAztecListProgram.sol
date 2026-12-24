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

/// @title CRISPAztecListProgram
/// @notice CRISP E3 program for a fixed voter list, one vote per address, whose ballots are cast on Aztec (`crisp_aztec_list`).
/// @dev The requester gives the Merkle root of the list and the ROUND message carries it to Aztec, so no operator posts it.
/// The leaves are `Poseidon(address, 1)` in a zk-kit LeanIMT; the program cannot tell what a root contains, so the addresses
/// have to be published by whoever requests the round.
contract CRISPAztecListProgram is CRISPAztecTransport {
  /// @notice `keccak256(e3ProgramParams)` of the one BFV parameter set the L2 contract's verification keys serve.
  bytes32 public immutable expectedParamsHash;
  /// @notice The root of a round's voter list; zero for an unknown E3.
  mapping(uint256 e3Id => uint256) public censusRootOf;

  error InvalidNumOptions();
  /// @notice Zero, or not a field element.
  error InvalidCensusRoot(uint256 censusRoot);
  error InvalidExpectedParamsHash();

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

  /// @notice Informational scope: `crisp-aztec-list:<chainId>:<lowercase program address>:<e3Id>`.
  function scopeOf(uint256 e3Id) public view override returns (string memory) {
    return
      string.concat(
        "crisp-aztec-list:",
        Strings.toString(block.chainid),
        ":",
        Strings.toHexString(address(this)),
        ":",
        Strings.toString(e3Id)
      );
  }

  /// @notice Decode `customParams` (`abi.encode(uint256 numOptions, uint256 censusRoot)`) and build the ROUND message.
  /// @dev The list's size is unknown here, so the inputs are what is bounded: at most `t - 1` of them, one credit each, keep
  /// every option total below the plaintext modulus `t`. Updates and masks use up the same limit.
  function _initRound(
    uint256 e3Id,
    E3 memory e3,
    uint256 plaintextModulus,
    bytes calldata customParams
  ) internal override returns (bytes memory message, uint256 numOptions, uint256 inputLimit) {
    uint256 censusRoot;
    (numOptions, censusRoot) = abi.decode(customParams, (uint256, uint256));
    if (numOptions < 2 || numOptions > MAX_VOTE_OPTIONS) revert InvalidNumOptions();
    if (censusRoot == 0 || censusRoot >= FIELD_MODULUS) revert InvalidCensusRoot(censusRoot);

    censusRootOf[e3Id] = censusRoot;
    inputLimit = plaintextModulus - 1 < MAX_INPUTS_PER_ROUND ? plaintextModulus - 1 : MAX_INPUTS_PER_ROUND;
    // ROUND: `abi.encode(1, roundId, numOptions, inputStart, inputEnd, inputLimit, censusRoot)`; the Noir contract and the SDK
    // mirror it.
    message = abi.encode(
      CRISPRemoteMessages.KIND_ROUND,
      remoteRoundId(e3Id),
      numOptions,
      e3.inputWindow[0],
      e3.inputWindow[1],
      inputLimit,
      censusRoot
    );
  }

  /// @dev Only the one parameter set the L2 contract's verification keys were built for.
  function _validateParams(bytes32 paramsHash) internal view override {
    if (paramsHash != expectedParamsHash) revert UnexpectedParamsHash(expectedParamsHash, paramsHash);
  }
}

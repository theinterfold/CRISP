// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.
pragma solidity >=0.8.27;

import { Strings } from "@openzeppelin/contracts/utils/Strings.sol";
import { IOpenVmReceiptVerifier } from "@interfold/contracts/contracts/interfaces/IOpenVmReceiptVerifier.sol";
import { IDataAvailabilityVerifier } from "@interfold/contracts/contracts/interfaces/IDataAvailabilityVerifier.sol";
import { IAvailBridgeVectorx, IVectorxCommitments } from "@crisp-e3/extension-core/contracts/CRISPRemoteProgram.sol";
import { CRISPAztecTransport } from "./CRISPAztecTransport.sol";
import { CRISPRemoteMessages } from "@crisp-e3/extension-core/contracts/CRISPRemoteMessages.sol";
import { E3 } from "@interfold/contracts/contracts/interfaces/IE3.sol";
import { IAztecInbox, IAztecOutbox } from "./interfaces/IAztecMessageBridge.sol";

/// @title CRISPAztecProgram
/// @notice CRISP E3 program whose ballots are cast on Aztec (see `extensions/aztec/contracts`).
/// @dev The ZKPassport round rules; the Aztec bridge is {CRISPAztecTransport}, round logic {CRISPRemoteProgram}.
contract CRISPAztecProgram is CRISPAztecTransport {
  /// @notice Largest accepted `minAge`: the ZKPassport `Query::age_min` the L2 contract applies asserts `min < 100`.
  uint256 public constant MAX_MIN_AGE = 99;
  /// @notice The most countries a nationality rule lists: ZKPassport commits a list into 600 bytes (200 alpha-3 codes).
  uint256 public constant MAX_COUNTRIES = 200;

  /// @notice Whether rounds may accept ZKPassport mock documents, which anyone can mint: `allowMockDocuments = true` in a
  /// request is refused unless this is set. Testnets only; the constructor refuses it on Ethereum mainnet.
  bool public immutable allowMockDocuments;
  /// @notice `keccak256(e3ProgramParams)` of the one BFV parameter set the L2 contract serves (it pins one pair of
  /// verification keys), so `validate` refuses any other set instead of letting a creator pay for a round that can never
  /// take a ballot.
  bytes32 public immutable expectedParamsHash;
  /// @notice The most census slots (registrations) a round takes: `(t - 1) / credits`, at most {MAX_INPUTS_PER_ROUND}.
  /// @dev Zero for an unknown E3. Every option total is a sum over at most one selected input per slot, so this keeps it
  /// below the plaintext modulus `t`. The inputs themselves (votes, updates, masks) are bounded only by the tree.
  mapping(uint256 e3Id => uint256) public censusLimitOf;

  /// @notice The decoded `customParams`.
  struct CustomParams {
    uint256 numOptions;
    uint256 credits;
    uint256 minAge;
    bool allowMockDocuments;
    uint8 nationalityMode;
    string[] countries;
    uint256 nationalityCommitment;
  }

  error InvalidNumOptions();
  error InvalidMinAge(uint256 minAge);
  error InvalidNationalityMode(uint256 mode);
  /// @notice A country list that is empty or too long for the mode, or holds an entry that is not three letters `A-Z`.
  error InvalidCountries();
  /// @notice Zero or not a field element with a nationality rule, or non-zero without one.
  error InvalidNationalityCommitment(uint256 commitment);
  error CreditsExceedPlaintextModulus(uint256 credits, uint256 plaintextModulus);
  /// @notice A round with `credits == 0` has zero-weight census leaves and counts nothing.
  error InvalidCredits();
  /// @notice The request asks for mock documents and this deployment does not allow them.
  error MockDocumentsNotAllowed();
  /// @notice Mock documents on Ethereum mainnet.
  error MockDocumentsOnMainnet();
  error InvalidExpectedParamsHash();

  /// @notice Who may join a round: the decoded rules, for apps that recompute the nationality commitment and build the
  /// ZKPassport request (`nationalityCommitment` is zero iff `nationalityMode` is 0).
  event RoundRules(
    uint256 indexed e3Id,
    uint256 minAge,
    bool allowMockDocuments,
    uint8 nationalityMode,
    string[] countries,
    uint256 nationalityCommitment
  );

  /// @param _inbox Aztec Inbox of the target rollup.
  /// @param _outbox Aztec Outbox of the target rollup.
  /// @param _rollupVersion Rollup version; refused unless both bridge contracts report it.
  /// @param _allowMockDocuments See {allowMockDocuments}; must be false on Ethereum mainnet.
  /// @param _expectedParamsHash See {expectedParamsHash}; non-zero.
  /// @dev Remaining parameters: see {CRISPRemoteProgram}.
  constructor(
    address _initialOwner,
    IOpenVmReceiptVerifier _openVmVerifier,
    bytes32 _imageId,
    IDataAvailabilityVerifier _dataAvailabilityVerifier,
    uint256 _minVotingDuration,
    uint256 _remoteFinalityWindow,
    uint256 _outputPipelineBudget,
    IOpenVmReceiptVerifier _availReceiptVerifier,
    bytes32 _availImageId,
    IAvailBridgeVectorx _availBridge,
    IVectorxCommitments _vectorx,
    IAztecInbox _inbox,
    IAztecOutbox _outbox,
    uint256 _rollupVersion,
    bool _allowMockDocuments,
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
      _availReceiptVerifier,
      _availImageId,
      _availBridge,
      _vectorx,
      _inbox,
      _outbox,
      _rollupVersion
    )
  {
    if (_allowMockDocuments && block.chainid == 1) revert MockDocumentsOnMainnet();
    if (_expectedParamsHash == bytes32(0)) revert InvalidExpectedParamsHash();

    allowMockDocuments = _allowMockDocuments;
    expectedParamsHash = _expectedParamsHash;
  }

  /// @notice Scope string a ZKPassport proof is bound to: `crisp-aztec:<chainId>:<lowercase program address>:<e3Id>`.
  function scopeOf(uint256 e3Id) public view override returns (string memory) {
    return
      string.concat("crisp-aztec:", Strings.toString(block.chainid), ":", Strings.toHexString(address(this)), ":", Strings.toString(e3Id));
  }

  /// @notice Decode and validate `customParams` and build the 12-word ZKPassport ROUND message.
  /// @dev The census limit follows `CRISPProgram._initCredits` for constant credits (`(t - 1) / credits` keeps every option
  /// total below the plaintext modulus `t`), capped at {MAX_INPUTS_PER_ROUND}; see {censusLimitOf}.
  function _initRound(
    uint256 e3Id,
    E3 memory e3,
    uint256 plaintextModulus,
    bytes calldata customParams
  ) internal override returns (bytes memory message, uint256 numOptions, uint256 inputLimit) {
    CustomParams memory params = _decodeCustomParams(customParams);
    CRISPRemoteMessages.RoundConfig memory config = _roundConfig(e3Id, e3, params, plaintextModulus);
    censusLimitOf[e3Id] = config.censusLimit;

    emit RoundRules(e3Id, params.minAge, params.allowMockDocuments, params.nationalityMode, params.countries, params.nationalityCommitment);

    return (CRISPRemoteMessages.round(config), config.numOptions, MAX_INPUTS_PER_ROUND);
  }

  /// @notice Decode and validate `customParams`.
  /// @dev `abi.encode(uint256 numOptions, uint256 credits, uint256 minAge, bool allowMockDocuments, uint8 nationalityMode,
  /// string[] countries, uint256 nationalityCommitment)`.
  ///
  /// - mode 0: no list and no commitment; mode 1 or 2: 1..{MAX_COUNTRIES} alpha-3 codes, three letters `A-Z` each.
  /// - the nationality commitment is NOT checked against the countries: with a rule the L2 checks ZKPassport's commitment of
  ///   the list, which L1 cannot recompute, so L1 only checks that one is given. A creator can therefore announce one list
  ///   in `RoundRules` and commit to another (a different valid list is registrable under those other rules), so every
  ///   client must recompute `nationalityCommitment(mode, countries)` from `RoundRules` and refuse a mismatch.
  function _decodeCustomParams(bytes calldata customParams) internal view returns (CustomParams memory params) {
    (
      params.numOptions,
      params.credits,
      params.minAge,
      params.allowMockDocuments,
      params.nationalityMode,
      params.countries,
      params.nationalityCommitment
    ) = abi.decode(customParams, (uint256, uint256, uint256, bool, uint8, string[], uint256));

    // Mock documents cost nothing to mint: a deployment that does not allow them refuses the request instead
    // of leaving an E3 whose round the L2 would refuse to open.
    if (params.allowMockDocuments && !allowMockDocuments) revert MockDocumentsNotAllowed();
    // Zero credits make every census leaf weightless, so the round could count nothing.
    if (params.credits == 0) revert InvalidCredits();

    // The circuit asserts `num_options <= MAX_OPTIONS`; a larger round would accept no ballot at all.
    if (params.numOptions < 2 || params.numOptions > MAX_VOTE_OPTIONS) revert InvalidNumOptions();
    if (params.minAge > MAX_MIN_AGE) revert InvalidMinAge(params.minAge);

    uint256 mode = params.nationalityMode;
    if (mode > 2) revert InvalidNationalityMode(mode);
    uint256 count = params.countries.length;
    if (mode == 0 ? count != 0 : (count == 0 || count > MAX_COUNTRIES)) revert InvalidCountries();
    for (uint256 i = 0; i < count; i++) {
      bytes memory code = bytes(params.countries[i]);
      if (code.length != 3) revert InvalidCountries();
      for (uint256 j = 0; j < 3; j++) {
        if (code[j] < "A" || code[j] > "Z") revert InvalidCountries();
      }
    }

    uint256 commitment = params.nationalityCommitment;
    if (mode != 0 ? (commitment == 0 || commitment >= FIELD_MODULUS) : commitment != 0) revert InvalidNationalityCommitment(commitment);
  }

  /// @notice Build the ROUND config from validated parameters.
  function _roundConfig(
    uint256 e3Id,
    E3 memory e3,
    CustomParams memory params,
    uint256 plaintextModulus
  ) internal view returns (CRISPRemoteMessages.RoundConfig memory config) {
    uint256 credits = params.credits;
    // One ballot of `t` credits or more wraps an option total on its own.
    if (credits >= plaintextModulus) revert CreditsExceedPlaintextModulus(credits, plaintextModulus);

    uint256 limit = (plaintextModulus - 1) / credits;

    config = CRISPRemoteMessages.RoundConfig({
      roundId: remoteRoundId(e3Id),
      numOptions: params.numOptions,
      credits: credits,
      inputStart: e3.inputWindow[0],
      inputEnd: e3.inputWindow[1],
      censusLimit: limit < MAX_INPUTS_PER_ROUND ? limit : MAX_INPUTS_PER_ROUND,
      scopeHash: scopeHashOf(e3Id),
      minAge: params.minAge,
      allowMockDocuments: params.allowMockDocuments,
      nationalityMode: params.nationalityMode,
      nationalityCommitment: params.nationalityCommitment
    });
  }

  /// @dev Only the one parameter set the L2 contract's verification keys were built for.
  function _validateParams(bytes32 paramsHash) internal view override {
    if (paramsHash != expectedParamsHash) revert UnexpectedParamsHash(expectedParamsHash, paramsHash);
  }
}

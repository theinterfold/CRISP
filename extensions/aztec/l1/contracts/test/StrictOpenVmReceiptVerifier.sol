// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.
pragma solidity 0.8.28;

import { IOpenVmReceiptVerifier } from "@interfold/contracts/contracts/interfaces/IOpenVmReceiptVerifier.sol";

/// @notice Stands in for the receipt verifier of the availability guest: accepts a receipt only for the image id, journal
/// digest and seal the test has "proved". Unlike `MockOpenVmReceiptVerifier` it also binds the image id and the seal, so a
/// test sees that `verify` passes B's own identity and exactly the seal of the cover.
contract StrictOpenVmReceiptVerifier is IOpenVmReceiptVerifier {
  bytes32 public immutable imageId;
  bytes32 public expectedImageId;
  bytes32 public expectedJournalDigest;
  bytes32 public expectedSealHash;

  error UnexpectedImageId(bytes32 actual, bytes32 expected);
  error UnexpectedJournalDigest(bytes32 actual, bytes32 expected);
  error UnexpectedSeal(bytes32 actualHash, bytes32 expectedHash);

  constructor(bytes32 _imageId) {
    imageId = _imageId;
    expectedImageId = _imageId;
  }

  /// @param _imageId The identity a "proof" was made for; differs from `imageId` to model a receipt of another image.
  function setExpected(bytes32 _imageId, bytes32 journalDigest, bytes32 sealHash) external {
    expectedImageId = _imageId;
    expectedJournalDigest = journalDigest;
    expectedSealHash = sealHash;
  }

  function verify(bytes calldata seal, bytes32 _imageId, bytes32 journalDigest) external view override {
    if (_imageId != expectedImageId) revert UnexpectedImageId(_imageId, expectedImageId);
    if (journalDigest != expectedJournalDigest) revert UnexpectedJournalDigest(journalDigest, expectedJournalDigest);
    bytes32 sealHash = keccak256(seal);
    if (sealHash != expectedSealHash) revert UnexpectedSeal(sealHash, expectedSealHash);
  }
}

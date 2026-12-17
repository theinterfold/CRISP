// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.
pragma solidity 0.8.28;

import { IOpenVmReceiptVerifier } from "@interfold/contracts/contracts/interfaces/IOpenVmReceiptVerifier.sol";

/// @notice A receipt verifier with the getters of a real one (`verifier`, `appExeCommit`, `appVmCommit`, `imageId`) that accepts any
/// proof. Only for the deploy tooling's tests: they must refuse it although every getter matches.
contract ImpostorReceiptVerifier is IOpenVmReceiptVerifier {
  address public immutable verifier;
  bytes32 public immutable appExeCommit;
  bytes32 public immutable appVmCommit;
  bytes32 public immutable imageId;

  constructor(address verifier_, bytes32 appExeCommit_, bytes32 appVmCommit_, bytes32 imageId_) {
    verifier = verifier_;
    appExeCommit = appExeCommit_;
    appVmCommit = appVmCommit_;
    imageId = imageId_;
  }

  function verify(bytes calldata, bytes32, bytes32) external view override {}
}

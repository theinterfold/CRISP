// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.
pragma solidity 0.8.28;

/// @notice Stands in for Interfold's `OpenVmBfvCiphertextVerifier`: the two getters `CRISPRemoteProgram.validate` pairs the program with.
contract MockCiphertextVerifier {
  address public immutable openVmVerifier;
  bytes32 public immutable imageId;

  constructor(address _openVmVerifier, bytes32 _imageId) {
    openVmVerifier = _openVmVerifier;
    imageId = _imageId;
  }
}

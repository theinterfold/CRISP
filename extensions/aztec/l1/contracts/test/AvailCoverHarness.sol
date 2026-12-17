// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.
pragma solidity 0.8.28;

import { AvailCover } from "@crisp-e3/extension-core/contracts/AvailCover.sol";

/// @notice Exposes the internal functions of `AvailCover` to the tests.
contract AvailCoverHarness {
  function tail(bytes memory proof) external pure returns (bytes memory) {
    return AvailCover.tail(proof);
  }

  /// @notice The bytes of the tail's last word beyond its length, as a number: zero when the padding is clean.
  function tailPadding(bytes memory proof) external pure returns (uint256 padding) {
    bytes memory out = AvailCover.tail(proof);
    uint256 rest = out.length % 32;
    if (rest == 0) return 0;
    assembly ("memory-safe") {
      let last := mload(add(add(out, 0x20), sub(mload(out), rest)))
      padding := and(last, sub(shl(shl(3, sub(32, rest)), 1), 1))
    }
  }

  function decode(bytes memory proof) external pure returns (bytes memory seal, AvailCover.Range[] memory ranges) {
    return AvailCover.decode(proof);
  }

  function journal(
    uint256 chainId,
    address program,
    uint256 e3Id,
    uint256 numInputs,
    uint256 inputRoot,
    bytes32 rangesDigest,
    uint256 rangeCount
  ) external pure returns (bytes memory) {
    return AvailCover.journal(chainId, program, e3Id, numInputs, inputRoot, rangesDigest, rangeCount);
  }
}

// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.
pragma solidity 0.8.28;

/// @notice Stands in for Avail's VectorX: the data-root commitments a test sets, zero for any other range hash.
contract MockVectorx {
  mapping(bytes32 rangeHash => bytes32) public dataRootCommitments;
  uint32 public latestBlock;

  function setCommitment(bytes32 rangeHash, bytes32 commitment) external {
    dataRootCommitments[rangeHash] = commitment;
  }

  function setLatestBlock(uint32 block_) external {
    latestBlock = block_;
  }
}

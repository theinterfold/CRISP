// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.
pragma solidity 0.8.28;

/// @notice Stands in for the Avail bridge: only the VectorX pointer the program pins, which a test can move.
contract MockAvailBridge {
  address public vectorx;

  constructor(address _vectorx) {
    vectorx = _vectorx;
  }

  function setVectorx(address _vectorx) external {
    vectorx = _vectorx;
  }
}

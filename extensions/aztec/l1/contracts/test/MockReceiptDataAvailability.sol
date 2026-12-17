// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.
pragma solidity >=0.8.27;

import { IDataAvailabilityVerifier } from "@interfold/contracts/contracts/interfaces/IDataAvailabilityVerifier.sol";

/// @notice Returns the receipt its proof encodes, whatever hash was expected, so a test can make the verifier report any
/// content hash, block and leaf index. A proof that is not an encoded receipt reverts, like a bad Avail proof.
contract MockReceiptDataAvailability is IDataAvailabilityVerifier {
  function verifyDataAvailability(bytes32, bytes calldata proof) external pure returns (DataReference memory receipt) {
    receipt = abi.decode(proof, (DataReference));
  }
}

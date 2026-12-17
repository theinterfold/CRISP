// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.
pragma solidity >=0.8.27;

/// @title AvailCover
/// @notice The availability-cover part of a compute proof, and the journal of the availability guest that proves it.
/// @dev A compute proof is the ABI tuple `(bytes sealA, bytes32 paramsHash, bytes32 inputRoot)` that
/// `OpenVmComputeProof.decode` reads, followed by `abi.encode(bytes sealB, Range[] ranges)`. Interfold's verifier decodes
/// only the leading tuple and ignores what follows, which is what lets the cover travel in the same `bytes`.
library AvailCover {
  /// @notice One Avail data-root range the cover relies on: VectorX's `dataRootCommitments(rangeHash) == commitment`.
  struct Range {
    bytes32 rangeHash;
    bytes32 commitment;
  }

  /// @notice First word of the availability journal; keeps it apart from the compute guest's, whose first word is a chain id.
  bytes32 internal constant DOMAIN = keccak256("CRISP_AVAIL_COVER_V1");
  /// @notice The most ranges one cover may name.
  uint256 internal constant MAX_RANGES = 1024;

  /// @notice The leading tuple is not the canonical `abi.encode` of `(bytes, bytes32, bytes32)`, or is cut short.
  error NonCanonicalProof();
  /// @notice The proof ends after the compute tuple.
  error CoverMissing();

  /// @notice The bytes that follow the leading tuple of `proof`.
  /// @dev Requires the canonical encoding of the leading tuple (the `bytes` field at offset 0x60), so the tail starts at
  /// a position that depends on the seal length alone. No `mcopy`: the package compiles for the Paris EVM, so the copy is a
  /// word loop and the padding of the last partial word is cleared.
  function tail(bytes memory proof) internal pure returns (bytes memory out) {
    if (proof.length < 0x80) revert NonCanonicalProof();
    uint256 offset;
    uint256 sealLength;
    assembly ("memory-safe") {
      offset := mload(add(proof, 0x20))
      sealLength := mload(add(proof, 0x80))
    }
    if (offset != 0x60) revert NonCanonicalProof();
    // Bounded first so the rounding below cannot overflow.
    if (sealLength > proof.length) revert NonCanonicalProof();
    // 0x60 head + 0x20 length word + padded seal.
    uint256 start = 0x80 + ((sealLength + 31) / 32) * 32;
    if (proof.length < start) revert NonCanonicalProof();
    uint256 n = proof.length - start;
    if (n == 0) revert CoverMissing();
    out = new bytes(n);
    assembly ("memory-safe") {
      let src := add(add(proof, 0x20), start)
      let dst := add(out, 0x20)
      let full := and(n, not(31))
      for {
        let i := 0
      } lt(i, full) {
        i := add(i, 0x20)
      } {
        mstore(add(dst, i), mload(add(src, i)))
      }
      let rest := sub(n, full)
      if rest {
        // Keep the `rest` leading bytes of the last word, clear the others.
        let keep := not(sub(shl(shl(3, sub(32, rest)), 1), 1))
        mstore(add(dst, full), and(mload(add(src, full)), keep))
      }
    }
  }

  /// @notice The availability seal and ranges of `proof`.
  function decode(bytes memory proof) internal pure returns (bytes memory seal, Range[] memory ranges) {
    (seal, ranges) = abi.decode(tail(proof), (bytes, Range[]));
  }

  /// @notice The nine words whose SHA-256 digest the availability guest reveals.
  function journal(
    uint256 chainId,
    address program,
    uint256 e3Id,
    uint256 numInputs,
    uint256 inputRoot,
    bytes32 rangesDigest,
    uint256 rangeCount
  ) internal pure returns (bytes memory) {
    return abi.encode(DOMAIN, chainId, uint256(uint160(program)), e3Id, numInputs, inputRoot, rangesDigest, rangeCount, uint256(0));
  }
}

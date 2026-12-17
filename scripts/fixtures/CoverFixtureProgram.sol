// SPDX-License-Identifier: LGPL-3.0-only
pragma solidity 0.8.28;

/// Test fixture: the getters of CRISPRemoteProgram the server reads for an availability cover.
contract CoverFixtureProgram {
    struct Round {
        bytes32 paramsHash;
        uint256 numOptions;
        uint256 inputLimit;
        bool keyRelayed;
        bool rootSubmitted;
        uint256 inputRoot;
        uint256 numInputs;
    }
    mapping(uint256 => Round) private rounds;
    address public availReceiptVerifier;
    bytes32 public availImageId;
    address public vectorx;

    constructor(address v, bytes32 id, address x) {
        availReceiptVerifier = v;
        availImageId = id;
        vectorx = x;
    }

    function setRound(uint256 e3, uint256 root, uint256 n) external {
        rounds[e3].rootSubmitted = true;
        rounds[e3].inputRoot = root;
        rounds[e3].numInputs = n;
    }

    function getRound(uint256 e3) external view returns (Round memory) {
        return rounds[e3];
    }
}

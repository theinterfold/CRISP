// SPDX-License-Identifier: LGPL-3.0-only
pragma solidity 0.8.28;

import {Merkle} from "../src/lib/Merkle.sol";

interface Vm {
    function writeFile(string calldata path, string calldata data) external;
}

// Generates `crates/avail-cover/tests/data/forge-merkle.json`: bridge proofs for synthetic Avail
// blocks, built and checked with the bridge's own `Merkle` library
// (`availproject/contracts@9e95b326b710634a4b9b12a34d5a8f44e2d5b64b`, `src/lib/Merkle.sol`, sha256
// 629c959b59db96da12d109f52d16ead50bf77524315f5974fcd89bbacac78aa6). Every proof below is verified
// with `Merkle.verify` (blob tree, keccak) and `Merkle.verifySha2` (data-root tree) before it is
// written.
//
// Run in a Foundry project with `src/lib/Merkle.sol` and this file in `test/`:
//   forge test --match-test testGenerate -vv
contract GenerateVectors {
    Vm private constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    uint256 private constant DATA_ROOT_DEPTH = 11;
    // Entries live in storage and are joined once: memory is never freed in the EVM, so growing one
    // buffer per entry would cost quadratic gas.
    string[] private entries;

    function verify(bytes32[] calldata proof, bytes32 root, uint256 index, bytes32 leaf) external pure returns (bool) {
        return Merkle.verify(proof, root, index, leaf);
    }

    function verifySha2(bytes32[] calldata proof, bytes32 root, uint256 index, bytes32 leaf)
        external
        view
        returns (bool)
    {
        return Merkle.verifySha2(proof, root, index, leaf);
    }

    // The root of the tree over `leaves` padded with zero leaves to `2^depth`, and the sibling path
    // of every leaf, bottom up.
    function tree(bytes32[] memory leaves, uint256 depth, bool sha)
        internal
        pure
        returns (bytes32 root, bytes32[][] memory paths)
    {
        uint256 width = 1 << depth;
        bytes32[] memory level = new bytes32[](width);
        for (uint256 i; i < leaves.length; i++) {
            level[i] = leaves[i];
        }
        paths = new bytes32[][](leaves.length);
        for (uint256 i; i < leaves.length; i++) {
            paths[i] = new bytes32[](depth);
        }
        for (uint256 d; d < depth; d++) {
            for (uint256 i; i < leaves.length; i++) {
                paths[i][d] = level[(i >> d) ^ 1];
            }
            bytes32[] memory next = new bytes32[](level.length / 2);
            for (uint256 i; i < next.length; i++) {
                next[i] = sha
                    ? sha256(abi.encodePacked(level[2 * i], level[2 * i + 1]))
                    : keccak256(abi.encodePacked(level[2 * i], level[2 * i + 1]));
            }
            level = next;
        }
        root = level[0];
    }

    function hexs(bytes32 value) internal pure returns (string memory) {
        bytes memory alphabet = "0123456789abcdef";
        bytes memory str = new bytes(66);
        str[0] = "0";
        str[1] = "x";
        for (uint256 i; i < 32; i++) {
            str[2 + 2 * i] = alphabet[uint8(value[i]) >> 4];
            str[3 + 2 * i] = alphabet[uint8(value[i]) & 0x0f];
        }
        return string(str);
    }

    function list(bytes32[] memory items) internal pure returns (string memory s) {
        s = "[";
        for (uint256 i; i < items.length; i++) {
            s = string.concat(s, i == 0 ? "" : ",", '"', hexs(items[i]), '"');
        }
        s = string.concat(s, "]");
    }

    function emit_(
        string memory name,
        bytes32 leaf,
        bytes32 blobRoot,
        bytes32 bridgeRoot,
        uint256 leafIndex,
        bytes32[] memory leafProof,
        bytes32 dataRoot,
        uint256 dataRootIndex,
        bytes32[] memory dataRootProof,
        bytes32 commitment
    ) internal {
        // The bridge's own library accepts every proof written here.
        require(this.verify(leafProof, blobRoot, leafIndex, keccak256(abi.encode(leaf))), "blob proof");
        require(keccak256(abi.encode(blobRoot, bridgeRoot)) == dataRoot, "data root");
        require(this.verifySha2(dataRootProof, commitment, dataRootIndex, dataRoot), "data root proof");
        entries.push(
            string.concat(
                '    {"name":"',
                name,
                '","leaf":"',
                hexs(leaf),
                '","blobRoot":"',
                hexs(blobRoot),
                '","bridgeRoot":"',
                hexs(bridgeRoot),
                '","leafIndex":',
                vm_uint(leafIndex),
                ',"leafProof":',
                list(leafProof)
            )
        );
        entries[entries.length - 1] = string.concat(
            entries[entries.length - 1],
            ',"dataRoot":"',
            hexs(dataRoot),
            '","dataRootIndex":',
            vm_uint(dataRootIndex),
            ',"dataRootProof":',
            list(dataRootProof),
            ',"dataRootCommitment":"',
            hexs(commitment),
            '"}'
        );
    }

    function vm_uint(uint256 value) internal pure returns (string memory) {
        if (value == 0) return "0";
        uint256 digits;
        for (uint256 t = value; t != 0; t /= 10) digits++;
        bytes memory b = new bytes(digits);
        while (value != 0) {
            b[--digits] = bytes1(uint8(48 + (value % 10)));
            value /= 10;
        }
        return string(b);
    }

    function depthFor(uint256 count) internal pure returns (uint256 depth) {
        while ((1 << depth) < count) depth++;
    }

    function testGenerate() public {
        uint8[8] memory blobCounts = [1, 2, 3, 4, 5, 7, 8, 9];
        uint8[3] memory blockCounts = [1, 3, 8];
        for (uint256 a; a < blobCounts.length; a++) {
            for (uint256 b; b < blockCounts.length; b++) {
                uint256 k = blobCounts[a];
                uint256 m = blockCounts[b];
                // m blocks of k blobs each.
                bytes32[][] memory leaves = new bytes32[][](m);
                bytes32[] memory blobRoots = new bytes32[](m);
                bytes32[] memory bridgeRoots = new bytes32[](m);
                bytes32[] memory dataRoots = new bytes32[](m);
                bytes32[][][] memory leafPaths = new bytes32[][][](m);
                for (uint256 block_; block_ < m; block_++) {
                    leaves[block_] = new bytes32[](k);
                    bytes32[] memory blobLeaves = new bytes32[](k);
                    for (uint256 j; j < k; j++) {
                        leaves[block_][j] = keccak256(abi.encode("ciphertext", k, m, block_, j));
                        blobLeaves[j] = keccak256(abi.encode(leaves[block_][j]));
                    }
                    (blobRoots[block_], leafPaths[block_]) = tree(blobLeaves, depthFor(k), false);
                    bridgeRoots[block_] = block_ % 2 == 1 ? keccak256(abi.encode("bridge", block_)) : bytes32(0);
                    dataRoots[block_] = keccak256(abi.encode(blobRoots[block_], bridgeRoots[block_]));
                }
                (bytes32 commitment, bytes32[][] memory dataPaths) = tree(dataRoots, DATA_ROOT_DEPTH, true);
                uint256[3] memory picks = [uint256(0), k / 2, k - 1];
                for (uint256 block_ = 0; block_ < m; block_ += (m > 1 ? m - 1 : 1)) {
                    for (uint256 p; p < picks.length; p++) {
                        if (p > 0 && picks[p] == picks[p - 1]) continue;
                        uint256 j = picks[p];
                        emit_(
                            string.concat("k", vm_uint(k), "-m", vm_uint(m), "-block", vm_uint(block_), "-blob", vm_uint(j)),
                            leaves[block_][j],
                            blobRoots[block_],
                            bridgeRoots[block_],
                            j,
                            leafPaths[block_][j],
                            dataRoots[block_],
                            block_,
                            dataPaths[block_],
                            commitment
                        );
                    }
                }
            }
        }
        string memory joined;
        for (uint256 i; i < entries.length; i++) {
            joined = string.concat(joined, i == 0 ? "" : ",\n", entries[i]);
        }
        vm.writeFile("forge-merkle.json", string.concat("[\n", joined, "\n]\n"));
    }
}

Real responses of https://bridge-api.avail.so/v1/proof/<chain>?block_hash=<hash>&index=<extrinsic>, fetched 2026-12-17.
`leaf` is the ctHash (the Avail content hash), `rangeHash` and `dataRootCommitment` are what VectorX held for the range.

mainnet-block3864038-ext1.json, mainnet-block3864263-ext2.json
  Avail mainnet -> Ethereum, one blob per block (empty leafProof), dataRootIndex 101 / 326, 11 data-root siblings.
  rangeHash 0xbde18fe2...6cf3 = keccak256(abi.encode(uint32 3863936, uint32 3864320)); dataRootCommitment 0x5909f3ac...807b equals
  VectorX 0x02993cdC...298d dataRootCommitments(rangeHash), read on mainnet.

turing-block4285804-ext{1,2}.json
  Avail Turing -> Sepolia, two blobs in the block (leafProof of one sibling, leafIndex 0 and 1), dataRootCommitment 0x6772e7ee...be90.
  Captured by the soundness review of the design.

turing-block4282072-ext{1,2,3}.json, turing-block4282267-ext{1,2,3}.json
  Avail Turing -> Sepolia, three blobs per block (leafIndex 0, 1, 2; leafProof of two siblings: the blob tree is padded to four
  leaves), dataRootCommitment 0x2a37b344...fd0e. Each equals the Sepolia VectorX 0xe542dB21...8F96 dataRootCommitments(rangeHash) and
  is accepted by the Sepolia bridge 0x967F7DdC...1389 verifyBlobLeaf (eth_call).

No mainnet capture with three or more blobs in one block exists yet.

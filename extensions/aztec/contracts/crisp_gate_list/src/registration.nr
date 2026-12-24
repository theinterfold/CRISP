//! What a listed wallet signs, and the capsule that carries it.

use aztec::protocol::{address::AztecAddress, traits::{Deserialize, Serialize, ToField}};
use crisp_aztec_lib::hashing::{bytes_to_field, eip712_digest, put, word};
use keccak256::keccak256;

/// `keccak256("EIP712Domain(string name,string version,uint256 chainId)")`
global DOMAIN_TYPEHASH: [u8; 32] = [
    0xc2, 0xf8, 0x78, 0x71, 0x76, 0xb8, 0xac, 0x6b, 0xf7, 0x21, 0x5b, 0x4a, 0xdc, 0xc1, 0xe0, 0x69,
    0xbf, 0x4a, 0xb8, 0x2d, 0x9a, 0xb1, 0xdf, 0x05, 0xa5, 0x7a, 0x91, 0xd4, 0x25, 0x93, 0x5b, 0x6e,
];

/// `keccak256("CRISP voter list")`
global DOMAIN_NAME: [u8; 32] = [
    0x21, 0x07, 0xf1, 0x11, 0xb1, 0x2a, 0xf6, 0xfe, 0xb2, 0xe7, 0x08, 0x32, 0xe7, 0x1f, 0x0f, 0x71,
    0x16, 0xc7, 0x66, 0x83, 0x57, 0x2d, 0x26, 0x95, 0x1f, 0xce, 0x9f, 0x22, 0x7e, 0x3e, 0x96, 0xf1,
];

/// `keccak256("1")`
global DOMAIN_VERSION: [u8; 32] = [
    0xc8, 0x9e, 0xfd, 0xaa, 0x54, 0xc0, 0xf2, 0x0c, 0x7a, 0xdf, 0x61, 0x28, 0x82, 0xdf, 0x09, 0x50,
    0xf5, 0xa9, 0x51, 0x63, 0x7e, 0x03, 0x07, 0xcd, 0xcb, 0x4c, 0x67, 0x2f, 0x29, 0x8b, 0x8b, 0xc6,
];

/// `keccak256("RegisterVoter(bytes32 votingContract,uint256 roundId,address votingKey,bytes32 account)")`
global REGISTER_VOTER_TYPEHASH: [u8; 32] = [
    0x16, 0x0c, 0xdd, 0x77, 0xd2, 0x24, 0x45, 0x27, 0xaa, 0xb8, 0xdd, 0xe0, 0x9a, 0x81, 0x51, 0x9f,
    0x70, 0x71, 0xef, 0x8c, 0x9c, 0x83, 0xd0, 0x70, 0xd7, 0x91, 0xfe, 0xa4, 0xec, 0x9f, 0x6c, 0x28,
];

/// The voter's proof of being on the list: the Merkle path of its address and the signature of `registration_digest`. Bytes32
/// values are two 128-bit halves.
#[derive(Deserialize, Serialize)]
pub struct Witness {
    pub depth: u32,
    pub path: [bool; 20],
    pub siblings: [Field; 20],
    pub public_key_x: [Field; 2],
    pub public_key_y: [Field; 2],
    pub signature_r: [Field; 2],
    pub signature_s: [Field; 2],
}

/// The EIP-712 digest a listed wallet signs: this voting key and this Aztec account may register for it in this round. Without
/// the account, whoever saw the signature could spend it.
pub fn registration_digest(
    chain_id: Field,
    voting_contract: AztecAddress,
    round_id: Field,
    voting_key: Field,
    account: AztecAddress,
) -> [u8; 32] {
    let mut domain = [0; 128];
    domain = put(domain, 0, DOMAIN_TYPEHASH);
    domain = put(domain, 32, DOMAIN_NAME);
    domain = put(domain, 64, DOMAIN_VERSION);
    domain = put(domain, 96, word(chain_id));

    let mut encoded = [0; 160];
    encoded = put(encoded, 0, REGISTER_VOTER_TYPEHASH);
    encoded = put(encoded, 32, word(voting_contract.to_field()));
    encoded = put(encoded, 64, word(round_id));
    encoded = put(encoded, 96, word(voting_key));
    encoded = put(encoded, 128, word(account.to_field()));

    eip712_digest(keccak256(domain, 128), keccak256(encoded, 160))
}

/// The Ethereum address of an uncompressed public key, `keccak256(x || y)[12..]`, as a field.
pub fn address_of(public_key_x: [u8; 32], public_key_y: [u8; 32]) -> Field {
    let mut key = [0; 64];
    key = put(key, 0, public_key_x);
    key = put(key, 32, public_key_y);
    let hash = keccak256(key, 64);
    let mut address = [0; 20];
    for i in 0..20 {
        address[i] = hash[i + 12];
    }
    bytes_to_field(address)
}

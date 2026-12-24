use aztec::protocol::{address::EthAddress, traits::{Deserialize, Packable, Serialize}};
use crisp_aztec_lib::gate::{Gate, MAX_GATES};

/// Deployment-wide settings, fixed at construction. Bytes32 values are stored as two 128-bit halves.
#[derive(Deserialize, Eq, Packable, Serialize)]
pub struct Config {
    /// `CRISPAztecGatedProgram` on L1: the sender of L1 -> L2 messages and the recipient of the ROOT message.
    pub l1_program: EthAddress,
    /// The Interfold whose E3s this contract serves: the high 160 bits of every full `e3Id`.
    pub interfold: EthAddress,
    /// EIP-712 domain separator of the ballot signature (verifyingContract = the L1 program).
    pub ballot_domain: [Field; 2],
    /// EIP-712 domain separator of the availability attestation.
    pub availability_domain: [Field; 2],
    /// secp256k1 public key (x, y) of the availability signer.
    pub signer_x: [Field; 2],
    pub signer_y: [Field; 2],
    /// Poseidon2 hashes of the verification keys of the two base circuits a ballot is proven with
    /// (`user_data_encryption`, crisp), for the BFV preset of this deployment.
    pub encryption_vk_hash: Field,
    pub crisp_vk_hash: Field,
}

/// Round parameters delivered by the ROUND message.
#[derive(Deserialize, Eq, Packable, Serialize)]
pub struct RoundConfig {
    pub num_options: Field,
    pub credits: Field,
    pub input_start: u64,
    pub input_end: u64,
    /// The most census slots (registrations) the round takes. Inputs (votes, updates, masks) are bounded by the tree.
    pub census_limit: u32,
    /// Identifies this round of this program among all others, for proofs a voter makes elsewhere (the ZKPassport scope).
    pub scope_hash: Field,
    /// Who may register: every gate with a non-zero address has to accept the voter.
    pub gates: [Gate; MAX_GATES],
}

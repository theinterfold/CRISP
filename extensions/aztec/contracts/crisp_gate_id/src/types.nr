use aztec::protocol::{address::AztecAddress, traits::{Deserialize, Packable, Serialize}};
use poseidon::poseidon2::Poseidon2;

/// Deployment-wide settings, fixed at construction.
#[derive(Deserialize, Eq, Packable, Serialize)]
pub struct Service {
    /// ZKPassport domain hash, circuit-manifest version, proof validity period and registry.
    pub domain: Field,
    pub version: Field,
    pub validity_period: u64,
    pub registry: AztecAddress,
    /// Whether a round may accept ZKPassport mock documents (anyone can mint those). Testnets only.
    pub allow_mock_documents: bool,
}

/// What a round asks of a document. The gate's `config` is `Rules::hash`.
#[derive(Deserialize, Eq, Serialize)]
pub struct Rules {
    pub min_age: u8,
    pub allow_mock_documents: bool,
    /// `NATIONALITY_*`. With a rule the proof must show it against `nationality_commitment`; without one that is 0.
    pub nationality_mode: u8,
    pub nationality_commitment: Field,
}

impl Rules {
    pub fn hash(self) -> Field {
        Poseidon2::hash(
            [
                self.min_age as Field,
                self.allow_mock_documents as Field,
                self.nationality_mode as Field,
                self.nationality_commitment,
            ],
            4,
        )
    }
}

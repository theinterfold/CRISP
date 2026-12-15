// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

//! The ZKPassport proof a registration carries, checked before the issuer gives a ticket for it.
//!
//! `CrispAztec.register*` verifies, in a private function, an outer proof of ZKPassport that the
//! sender hands over in a capsule: `vk(115) ‖ proof(458) ‖ public inputs(K + 6) ‖ circuit version`,
//! one 32-byte field each. The issuer repeats that verification, so that a ticket (which pays for
//! the transaction) goes only to someone who holds a document the contract will accept:
//!
//! | check of the contract (`verify.nr`, `identity.nr`)                      | here                    |
//! |-------------------------------------------------------------------------|-------------------------|
//! | the proof verifies under the key in the capsule                         | `bb verify` (`noir-recursive`) |
//! | the key is the registry's: version enabled, key accepted                | registry reads          |
//! | certificate and circuit roots are the registry's                        | registry reads          |
//! | domain and scope are the deployment's and the round's                   | compared                |
//! | nullifier type is real (mock only when the round and the issuer allow)  | compared                |
//! | verification method is the eMRTD chip                                   | compared                |
//! | the proof is fresh                                                      | compared                |
//! | the parameter commitments are the round's rules and the bind to account and network | recomputed and compared |
//!
//! Not checked: the contract's minimum circuits release (the registry's enabled releases decide
//! which keys exist), the Poseidon2 hash of the key the circuit asserts (it is recomputed and
//! looked up, so a wrong key cannot be accepted), the nullifier registered in the contract (a
//! document that registered already gets its tickets, but its transaction fails: the cap per
//! identifier is what bounds that). The registry is read from the node's newest block while the
//! contract reads it from the anchor block of the transaction, so a change scheduled in between can
//! make the two disagree for a moment.

use super::{
    poseidon2::{self, FIELD_MODULUS},
    registry::{ProofFacts, ZkPassportRegistry},
};
use alloy::primitives::{B256, U256};
use async_trait::async_trait;
use sha2::Digest;
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};
use tokio::{process::Command, sync::Semaphore};

/// Fields of the verification key of an outer proof.
pub const VK_FIELDS: usize = 115;
/// Fields of the proof.
pub const PROOF_FIELDS: usize = 458;
/// The outer proofs this contract takes have 1, 2 or 3 parameter commitments (`K - 3`, `K` the
/// subproofs: 4, 5 or 6), and 9 public inputs besides.
const FIXED_PUBLIC_INPUTS: usize = 9;

/// The verification method of an eMRTD chip read, the only one `identity.nr` allows.
const VERIFICATION_METHOD_ICAO_CHIP: u64 = 100;
/// `NULLIFIER_TYPE_NON_SALTED`, the type of a real document under the config of `identity.nr`.
const NULLIFIER_NON_SALTED: u64 = 0;
/// `NULLIFIER_TYPE_NON_SALTED_MOCK`: a mock document that counts as the non-salted type.
const NULLIFIER_NON_SALTED_MOCK: u64 = 2;
/// How far ahead of the chain a proof's date may be (`CURRENT_DATE_MAX_SKEW`).
const MAX_SKEW_SECONDS: u64 = 3_600;

const PROOF_TYPE_AGE: u64 = 1;
const PROOF_TYPE_BIND: u64 = 8;
const BOUND_USER_ADDRESS: u8 = 1;
const BOUND_CHAIN_ID: u8 = 2;
/// The bound data of a bind commitment, zero padded.
const BIND_DATA_BYTES: usize = 509;

/// `bb verify` reads files and runs for about a tenth of a second; a hung one must not hold a slot.
const VERIFY_TIMEOUT: Duration = Duration::from_secs(30);
const VERIFY_QUEUE_TIMEOUT: Duration = Duration::from_secs(2);
const BB_VERSION: &str = "6.0.0";

/// The rules of a round that its registrations prove (`RoundConfig` of the contract).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RoundRules {
    pub min_age: u8,
    /// `0` none, `1` the holder's nationality is in the list, `2` it is not.
    pub nationality_mode: u8,
    pub nationality_commitment: U256,
    pub allow_mock_documents: bool,
}

impl RoundRules {
    /// How many parameter commitments a registration proof of this round carries: the bind, and a
    /// commitment for each rule.
    fn params(&self) -> usize {
        1 + usize::from(self.min_age != 0) + usize::from(self.nationality_mode != 0)
    }
}

/// What a registration proof is held to.
#[derive(Clone, Copy, Debug)]
pub struct PassportPolicy {
    /// The deployment's ZKPassport domain (`Config.zkpassport_domain`).
    pub domain: U256,
    /// The rollup version: the chain id of the bind commitment.
    pub rollup_version: u64,
    /// The longest a proof may be old (`Config.zkpassport_validity_period`).
    pub validity_seconds: u64,
    /// Whether mock documents get tickets: the issuer allows them, and it is not mainnet.
    pub allow_mock_documents: bool,
}

/// The round a proof must have been made for.
#[derive(Clone, Copy, Debug)]
pub struct RoundTerms {
    pub scope_hash: U256,
    pub rules: RoundRules,
}

/// Why a proof got no ticket.
#[derive(Debug)]
pub enum PassportError {
    /// Not a capsule: 400.
    Malformed(&'static str),
    /// A capsule the contract would not accept: 403.
    Refused(&'static str),
    /// The issuer is verifying as much as it may: 429.
    Busy(&'static str),
    /// The registry or the verifier could not be reached: 503.
    Unavailable(eyre::Report),
}

/// A capsule, split.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Capsule {
    pub vk: Vec<U256>,
    pub proof: Vec<U256>,
    pub public_inputs: Vec<U256>,
    /// The circuits release that made the proof, packed as the registry keys it.
    pub version: U256,
}

impl Capsule {
    /// `0x` hex of the fields, each as 32 big-endian bytes: what `register*` reads at the proof
    /// capsule slot.
    pub fn parse(hex_text: &str) -> Result<Self, PassportError> {
        let bytes = hex::decode(hex_text.strip_prefix("0x").unwrap_or(hex_text))
            .map_err(|_| PassportError::Malformed("The proof is not hex"))?;
        if bytes.len() % 32 != 0 {
            return Err(PassportError::Malformed(
                "The proof is not a whole number of fields",
            ));
        }
        let fields: Vec<U256> = bytes.chunks(32).map(U256::from_be_slice).collect();
        let fixed = VK_FIELDS + PROOF_FIELDS + 1;
        let public_inputs = fields
            .len()
            .checked_sub(fixed)
            .filter(|count| (FIXED_PUBLIC_INPUTS + 1..=FIXED_PUBLIC_INPUTS + 3).contains(count))
            .ok_or(PassportError::Malformed(
                "The proof capsule has the wrong number of fields",
            ))?;
        if fields.iter().any(|field| *field >= FIELD_MODULUS) {
            return Err(PassportError::Malformed(
                "The proof capsule holds a value that is not a field",
            ));
        }
        let (vk, rest) = fields.split_at(VK_FIELDS);
        let (proof, rest) = rest.split_at(PROOF_FIELDS);
        let (public_inputs, version) = rest.split_at(public_inputs);
        Ok(Self {
            vk: vk.to_vec(),
            proof: proof.to_vec(),
            public_inputs: public_inputs.to_vec(),
            version: version[0],
        })
    }

    fn params(&self) -> usize {
        self.public_inputs.len() - FIXED_PUBLIC_INPUTS
    }

    // The public inputs, in the circuit's order (`constants.nr`).
    fn certificate_root(&self) -> U256 {
        self.public_inputs[0]
    }
    fn circuit_root(&self) -> U256 {
        self.public_inputs[1]
    }
    fn current_date(&self) -> U256 {
        self.public_inputs[2]
    }
    fn domain(&self) -> U256 {
        self.public_inputs[3]
    }
    fn scope(&self) -> U256 {
        self.public_inputs[4]
    }
    fn param_commitments(&self) -> &[U256] {
        &self.public_inputs[5..5 + self.params()]
    }
    fn tail(&self, from_end: usize) -> U256 {
        self.public_inputs[self.public_inputs.len() - from_end]
    }
    fn nullifier_type(&self) -> U256 {
        self.tail(4)
    }
    /// The unique identifier of the document, scoped to the domain and the round.
    pub(super) fn scoped_nullifier(&self) -> U256 {
        self.tail(3)
    }
    fn verification_method(&self) -> U256 {
        self.tail(1)
    }
}

/// What `emit_uniqueness_nullifier` pushes for a document, siloed by `CrispAztec`: the nullifier
/// that its registration puts in the tree (`Poseidon2(UNIQUENESS_NULLIFIER_DOMAIN, identifier)`).
/// A document whose nullifier is there has registered in the round, and the contract refuses it again.
pub fn registration_nullifier(crisp: U256, identifier: U256) -> U256 {
    // `sha256_to_field("ZKPASSPORT::AZTEC::UNIQUENESS_NULLIFIER")`: SHA-256 without its last byte.
    let domain = U256::from_be_slice(&sha2::Sha256::digest(
        b"ZKPASSPORT::AZTEC::UNIQUENESS_NULLIFIER",
    )) >> 8;
    super::ticket::siloed_nullifier(crisp, poseidon2::hash(&[domain, identifier]))
}

/// The commitment of the age rule: `Poseidon2([PROOF_TYPE_AGE, 2, min, max])`.
fn age_commitment(min_age: u8) -> U256 {
    poseidon2::hash(&[
        U256::from(PROOF_TYPE_AGE),
        U256::from(2),
        U256::from(min_age),
        U256::ZERO,
    ])
}

/// The commitment of a proof bound to `account` on the network of `rollup_version`: the bound data
/// as `formatBoundData` of `@zkpassport/utils` writes it (`identifier ‖ 2-byte length ‖ value` for
/// the user address, then for the chain id, which is as few bytes as hold it), zero padded to 509
/// bytes, packed into 31-byte fields from the end, and hashed with the proof type and the count.
fn bind_commitment(account: U256, rollup_version: u64) -> U256 {
    let chain = rollup_version.to_be_bytes();
    let chain = &chain[chain.len() - 4..];
    let unused = chain.iter().take(3).take_while(|byte| **byte == 0).count();
    let chain = &chain[unused..];

    let mut data = [0u8; BIND_DATA_BYTES];
    data[0] = BOUND_USER_ADDRESS;
    data[2] = 32;
    data[3..35].copy_from_slice(&account.to_be_bytes::<32>());
    data[35] = BOUND_CHAIN_ID;
    data[37] = chain.len() as u8;
    data[38..38 + chain.len()].copy_from_slice(chain);

    // 17 fields: the first 13 bytes make the last field, then 31 bytes each from the end.
    const FIELD_BYTES: usize = 31;
    const FIELDS: usize = BIND_DATA_BYTES.div_ceil(FIELD_BYTES);
    let first = FIELD_BYTES - (FIELDS * FIELD_BYTES - BIND_DATA_BYTES);
    let mut packed = [U256::ZERO; FIELDS];
    packed[FIELDS - 1] = U256::from_be_slice(&data[..first]);
    for (index, chunk) in data[first..].chunks(FIELD_BYTES).enumerate() {
        packed[FIELDS - 2 - index] = U256::from_be_slice(chunk);
    }
    let mut params = vec![U256::from(PROOF_TYPE_BIND), U256::from(FIELDS)];
    params.extend_from_slice(&packed);
    poseidon2::hash(&params)
}

/// Verifies an outer proof with the key of its capsule. The key is not trusted here: the caller
/// has looked its hash up in the registry.
#[async_trait]
pub trait OuterProofVerifier: Send + Sync {
    async fn verify(&self, capsule: &Capsule) -> eyre::Result<Verdict>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Valid,
    Invalid,
    /// All verification slots are taken.
    Busy,
}

/// `bb verify -t noir-recursive`: the proof of a circuit that another Noir circuit verifies, with
/// the key as its 115 fields.
pub struct BbOuterVerifier {
    bb: PathBuf,
    crs: Option<PathBuf>,
    slots: Semaphore,
}

impl BbOuterVerifier {
    /// Fail at startup: `bb` must run, and be the version the staging pass key needs, which also
    /// is the one the Aztec contract's `verify_honk_proof` matches.
    pub fn new(bb: &str, crs: Option<&str>, slots: usize) -> eyre::Result<Self> {
        let output = std::process::Command::new(bb)
            .arg("--version")
            .output()
            .map_err(|error| eyre::eyre!("BB_BINARY_PATH '{bb}' cannot run: {error}"))?;
        let version = String::from_utf8_lossy(&output.stdout);
        eyre::ensure!(
            version.trim() == BB_VERSION,
            "BB_BINARY_PATH '{bb}' is bb {}, but registration proofs are checked with {BB_VERSION}",
            version.trim()
        );
        Ok(Self {
            bb: bb.into(),
            crs: crs.map(Into::into),
            slots: Semaphore::new(slots),
        })
    }

    async fn run(&self, dir: &Path, capsule: &Capsule) -> eyre::Result<bool> {
        let fields = |values: &[U256]| -> Vec<u8> {
            values
                .iter()
                .flat_map(|field| field.to_be_bytes::<32>())
                .collect()
        };
        tokio::fs::create_dir(dir).await?;
        let (vk, proof, inputs) = (dir.join("vk"), dir.join("proof"), dir.join("public_inputs"));
        tokio::fs::write(&vk, fields(&capsule.vk)).await?;
        tokio::fs::write(&proof, fields(&capsule.proof)).await?;
        tokio::fs::write(&inputs, fields(&capsule.public_inputs)).await?;
        let mut command = Command::new(&self.bb);
        command
            .args(["verify", "-t", "noir-recursive", "-p"])
            .arg(&proof)
            .arg("-i")
            .arg(&inputs)
            .arg("-k")
            .arg(&vk)
            .kill_on_drop(true);
        if let Some(crs) = &self.crs {
            command.arg("--crs_path").arg(crs);
        }
        let output = tokio::time::timeout(VERIFY_TIMEOUT, command.output())
            .await
            .map_err(|_| eyre::eyre!("bb verify did not finish in {VERIFY_TIMEOUT:?}"))??;
        Ok(output.status.success())
    }
}

#[async_trait]
impl OuterProofVerifier for BbOuterVerifier {
    async fn verify(&self, capsule: &Capsule) -> eyre::Result<Verdict> {
        let Ok(Ok(_slot)) = tokio::time::timeout(VERIFY_QUEUE_TIMEOUT, self.slots.acquire()).await
        else {
            return Ok(Verdict::Busy);
        };
        let dir =
            std::env::temp_dir().join(format!("crisp-fee-proof-{:016x}", rand::random::<u64>()));
        let verified = self.run(&dir, capsule).await;
        let _ = tokio::fs::remove_dir_all(&dir).await;
        Ok(if verified? {
            Verdict::Valid
        } else {
            Verdict::Invalid
        })
    }
}

/// The checks of a registration proof.
pub struct PassportGate {
    policy: PassportPolicy,
    registry: ZkPassportRegistry,
    verifier: Arc<dyn OuterProofVerifier>,
    /// How many proofs one caller bucket may have in verification at once: with `slots` slots, no
    /// bucket holds more than half of them, so a single address range cannot keep the others out.
    per_bucket: usize,
    in_flight: Mutex<HashMap<String, usize>>,
}

/// A bucket's place in the verification queue, given back when the proof is done.
struct Place<'a> {
    gate: &'a PassportGate,
    bucket: &'a str,
}

impl Drop for Place<'_> {
    fn drop(&mut self) {
        let mut in_flight = self
            .gate
            .in_flight
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(held) = in_flight.get_mut(self.bucket) {
            *held -= 1;
            if *held == 0 {
                in_flight.remove(self.bucket);
            }
        }
    }
}

impl PassportGate {
    pub fn new(
        policy: PassportPolicy,
        registry: ZkPassportRegistry,
        verifier: Arc<dyn OuterProofVerifier>,
        slots: usize,
    ) -> Self {
        Self {
            policy,
            registry,
            verifier,
            per_bucket: (slots / 2).max(1),
            in_flight: Mutex::default(),
        }
    }

    fn take_place<'a>(&'a self, bucket: &'a str) -> Result<Place<'a>, PassportError> {
        let mut in_flight = self
            .in_flight
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let held = in_flight.entry(bucket.to_owned()).or_default();
        if *held >= self.per_bucket {
            return Err(PassportError::Busy(
                "This address is already having proofs checked, try again shortly",
            ));
        }
        *held += 1;
        Ok(Place { gate: self, bucket })
    }

    /// Check what the contract would check of `capsule_hex` for `account` in the round `terms`,
    /// at unix time `now`; the document's unique identifier when it all holds.
    pub async fn verify(
        &self,
        capsule_hex: &str,
        account: U256,
        terms: RoundTerms,
        now: u64,
        bucket: &str,
    ) -> Result<B256, PassportError> {
        let capsule = Capsule::parse(capsule_hex)?;
        self.check_statement(&capsule, account, terms, now)?;

        // The key is the registry's, or the proof proves nothing: anyone can make a circuit
        // that accepts what it likes.
        let vk_hash = poseidon2::hash(&capsule.vk);
        let facts = ProofFacts {
            version: capsule.version,
            vk_hash,
            certificate_root: capsule.certificate_root(),
            circuit_root: capsule.circuit_root(),
            current_date: capsule.current_date().to::<u64>(),
        };
        match self.registry.check(facts, now).await {
            Ok(Ok(())) => {}
            Ok(Err(why)) => return Err(PassportError::Refused(why)),
            Err(error) => return Err(PassportError::Unavailable(error)),
        }

        let _place = self.take_place(bucket)?;
        match self.verifier.verify(&capsule).await {
            Ok(Verdict::Valid) => {}
            Ok(Verdict::Invalid) => {
                return Err(PassportError::Refused("The proof does not verify"))
            }
            Ok(Verdict::Busy) => {
                return Err(PassportError::Busy(
                    "The server is checking too many proofs, try again shortly",
                ))
            }
            Err(error) => return Err(PassportError::Unavailable(error)),
        }
        Ok(B256::from(capsule.scoped_nullifier().to_be_bytes::<32>()))
    }

    /// Everything the public inputs say that needs no proof system: the proof is made for this
    /// deployment, round, account and network, for a document the round takes, and is fresh.
    fn check_statement(
        &self,
        capsule: &Capsule,
        account: U256,
        terms: RoundTerms,
        now: u64,
    ) -> Result<(), PassportError> {
        let policy = &self.policy;
        if capsule.params() != terms.rules.params() {
            return Err(PassportError::Refused(
                "The proof does not answer the rules of this round",
            ));
        }
        if capsule.domain() != policy.domain {
            return Err(PassportError::Refused(
                "The proof was made for another service",
            ));
        }
        if capsule.scope() != terms.scope_hash {
            return Err(PassportError::Refused(
                "The proof was made for another round",
            ));
        }
        let nullifier_type = capsule.nullifier_type();
        let mock = nullifier_type == U256::from(NULLIFIER_NON_SALTED_MOCK);
        if nullifier_type != U256::from(NULLIFIER_NON_SALTED)
            && !(mock && policy.allow_mock_documents && terms.rules.allow_mock_documents)
        {
            return Err(PassportError::Refused(
                "The proof is not of a real document with a non-salted identifier",
            ));
        }
        if capsule.scoped_nullifier().is_zero() {
            return Err(PassportError::Refused("The proof has no unique identifier"));
        }
        if capsule.verification_method() != U256::from(VERIFICATION_METHOD_ICAO_CHIP) {
            return Err(PassportError::Refused(
                "The proof is not of an eMRTD chip read",
            ));
        }
        let date = capsule.current_date();
        if date > U256::from(now.saturating_add(MAX_SKEW_SECONDS))
            || date.saturating_add(U256::from(policy.validity_seconds)) <= U256::from(now)
        {
            return Err(PassportError::Refused(
                "The proof is too old or dated in the future",
            ));
        }

        // The parameter commitments, in any order, each matched once.
        let mut expected = vec![bind_commitment(account, policy.rollup_version)];
        if terms.rules.min_age != 0 {
            expected.push(age_commitment(terms.rules.min_age));
        }
        if terms.rules.nationality_mode != 0 {
            expected.push(terms.rules.nationality_commitment);
        }
        let mut found = capsule.param_commitments().to_vec();
        for commitment in &expected {
            match found.iter().position(|held| held == commitment) {
                Some(index) => {
                    found.swap_remove(index);
                }
                None => {
                    return Err(PassportError::Refused(
                        "The proof is not bound to this account and network, or does not prove this round's rules",
                    ))
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::server::fee_ticket::registry::tests::{accepting_facts, REGISTRY, VERSION};
    use alloy::primitives::uint;

    /// `AGE_FIXTURE_BLOB` of `vendor/zkpassport/core/src/fixtures/proof.nr`: a real
    /// outer_count_5 proof of circuits 0.23.0, bound to `FIXTURE_ACCOUNT` on rollup version
    /// `FIXTURE_ROLLUP`, as its capsule.
    pub const FIXTURE: &str = include_str!("../../../tests/fixtures/zkpassport_age_capsule.hex");
    pub const FIXTURE_ACCOUNT: U256 =
        uint!(0x2cee46865852292c6e664f1ee81a6969abc7ac8792c12a32df9f339762d8107b_U256);
    pub const FIXTURE_ROLLUP: u64 = 2_941_362_139;
    /// The date of the proof (2050).
    pub const FIXTURE_DATE: u64 = 2_524_608_000;

    pub fn fixture() -> Capsule {
        Capsule::parse(FIXTURE.trim()).unwrap()
    }

    pub fn policy() -> PassportPolicy {
        PassportPolicy {
            domain: fixture().domain(),
            rollup_version: FIXTURE_ROLLUP,
            validity_seconds: 86_400,
            allow_mock_documents: false,
        }
    }

    pub fn terms() -> RoundTerms {
        RoundTerms {
            scope_hash: fixture().scope(),
            rules: RoundRules {
                min_age: 18,
                nationality_mode: 0,
                nationality_commitment: U256::ZERO,
                allow_mock_documents: false,
            },
        }
    }

    pub struct Fixed(pub Verdict);

    #[async_trait]
    impl OuterProofVerifier for Fixed {
        async fn verify(&self, _: &Capsule) -> eyre::Result<Verdict> {
            Ok(self.0)
        }
    }

    fn encode(capsule: &Capsule) -> String {
        let fields = capsule
            .vk
            .iter()
            .chain(&capsule.proof)
            .chain(&capsule.public_inputs)
            .chain([&capsule.version]);
        format!(
            "0x{}",
            hex::encode(
                fields
                    .flat_map(|field| field.to_be_bytes::<32>())
                    .collect::<Vec<u8>>()
            )
        )
    }

    /// A gate over a registry that accepts the fixture's key and roots.
    pub fn gate(verdict: Verdict, policy: PassportPolicy) -> PassportGate {
        gate_with(Arc::new(Fixed(verdict)), policy)
    }

    fn gate_with(verifier: Arc<dyn OuterProofVerifier>, policy: PassportPolicy) -> PassportGate {
        let capsule = fixture();
        let facts = ProofFacts {
            version: capsule.version,
            vk_hash: poseidon2::hash(&capsule.vk),
            certificate_root: capsule.certificate_root(),
            circuit_root: capsule.circuit_root(),
            current_date: FIXTURE_DATE,
        };
        let registry = ZkPassportRegistry::new(accepting_facts(facts), REGISTRY);
        PassportGate::new(policy, registry, verifier, 4)
    }

    async fn refusal(
        gate: &PassportGate,
        capsule: &Capsule,
        account: U256,
        terms: RoundTerms,
    ) -> String {
        match gate
            .verify(&encode(capsule), account, terms, FIXTURE_DATE + 100, "a")
            .await
        {
            Err(PassportError::Refused(why)) | Err(PassportError::Malformed(why)) => why.to_owned(),
            other => panic!("expected a refusal, got {other:?}"),
        }
    }

    #[test]
    fn the_fixture_is_a_capsule_of_five_subproofs() {
        let capsule = fixture();
        assert_eq!(capsule.vk.len(), VK_FIELDS);
        assert_eq!(capsule.proof.len(), PROOF_FIELDS);
        assert_eq!(capsule.public_inputs.len(), 11);
        assert_eq!(capsule.version, VERSION);
        // `AGE_FIXTURE_VK_HASH` of the Noir fixture.
        assert_eq!(
            poseidon2::hash(&capsule.vk),
            uint!(0x2a60f8b2f1448da91d2940877c0c16f3847cc8c1aca432372df0ee1a77c6ac96_U256)
        );
        assert_eq!(capsule.current_date(), U256::from(FIXTURE_DATE));
        assert_eq!(capsule.verification_method(), U256::from(100));
        assert_eq!(capsule.nullifier_type(), U256::ZERO);
    }

    /// The commitments the circuit made are the ones this recomputes: the age rule and the bind to
    /// the fixture's address and chain.
    #[test]
    fn the_commitments_are_the_circuits() {
        let capsule = fixture();
        let found = capsule.param_commitments();
        assert_eq!(found.len(), 2);
        assert!(
            found.contains(&bind_commitment(FIXTURE_ACCOUNT, FIXTURE_ROLLUP)),
            "{found:?}"
        );
        assert!(found.contains(&age_commitment(18)), "{found:?}");
    }

    #[test]
    fn a_documents_registration_nullifier_is_the_contracts() {
        // From `poseidon2Hash` / `poseidon2HashWithSeparator` of `@aztec-labs/foundation`.
        assert_eq!(
            registration_nullifier(U256::from(0xc415), U256::from(0x77)),
            uint!(0x27e0445a1af2a17784471fdff17d78db41c0c8b2a113ec7acaa307a926caddbd_U256)
        );
    }

    #[test]
    fn the_bind_commitment_depends_on_the_account_and_the_network() {
        let one = bind_commitment(U256::from(1), 679_261_766);
        assert_ne!(one, bind_commitment(U256::from(2), 679_261_766));
        assert_ne!(one, bind_commitment(U256::from(1), 2_070_860_440));
        // A chain id of one byte and of none-needed: its entry is as long as the number is.
        assert_ne!(
            bind_commitment(U256::from(1), 0),
            bind_commitment(U256::from(1), 1)
        );
    }

    #[tokio::test]
    async fn a_proof_for_the_round_and_account_gets_its_identifier() {
        let gate = gate(Verdict::Valid, policy());
        let identifier = gate
            .verify(
                FIXTURE.trim(),
                FIXTURE_ACCOUNT,
                terms(),
                FIXTURE_DATE + 100,
                "a",
            )
            .await
            .unwrap();
        assert_eq!(
            identifier,
            B256::from(fixture().scoped_nullifier().to_be_bytes::<32>())
        );
        assert_ne!(identifier, B256::ZERO);
    }

    /// A verifier that waits until it is let go.
    struct Held(Arc<tokio::sync::Semaphore>);

    #[async_trait]
    impl OuterProofVerifier for Held {
        async fn verify(&self, _: &Capsule) -> eyre::Result<Verdict> {
            drop(self.0.acquire().await?);
            Ok(Verdict::Valid)
        }
    }

    /// With four slots a bucket holds two at most: one address range cannot keep the others out.
    #[tokio::test]
    async fn one_bucket_cannot_hold_all_the_verification_slots() {
        let release = Arc::new(tokio::sync::Semaphore::new(0));
        let gate = Arc::new(gate_with(Arc::new(Held(release.clone())), policy()));
        let run = |bucket: &'static str| {
            let gate = gate.clone();
            tokio::spawn(async move {
                gate.verify(
                    FIXTURE,
                    FIXTURE_ACCOUNT,
                    terms(),
                    FIXTURE_DATE + 100,
                    bucket,
                )
                .await
            })
        };
        let (first, second) = (run("a"), run("a"));
        tokio::time::sleep(Duration::from_millis(200)).await;
        let third = gate
            .verify(FIXTURE, FIXTURE_ACCOUNT, terms(), FIXTURE_DATE + 100, "a")
            .await;
        assert!(matches!(third, Err(PassportError::Busy(_))), "{third:?}");
        // Another bucket is not kept out.
        let other = run("b");
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!other.is_finished());
        release.add_permits(10);
        for done in [first, second, other] {
            assert!(done.await.unwrap().is_ok());
        }
        // The places were given back.
        assert!(gate
            .verify(FIXTURE, FIXTURE_ACCOUNT, terms(), FIXTURE_DATE + 100, "a")
            .await
            .is_ok());
    }

    #[tokio::test]
    async fn a_proof_that_does_not_verify_or_that_waits_for_a_slot_gets_no_ticket() {
        let invalid = gate(Verdict::Invalid, policy());
        assert!(matches!(
            invalid
                .verify(FIXTURE, FIXTURE_ACCOUNT, terms(), FIXTURE_DATE + 100, "a")
                .await,
            Err(PassportError::Refused("The proof does not verify"))
        ));
        let busy = gate(Verdict::Busy, policy());
        assert!(matches!(
            busy.verify(FIXTURE, FIXTURE_ACCOUNT, terms(), FIXTURE_DATE + 100, "a")
                .await,
            Err(PassportError::Busy(_))
        ));
    }

    #[tokio::test]
    async fn a_proof_made_for_another_account_round_service_or_rules_is_refused() {
        let gate = gate(Verdict::Valid, policy());
        let capsule = fixture();
        // The bind commitment names the account the proof was made for.
        assert!(
            refusal(&gate, &capsule, FIXTURE_ACCOUNT + U256::from(1), terms())
                .await
                .contains("bound")
        );
        let other_round = RoundTerms {
            scope_hash: U256::from(5),
            ..terms()
        };
        assert!(refusal(&gate, &capsule, FIXTURE_ACCOUNT, other_round)
            .await
            .contains("round"));
        let mut other_domain = capsule.clone();
        other_domain.public_inputs[3] += U256::from(1);
        assert!(refusal(&gate, &other_domain, FIXTURE_ACCOUNT, terms())
            .await
            .contains("service"));
        // A round with another age rule, with a nationality rule, or with none.
        let mut older = terms();
        older.rules.min_age = 21;
        assert!(refusal(&gate, &capsule, FIXTURE_ACCOUNT, older)
            .await
            .contains("does not prove"));
        let mut nationality = terms();
        nationality.rules.nationality_mode = 1;
        nationality.rules.nationality_commitment = U256::from(9);
        assert!(refusal(&gate, &capsule, FIXTURE_ACCOUNT, nationality)
            .await
            .contains("rules"));
        let mut none = terms();
        none.rules.min_age = 0;
        assert!(refusal(&gate, &capsule, FIXTURE_ACCOUNT, none)
            .await
            .contains("rules"));
        // Another network.
        let mainnet = PassportPolicy {
            rollup_version: 2_070_860_440,
            ..policy()
        };
        let on_mainnet = self::gate(Verdict::Valid, mainnet);
        assert!(refusal(&on_mainnet, &capsule, FIXTURE_ACCOUNT, terms())
            .await
            .contains("bound"));
    }

    #[tokio::test]
    async fn only_real_documents_get_a_ticket_unless_both_sides_allow_mock_ones() {
        let capsule = fixture();
        let mut mock = capsule.clone();
        let type_index = mock.public_inputs.len() - 4;
        mock.public_inputs[type_index] = U256::from(NULLIFIER_NON_SALTED_MOCK);
        let allowing = PassportPolicy {
            allow_mock_documents: true,
            ..policy()
        };
        let mut mock_round = terms();
        mock_round.rules.allow_mock_documents = true;

        // The issuer does not allow them.
        let strict = gate(Verdict::Valid, policy());
        assert!(refusal(&strict, &mock, FIXTURE_ACCOUNT, mock_round)
            .await
            .contains("real document"));
        // The issuer allows them, the round does not.
        let lenient = gate(Verdict::Valid, allowing);
        assert!(refusal(&lenient, &mock, FIXTURE_ACCOUNT, terms())
            .await
            .contains("real document"));
        // Both do.
        assert!(lenient
            .verify(
                &encode(&mock),
                FIXTURE_ACCOUNT,
                mock_round,
                FIXTURE_DATE + 100,
                "a"
            )
            .await
            .is_ok());
        // Salted and no-nullifier proofs are not what the contract takes either way.
        for kind in [1u64, 3, 4, 5] {
            let mut other = capsule.clone();
            other.public_inputs[type_index] = U256::from(kind);
            assert!(refusal(&lenient, &other, FIXTURE_ACCOUNT, mock_round)
                .await
                .contains("real document"));
        }
        // A real proof is taken whatever the round allows.
        assert!(lenient
            .verify(
                FIXTURE,
                FIXTURE_ACCOUNT,
                mock_round,
                FIXTURE_DATE + 100,
                "a"
            )
            .await
            .is_ok());
    }

    #[tokio::test]
    async fn the_method_the_identifier_and_the_age_of_the_proof_are_checked() {
        let gate = gate(Verdict::Valid, policy());
        let capsule = fixture();
        let last = capsule.public_inputs.len() - 1;
        let mut aadhaar = capsule.clone();
        aadhaar.public_inputs[last] = U256::from(101);
        assert!(refusal(&gate, &aadhaar, FIXTURE_ACCOUNT, terms())
            .await
            .contains("chip"));
        let mut hidden = capsule.clone();
        hidden.public_inputs[last - 2] = U256::ZERO;
        assert!(refusal(&gate, &hidden, FIXTURE_ACCOUNT, terms())
            .await
            .contains("identifier"));

        let late = gate
            .verify(
                FIXTURE,
                FIXTURE_ACCOUNT,
                terms(),
                FIXTURE_DATE + 86_400,
                "a",
            )
            .await;
        assert!(matches!(late, Err(PassportError::Refused(why)) if why.contains("too old")));
        let early = gate
            .verify(FIXTURE, FIXTURE_ACCOUNT, terms(), FIXTURE_DATE - 3_601, "a")
            .await;
        assert!(matches!(early, Err(PassportError::Refused(why)) if why.contains("future")));
        assert!(gate
            .verify(FIXTURE, FIXTURE_ACCOUNT, terms(), FIXTURE_DATE - 3_600, "a")
            .await
            .is_ok());
    }

    /// The key in the capsule is the caller's, so the registry must know it, and a made-up
    /// certificate tree must not pass.
    #[tokio::test]
    async fn the_registry_decides_the_key_and_the_roots() {
        let gate = gate(Verdict::Valid, policy());
        let capsule = fixture();
        let mut own_key = capsule.clone();
        own_key.vk[10] += U256::from(1);
        assert!(refusal(&gate, &own_key, FIXTURE_ACCOUNT, terms())
            .await
            .contains("verification key"));
        let mut own_tree = capsule.clone();
        own_tree.public_inputs[0] += U256::from(1);
        assert!(refusal(&gate, &own_tree, FIXTURE_ACCOUNT, terms())
            .await
            .contains("certificate"));
        let mut own_circuits = capsule.clone();
        own_circuits.public_inputs[1] += U256::from(1);
        assert!(refusal(&gate, &own_circuits, FIXTURE_ACCOUNT, terms())
            .await
            .contains("circuit registry"));
        let mut other_release = capsule;
        other_release.version += U256::from(1) << 200;
        assert!(refusal(&gate, &other_release, FIXTURE_ACCOUNT, terms())
            .await
            .contains("release"));
    }

    #[test]
    fn a_capsule_of_the_wrong_shape_is_malformed() {
        for text in [
            "",
            "0x",
            "0xzz",
            "0x00",
            &FIXTURE.trim()[..FIXTURE.trim().len() - 2],
        ] {
            assert!(
                matches!(Capsule::parse(text), Err(PassportError::Malformed(_))),
                "{}",
                &text[..text.len().min(12)]
            );
        }
        // A value that is not a field.
        let mut capsule = fixture();
        capsule.vk[0] = FIELD_MODULUS;
        assert!(matches!(
            Capsule::parse(&encode(&capsule)),
            Err(PassportError::Malformed(_))
        ));
        // One public input too few or too many for any outer proof.
        for count in [9usize, 13] {
            let mut capsule = fixture();
            capsule.public_inputs.resize(count, U256::from(1));
            assert!(matches!(
                Capsule::parse(&encode(&capsule)),
                Err(PassportError::Malformed(_))
            ));
        }
    }

    /// The proof of the fixture, and a tampered one, against the real `bb`.
    /// Needs `bb` 6.0.0 (`BB_BINARY_PATH`, default `bb` on the PATH):
    /// `cargo test -p crisp -- --ignored fee_ticket::passport`.
    #[tokio::test]
    #[ignore = "needs bb 6.0.0"]
    async fn bb_verifies_the_fixture_and_refuses_a_tampered_proof() {
        let bb = std::env::var("BB_BINARY_PATH").unwrap_or_else(|_| "bb".to_owned());
        let verifier = BbOuterVerifier::new(&bb, None, 2).unwrap();
        assert_eq!(verifier.verify(&fixture()).await.unwrap(), Verdict::Valid);
        let mut proof = fixture();
        proof.proof[200] += U256::from(1);
        assert_eq!(verifier.verify(&proof).await.unwrap(), Verdict::Invalid);
        // Public inputs the proof was not made for.
        let mut inputs = fixture();
        inputs.public_inputs[5] += U256::from(1);
        assert_eq!(verifier.verify(&inputs).await.unwrap(), Verdict::Invalid);
        // A key that is not the circuit's.
        let mut key = fixture();
        key.vk[40] += U256::from(1);
        assert_eq!(verifier.verify(&key).await.unwrap(), Verdict::Invalid);
    }
}

// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

//! ZKPassport's registry on Aztec, read through an Aztec node.
//!
//! A registration proof says "my certificate was signed by a CSCA in the tree with this root" and
//! "I am a circuit with this verification key". The proof is only worth something if the registry
//! accepts those roots and that key: anyone can build a tree of invented passports and prove against
//! it. The registry's `assert_proof_valid` is what the `register*` entry points call, so the issuer
//! makes the same decision before it gives a ticket to the caller.
//!
//! The registry keeps its state in `DelayedPublicMutable`s, which a private function reads from the
//! anchor block. The issuer reads the same public storage from the newest block: for each value the
//! packed form is `[timestamp of change ‖ delay change, pre.., post..]`, and the current value is
//! `pre` before the timestamp of change and `post` from it (`ScheduledValueChange.get_current_at`).
//! The storage slots follow the registry's layout (`vendor/zkpassport/registry_contract`): a state
//! variable has a fixed slot, a `Map` entry the Poseidon2 hash of the map slot and the key, and a
//! `DelayedPublicMutable<T>` takes `2·N + 1` slots (`N` the packed length of `T`) and one more for
//! a hash that private reads use.

use super::poseidon2;
use alloy::primitives::U256;
use async_trait::async_trait;
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, Instant},
};

/// `DOM_SEP__PUBLIC_STORAGE_MAP_SLOT` of the Aztec protocol circuits.
const MAP_SLOT_SEPARATOR: u32 = 4_015_149_901;

// Storage slots of `ZKPassportRegistry`, as its compiler lays them out.
const PAUSED: u64 = 3;
const CONFIG: u64 = 7;
const LATEST: u64 = 8;
const ROOTS: u64 = 9;
const ACCEPTED_VKS: u64 = 10;
const VERSION_ENABLED: u64 = 11;

const REGISTRY_CERTIFICATE: u64 = 1;
const REGISTRY_CIRCUIT: u64 = 2;

// Root validation modes (`RegistryConfig.mode`).
const MODE_LATEST_ONLY: u64 = 0;
const MODE_LATEST_AND_PREVIOUS: u64 = 1;
const MODE_VALID_AT_TIMESTAMP: u64 = 2;
const MODE_VALID_WITHIN_WINDOW: u64 = 3;

/// The most values kept. A caller can name roots and keys that do not exist, one entry each, so the
/// cache is emptied of what has expired, and of everything past this.
const CACHE_CAPACITY: usize = 1_024;

/// How long a value read from the registry is believed. Its changes take effect a day after they
/// are scheduled, so a minute of staleness decides nothing.
const CACHE_TTL: Duration = Duration::from_secs(60);

/// The public storage of an Aztec contract.
#[async_trait]
pub trait PublicStorage: Send + Sync {
    /// The values at `slots` of `contract`, at the node's newest block, in order.
    async fn read(&self, contract: U256, slots: &[U256]) -> eyre::Result<Vec<U256>>;

    /// Whether `nullifier` (already siloed by its contract) is in the nullifier tree at the node's
    /// newest block: the transaction that pushed it is included.
    async fn nullifier_exists(&self, nullifier: U256) -> eyre::Result<bool>;

    /// The timestamp of the node's newest block: the clock a transaction's expiry is judged by.
    async fn latest_timestamp(&self) -> eyre::Result<u64>;
}

/// `node_getPublicStorageAt` and `node_getNullifierMembershipWitness` of an Aztec node.
pub struct NodeStorage {
    http: reqwest::Client,
    url: String,
}

impl NodeStorage {
    pub fn new(url: impl Into<String>) -> eyre::Result<Self> {
        Ok(Self {
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(30))
                .build()?,
            url: url.into(),
        })
    }
}

async fn read_slot(
    http: reqwest::Client,
    url: String,
    contract: U256,
    slot: U256,
) -> eyre::Result<U256> {
    let response: Value = http
        .post(url)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "node_getPublicStorageAt",
            "params": ["latest", format!("{contract:#066x}"), format!("{slot:#066x}")],
        }))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    if let Some(error) = response.get("error") {
        eyre::bail!("the Aztec node rejected node_getPublicStorageAt: {error}");
    }
    let value = response
        .get("result")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            eyre::eyre!("the Aztec node answered node_getPublicStorageAt without a value")
        })?;
    U256::from_str_radix(value.trim_start_matches("0x"), 16)
        .map_err(|_| eyre::eyre!("the Aztec node answered a storage value that is not a field"))
}

#[async_trait]
impl PublicStorage for NodeStorage {
    async fn read(&self, contract: U256, slots: &[U256]) -> eyre::Result<Vec<U256>> {
        let mut reads = tokio::task::JoinSet::new();
        for (index, slot) in slots.iter().enumerate() {
            let (http, url, slot) = (self.http.clone(), self.url.clone(), *slot);
            reads.spawn(async move { (index, read_slot(http, url, contract, slot).await) });
        }
        let mut values = vec![U256::ZERO; slots.len()];
        while let Some(read) = reads.join_next().await {
            let (index, value) = read?;
            values[index] = value?;
        }
        Ok(values)
    }

    async fn nullifier_exists(&self, nullifier: U256) -> eyre::Result<bool> {
        let response: Value = self
            .http
            .post(&self.url)
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "node_getNullifierMembershipWitness",
                "params": ["latest", format!("{nullifier:#066x}")],
            }))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        if let Some(error) = response.get("error") {
            eyre::bail!("the Aztec node rejected node_getNullifierMembershipWitness: {error}");
        }
        // A witness when the nullifier is in the tree, `null` when it is not.
        Ok(response
            .get("result")
            .is_some_and(|result| !result.is_null()))
    }

    async fn latest_timestamp(&self) -> eyre::Result<u64> {
        let response: Value = self
            .http
            .post(&self.url)
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "node_getBlock",
                "params": ["latest"],
            }))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        if let Some(error) = response.get("error") {
            eyre::bail!("the Aztec node rejected node_getBlock: {error}");
        }
        let timestamp = &response["result"]["header"]["globalVariables"]["timestamp"];
        timestamp
            .as_str()
            .and_then(|text| match text.strip_prefix("0x") {
                Some(hex) => u64::from_str_radix(hex, 16).ok(),
                None => text.parse().ok(),
            })
            .or_else(|| timestamp.as_u64())
            .ok_or_else(|| eyre::eyre!("the Aztec node answered a block without a timestamp"))
    }
}

/// What a proof states that the registry has a say in.
#[derive(Clone, Copy, Debug)]
pub struct ProofFacts {
    /// The circuits release that made the proof, packed as the registry keys it.
    pub version: U256,
    /// Poseidon2 of the verification key.
    pub vk_hash: U256,
    pub certificate_root: U256,
    pub circuit_root: U256,
    /// The date the proof was made at (`current_date`).
    pub current_date: u64,
}

/// A value the registry holds: the packed fields of a `DelayedPublicMutable`.
type Packed = Vec<U256>;

pub struct ZkPassportRegistry {
    storage: Arc<dyn PublicStorage>,
    address: U256,
    cache: Mutex<HashMap<U256, (Instant, Packed)>>,
}

pub(super) fn map_slot(map: U256, key: U256) -> U256 {
    poseidon2::hash_with_separator(&[map, key], MAP_SLOT_SEPARATOR)
}

/// The fields of the current value of a `DelayedPublicMutable` of `n` fields at time `now`.
pub(super) fn current(packed: &[U256], n: usize, now: u64) -> &[U256] {
    debug_assert_eq!(packed.len(), 2 * n + 1);
    // The timestamp of the value change is the low 32 bits of the first field.
    let changes_at = u64::from(packed[0].as_limbs()[0] as u32);
    if now < changes_at {
        &packed[1..=n]
    } else {
        &packed[n + 1..=2 * n]
    }
}

fn flag(field: U256) -> bool {
    field == U256::from(1)
}

/// `is_root_valid` of the registry (`root_validation.nr`).
fn root_valid(
    config: &[U256],
    latest: &[U256],
    status: &[U256],
    root: U256,
    timestamp: u64,
) -> bool {
    let (mode, window) = (config[0], config[1]);
    let (latest_root, previous_root) = (latest[0], latest[1]);
    let (exists, revoked, valid_from, valid_to) = (status[0], status[1], status[2], status[3]);
    let timestamp = U256::from(timestamp);
    if !flag(exists) || flag(revoked) {
        return false;
    }
    if mode == U256::from(MODE_LATEST_ONLY) {
        latest_root == root
    } else if mode == U256::from(MODE_LATEST_AND_PREVIOUS) {
        latest_root == root || previous_root == root
    } else if mode == U256::from(MODE_VALID_AT_TIMESTAMP) {
        timestamp >= valid_from && (valid_to.is_zero() || timestamp <= valid_to)
    } else if mode == U256::from(MODE_VALID_WITHIN_WINDOW) {
        if latest_root == root {
            true
        } else if timestamp < window {
            false
        } else {
            let window_start = timestamp - window;
            valid_from <= timestamp && (valid_to.is_zero() || valid_to >= window_start)
        }
    } else {
        false
    }
}

impl ZkPassportRegistry {
    pub fn new(storage: Arc<dyn PublicStorage>, address: U256) -> Self {
        Self {
            storage,
            address,
            cache: Mutex::default(),
        }
    }

    /// The packed values of the `DelayedPublicMutable`s that start at `slots`, each of `2·n + 1`
    /// fields. Values read in the last [`CACHE_TTL`] are not read again; the rest are read at once.
    async fn values(&self, wanted: &[(U256, usize)]) -> eyre::Result<Vec<Packed>> {
        let now = Instant::now();
        let mut found: Vec<Option<Packed>> = {
            let cache = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
            wanted
                .iter()
                .map(|(slot, _)| {
                    cache
                        .get(slot)
                        .filter(|(at, _)| now.saturating_duration_since(*at) < CACHE_TTL)
                        .map(|(_, packed)| packed.clone())
                })
                .collect()
        };
        let mut slots = Vec::new();
        for ((slot, n), held) in wanted.iter().zip(&found) {
            if held.is_none() {
                slots.extend((0..2 * n + 1).map(|offset| *slot + U256::from(offset)));
            }
        }
        if !slots.is_empty() {
            let mut read = self.storage.read(self.address, &slots).await?.into_iter();
            let mut cache = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
            if cache.len() + wanted.len() > CACHE_CAPACITY {
                cache.retain(|_, (at, _)| now.saturating_duration_since(*at) < CACHE_TTL);
            }
            if cache.len() + wanted.len() > CACHE_CAPACITY {
                cache.clear();
            }
            for ((slot, n), held) in wanted.iter().zip(found.iter_mut()) {
                if held.is_none() {
                    let packed: Packed = read.by_ref().take(2 * n + 1).collect();
                    eyre::ensure!(
                        packed.len() == 2 * n + 1,
                        "the node answered too few storage values"
                    );
                    cache.insert(*slot, (now, packed.clone()));
                    *held = Some(packed);
                }
            }
        }
        Ok(found
            .into_iter()
            .map(|held| held.expect("every value was read"))
            .collect())
    }

    /// `assert_proof_valid` of the registry for a proof made with the facts given (the OPRF key is
    /// not read: only a proof of a non-salted nullifier is accepted, which names none). `Ok(Err(why))`
    /// when the registry would refuse the proof, `Err` when it could not be read.
    pub async fn check(
        &self,
        facts: ProofFacts,
        now: u64,
    ) -> eyre::Result<Result<(), &'static str>> {
        let certificate = U256::from(REGISTRY_CERTIFICATE);
        let circuit = U256::from(REGISTRY_CIRCUIT);
        let version_slot = map_slot(U256::from(VERSION_ENABLED), facts.version);
        let vk_slot = map_slot(
            map_slot(U256::from(ACCEPTED_VKS), facts.version),
            facts.vk_hash,
        );
        let root_slot =
            |registry: U256, root: U256| map_slot(map_slot(U256::from(ROOTS), registry), root);
        // The pause, the release and the key first: a proof under a key that is not the registry's
        // is refused before the roots it names are read.
        let gate = self
            .values(&[(U256::from(PAUSED), 1), (version_slot, 1), (vk_slot, 1)])
            .await?;
        let gate = |index: usize| current(&gate[index], 1, now)[0];
        if flag(gate(0)) {
            return Ok(Err("ZKPassport's registry is paused"));
        }
        if !flag(gate(1)) {
            return Ok(Err(
                "The circuits release of the proof is not enabled in ZKPassport's registry",
            ));
        }
        if !flag(gate(2)) {
            return Ok(Err(
                "The verification key of the proof is not accepted by ZKPassport's registry",
            ));
        }
        let roots = self
            .values(&[
                (map_slot(U256::from(CONFIG), certificate), 2),
                (map_slot(U256::from(LATEST), certificate), 2),
                (root_slot(certificate, facts.certificate_root), 4),
                (map_slot(U256::from(CONFIG), circuit), 2),
                (map_slot(U256::from(LATEST), circuit), 2),
                (root_slot(circuit, facts.circuit_root), 4),
            ])
            .await?;
        let at = |index: usize, n: usize| current(&roots[index], n, now);
        if !root_valid(
            at(0, 2),
            at(1, 2),
            at(2, 4),
            facts.certificate_root,
            facts.current_date,
        ) {
            return Ok(Err(
                "The certificate registry root of the proof is not accepted by ZKPassport's registry",
            ));
        }
        if !root_valid(
            at(3, 2),
            at(4, 2),
            at(5, 4),
            facts.circuit_root,
            facts.current_date,
        ) {
            return Ok(Err(
                "The circuit registry root of the proof is not accepted by ZKPassport's registry",
            ));
        }
        Ok(Ok(()))
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use alloy::primitives::uint;

    /// A registry in memory: the public storage of a contract by slot.
    #[derive(Default)]
    pub struct MemoryStorage {
        pub slots: Mutex<HashMap<U256, U256>>,
        pub reads: Mutex<usize>,
        /// The nullifiers on chain, siloed.
        pub nullifiers: Mutex<std::collections::HashSet<U256>>,
        /// The newest block's timestamp: far ahead of every test clock unless a test sets it.
        pub timestamp: Mutex<Option<u64>>,
        /// Fail the reads of the timestamp.
        pub failing_clock: Mutex<bool>,
    }

    #[async_trait]
    impl PublicStorage for MemoryStorage {
        async fn read(&self, _contract: U256, slots: &[U256]) -> eyre::Result<Vec<U256>> {
            *self.reads.lock().unwrap() += slots.len();
            let held = self.slots.lock().unwrap();
            Ok(slots
                .iter()
                .map(|slot| held.get(slot).copied().unwrap_or(U256::ZERO))
                .collect())
        }

        async fn nullifier_exists(&self, nullifier: U256) -> eyre::Result<bool> {
            Ok(self.nullifiers.lock().unwrap().contains(&nullifier))
        }

        async fn latest_timestamp(&self) -> eyre::Result<u64> {
            eyre::ensure!(!*self.failing_clock.lock().unwrap(), "the node is down");
            Ok(self.timestamp.lock().unwrap().unwrap_or(u64::MAX))
        }
    }

    impl MemoryStorage {
        /// Write a `DelayedPublicMutable` whose value is `value` from `changes_at` on and
        /// `before` until then.
        pub fn set(&self, slot: U256, changes_at: u64, before: &[U256], value: &[U256]) {
            let mut held = self.slots.lock().unwrap();
            held.insert(slot, U256::from(changes_at));
            for (offset, field) in before.iter().chain(value).enumerate() {
                held.insert(slot + U256::from(offset + 1), *field);
            }
        }
    }

    pub const REGISTRY: U256 = U256::from_limbs([0x1234, 0, 0, 0]);
    pub const VERSION: U256 =
        uint!(0x0000001700000000000000000000000000000000000000000000000000000000_U256);
    pub const NOW: u64 = 1_900_000_000;

    pub fn facts() -> ProofFacts {
        ProofFacts {
            version: VERSION,
            vk_hash: U256::from(0xaaaa),
            certificate_root: U256::from(0xc0de),
            circuit_root: U256::from(0xc1c1),
            current_date: NOW - 100,
        }
    }

    /// A registry that accepts `facts()`: not paused, the release and the key enabled, and both
    /// roots the latest of a registry that takes only the latest.
    pub fn accepting() -> Arc<MemoryStorage> {
        accepting_facts(facts())
    }

    /// A registry that accepts a proof of `facts`.
    pub fn accepting_facts(facts: ProofFacts) -> Arc<MemoryStorage> {
        let storage = Arc::new(MemoryStorage::default());
        let one = [U256::from(1)];
        let zero = [U256::ZERO];
        storage.set(
            map_slot(U256::from(VERSION_ENABLED), facts.version),
            1,
            &zero,
            &one,
        );
        storage.set(
            map_slot(
                map_slot(U256::from(ACCEPTED_VKS), facts.version),
                facts.vk_hash,
            ),
            1,
            &zero,
            &one,
        );
        for (registry, root) in [(1u64, facts.certificate_root), (2u64, facts.circuit_root)] {
            let registry = U256::from(registry);
            storage.set(
                map_slot(U256::from(CONFIG), registry),
                1,
                &[U256::ZERO; 2],
                &[U256::from(MODE_LATEST_ONLY), U256::ZERO],
            );
            storage.set(
                map_slot(U256::from(LATEST), registry),
                1,
                &[U256::ZERO; 2],
                &[root, U256::ZERO],
            );
            storage.set(
                map_slot(map_slot(U256::from(ROOTS), registry), root),
                1,
                &[U256::ZERO; 4],
                &[U256::from(1), U256::ZERO, U256::from(1), U256::ZERO],
            );
        }
        storage
    }

    async fn verdict(storage: &Arc<MemoryStorage>, facts: ProofFacts) -> Result<(), &'static str> {
        ZkPassportRegistry::new(storage.clone(), REGISTRY)
            .check(facts, NOW)
            .await
            .unwrap()
    }

    /// Values taken from `poseidon2HashWithSeparator` of `@aztec-labs/foundation`: the slot of
    /// `roots[1]`, and the registry's own state on the Aztec testnet is read with these slots
    /// (`registry_reads_the_testnet`).
    #[test]
    fn map_slots_follow_aztec_nr() {
        assert_eq!(
            map_slot(U256::from(ROOTS), U256::from(1)),
            uint!(0x26e8ccebee35072c040209eddd4291f824e264335d0469b4f73b777e201aab5b_U256)
        );
    }

    #[tokio::test]
    async fn a_proof_the_registry_accepts_passes() {
        assert_eq!(verdict(&accepting(), facts()).await, Ok(()));
    }

    #[tokio::test]
    async fn the_registry_refuses_what_it_does_not_know() {
        let storage = accepting();
        let unknown_key = ProofFacts {
            vk_hash: U256::from(0xbbbb),
            ..facts()
        };
        assert!(verdict(&storage, unknown_key)
            .await
            .unwrap_err()
            .contains("verification key"));
        let other_version = ProofFacts {
            version: VERSION + (U256::from(1) << 200),
            ..facts()
        };
        assert!(verdict(&storage, other_version)
            .await
            .unwrap_err()
            .contains("release"));
        let made_up_cert = ProofFacts {
            certificate_root: U256::from(0xdead),
            ..facts()
        };
        assert!(verdict(&storage, made_up_cert)
            .await
            .unwrap_err()
            .contains("certificate"));
        let made_up_circuit = ProofFacts {
            circuit_root: U256::from(0xdead),
            ..facts()
        };
        assert!(verdict(&storage, made_up_circuit)
            .await
            .unwrap_err()
            .contains("circuit registry"));
    }

    #[tokio::test]
    async fn a_paused_registry_and_a_revoked_root_refuse() {
        let storage = accepting();
        storage.set(U256::from(PAUSED), 1, &[U256::ZERO], &[U256::from(1)]);
        assert!(verdict(&storage, facts())
            .await
            .unwrap_err()
            .contains("paused"));

        let storage = accepting();
        let revoked = map_slot(
            map_slot(U256::from(ROOTS), U256::from(1)),
            facts().certificate_root,
        );
        storage.set(
            revoked,
            1,
            &[U256::ZERO; 4],
            &[U256::from(1), U256::from(1), U256::from(1), U256::ZERO],
        );
        assert!(verdict(&storage, facts())
            .await
            .unwrap_err()
            .contains("certificate"));
    }

    /// A scheduled change is not the current value until its timestamp: a key enabled for the
    /// future, or one about to be disabled, is read as the registry's private reads read it.
    #[tokio::test]
    async fn a_scheduled_change_applies_from_its_timestamp() {
        let facts = facts();
        let key = map_slot(
            map_slot(U256::from(ACCEPTED_VKS), facts.version),
            facts.vk_hash,
        );
        let (one, zero) = ([U256::from(1)], [U256::ZERO]);

        let storage = accepting();
        storage.set(key, NOW + 3_600, &zero, &one);
        assert!(verdict(&storage, facts)
            .await
            .unwrap_err()
            .contains("verification key"));

        let storage = accepting();
        storage.set(key, NOW + 3_600, &one, &zero);
        assert_eq!(verdict(&storage, facts).await, Ok(()));
        let storage = accepting();
        storage.set(key, NOW, &one, &zero);
        assert!(verdict(&storage, facts).await.is_err());
    }

    #[test]
    fn root_modes_follow_the_registry() {
        let root = U256::from(5);
        let other = U256::from(6);
        let status = |valid_from: u64, valid_to: u64| {
            [
                U256::from(1),
                U256::ZERO,
                U256::from(valid_from),
                U256::from(valid_to),
            ]
        };
        let cfg = |mode: u64, window: u64| [U256::from(mode), U256::from(window)];
        // Latest only, latest and previous.
        assert!(root_valid(
            &cfg(0, 0),
            &[root, other],
            &status(1, 0),
            root,
            100
        ));
        assert!(!root_valid(
            &cfg(0, 0),
            &[other, root],
            &status(1, 0),
            root,
            100
        ));
        assert!(root_valid(
            &cfg(1, 0),
            &[other, root],
            &status(1, 0),
            root,
            100
        ));
        // Valid at the timestamp: the interval, the end included.
        assert!(root_valid(
            &cfg(2, 0),
            &[other, other],
            &status(10, 20),
            root,
            20
        ));
        assert!(!root_valid(
            &cfg(2, 0),
            &[other, other],
            &status(10, 20),
            root,
            21
        ));
        assert!(!root_valid(
            &cfg(2, 0),
            &[other, other],
            &status(10, 20),
            root,
            9
        ));
        // Within a window past the end of the interval; the latest root bypasses it.
        assert!(root_valid(
            &cfg(3, 50),
            &[other, other],
            &status(10, 20),
            root,
            70
        ));
        assert!(!root_valid(
            &cfg(3, 50),
            &[other, other],
            &status(10, 20),
            root,
            71
        ));
        assert!(root_valid(
            &cfg(3, 50),
            &[root, other],
            &status(10, 20),
            root,
            5_000
        ));
        // Unknown mode, a root that does not exist.
        assert!(!root_valid(
            &cfg(9, 0),
            &[root, root],
            &status(1, 0),
            root,
            100
        ));
        let missing = [U256::ZERO, U256::ZERO, U256::ZERO, U256::ZERO];
        assert!(!root_valid(&cfg(0, 0), &[root, root], &missing, root, 100));
    }

    #[tokio::test]
    async fn values_are_read_once_a_minute() {
        let storage = accepting();
        let registry = ZkPassportRegistry::new(storage.clone(), REGISTRY);
        registry.check(facts(), NOW).await.unwrap().unwrap();
        let first = *storage.reads.lock().unwrap();
        // Three fields each for the pause, the release and the key; five for each configuration
        // and latest pair; nine for each root.
        assert_eq!(first, 3 * 3 + 2 * (5 + 5 + 9));
        registry.check(facts(), NOW).await.unwrap().unwrap();
        assert_eq!(*storage.reads.lock().unwrap(), first);
    }

    /// The registry's slot layout against the live Aztec testnet: the release 0.23.0 is enabled
    /// and a certificate root is set. `AZTEC_NODE_URL` names a testnet node and the registry is
    /// the one `verify.nr` names for it.
    /// `cargo test -p crisp -- --ignored registry_reads_the_testnet`
    #[tokio::test]
    #[ignore = "reads the Aztec testnet"]
    async fn registry_reads_the_testnet() {
        let url =
            std::env::var("AZTEC_NODE_URL").expect("AZTEC_NODE_URL names an Aztec testnet node");
        let registry = ZkPassportRegistry::new(
            Arc::new(NodeStorage::new(url).unwrap()),
            uint!(0x019de2b2c83e178733dce20707949a17ec3465caba6ccd24b3d861f151bf0f30_U256),
        );
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let values = registry
            .values(&[
                (U256::from(PAUSED), 1),
                (map_slot(U256::from(VERSION_ENABLED), VERSION), 1),
                (map_slot(U256::from(LATEST), U256::from(1)), 2),
            ])
            .await
            .unwrap();
        assert!(
            !flag(current(&values[0], 1, now)[0]),
            "the registry is paused"
        );
        assert!(
            flag(current(&values[1], 1, now)[0]),
            "circuits 0.23.0 are not enabled"
        );
        assert!(
            !current(&values[2], 2, now)[0].is_zero(),
            "no latest certificate root"
        );
    }
}

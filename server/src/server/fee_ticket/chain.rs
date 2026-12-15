// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

//! What the issuer reads from Aztec to size a ticket: how full a round's trees are, which sets the
//! gas of the transaction that adds to them, and what `CrispFpc` admits (its policy), which caps
//! the limits and prices them.
//!
//! Both are public storage, read through the node (`registry::PublicStorage`). The slots follow the
//! layouts the compilers gave the contracts (`crisp_aztec` `census_count` and `input_count`, maps of
//! the round id to a `u32`; `crisp_fpc` `policy`, a `DelayedPublicMutable<Policy>` of ten fields).

use super::registry::{current, map_slot, PublicStorage};
use alloy::primitives::U256;
use std::{
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, Instant},
};

/// The default slot of `CrispAztec`'s `census_count` (`FEE_CENSUS_COUNT_SLOT`); the server reads the
/// configured one, tests use this.
#[cfg(test)]
const CENSUS_COUNT: u64 = 22;
/// The default slot of `CrispAztec`'s `input_count` (`FEE_INPUT_COUNT_SLOT`).
#[cfg(test)]
const INPUT_COUNT: u64 = 26;
/// `CrispFpc`'s `policy`.
const POLICY: u64 = 3;
/// Fields of a packed `Policy`: the signer's four halves, the two gas caps, four fees.
const POLICY_FIELDS: usize = 10;
/// How long a policy read is believed. A new policy takes an hour to take effect.
const POLICY_TTL: Duration = Duration::from_secs(300);

/// The tree an action adds a leaf to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tree {
    /// A registration adds a census leaf.
    Census,
    /// A cast adds an input.
    Inputs,
}

/// What `CrispFpc` admits: a ticket's limits stay within it and its fees are what a ticket may cost.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Policy {
    pub max_l2_gas: u64,
    pub max_da_gas: u64,
    pub max_fee_per_l2_gas: u128,
    pub max_fee_per_da_gas: u128,
}

impl Policy {
    /// The most Fee Juice (wei) one ticket can cost at these limits.
    pub fn cost(&self, l2_gas: u64, da_gas: u64) -> u128 {
        u128::from(l2_gas) * self.max_fee_per_l2_gas + u128::from(da_gas) * self.max_fee_per_da_gas
    }
}

pub struct ChainView {
    storage: Arc<dyn PublicStorage>,
    crisp: U256,
    fpc: U256,
    /// The slots of `census_count` and `input_count`.
    count_slots: (u64, u64),
    /// `FEE_MAX_FEE_PER_L2_GAS` and `FEE_MAX_FEE_PER_DA_GAS`: the prices to count a ticket at,
    /// instead of the policy's.
    fee_override: (Option<u128>, Option<u128>),
    policy: Mutex<Option<(Instant, Policy)>>,
}

fn low(field: U256) -> u128 {
    u128::try_from(field & U256::from(u128::MAX)).unwrap_or(u128::MAX)
}

impl ChainView {
    pub fn new(
        storage: Arc<dyn PublicStorage>,
        crisp: U256,
        fpc: U256,
        count_slots: (u64, u64),
        fee_override: (Option<u128>, Option<u128>),
    ) -> Self {
        Self {
            storage,
            crisp,
            fpc,
            count_slots,
            fee_override,
            policy: Mutex::default(),
        }
    }

    /// `CrispAztec`, whose nullifiers a registration pushes.
    pub fn crisp(&self) -> U256 {
        self.crisp
    }

    /// The timestamp of the node's newest block.
    pub async fn latest_timestamp(&self) -> eyre::Result<u64> {
        self.storage.latest_timestamp().await
    }

    /// Whether a siloed nullifier is in the nullifier tree.
    pub async fn nullifier_exists(&self, nullifier: U256) -> eyre::Result<bool> {
        self.storage.nullifier_exists(nullifier).await
    }

    /// The leaves a round's tree holds: the index the next action adds at.
    pub async fn next_index(&self, tree: Tree, round_id: U256) -> eyre::Result<u32> {
        let base = match tree {
            Tree::Census => self.count_slots.0,
            Tree::Inputs => self.count_slots.1,
        };
        let slot = map_slot(U256::from(base), round_id);
        let value = self.storage.read(self.crisp, &[slot]).await?[0];
        u32::try_from(value)
            .map_err(|_| eyre::eyre!("a tree of the round holds more leaves than a u32"))
    }

    /// The policy in effect at `now`, read from `CrispFpc`'s public storage and kept for five
    /// minutes. The all-zero policy of a fee payer that has none yet is an error: nothing is
    /// sponsored, so nothing should be issued.
    pub async fn policy(&self, now: u64) -> eyre::Result<Policy> {
        if let Some((at, policy)) = *self.policy.lock().unwrap_or_else(PoisonError::into_inner) {
            if at.elapsed() < POLICY_TTL {
                return Ok(policy);
            }
        }
        let slots: Vec<U256> = (0..=2 * POLICY_FIELDS as u64)
            .map(|offset| U256::from(POLICY + offset))
            .collect();
        let packed = self.storage.read(self.fpc, &slots).await?;
        let fields = current(&packed, POLICY_FIELDS, now);
        let policy = Policy {
            max_l2_gas: u64::try_from(fields[4])?,
            max_da_gas: u64::try_from(fields[5])?,
            max_fee_per_l2_gas: self.fee_override.0.unwrap_or_else(|| low(fields[6])),
            max_fee_per_da_gas: self.fee_override.1.unwrap_or_else(|| low(fields[7])),
        };
        eyre::ensure!(
            policy.max_l2_gas > 0 && policy.max_da_gas > 0,
            "the fee payer has no policy in effect: it sponsors nothing yet"
        );
        *self.policy.lock().unwrap_or_else(PoisonError::into_inner) =
            Some((Instant::now(), policy));
        Ok(policy)
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::server::fee_ticket::registry::tests::MemoryStorage;

    pub const CRISP: U256 = U256::from_limbs([0xc415, 0, 0, 0]);
    pub const FPC: U256 = U256::from_limbs([0xf9c, 0, 0, 0]);
    /// The round whose trees `chain` fills.
    pub const ROUND_ID: u64 = 5;

    /// A chain with a policy of the given caps in effect, and the trees of round `ROUND_ID` at the counts given.
    pub fn chain(
        policy: Policy,
        census: u32,
        inputs: u32,
        fee_override: (Option<u128>, Option<u128>),
    ) -> (Arc<MemoryStorage>, ChainView) {
        let storage = Arc::new(MemoryStorage::default());
        let mut fields = vec![U256::ZERO; POLICY_FIELDS];
        fields[4] = U256::from(policy.max_l2_gas);
        fields[5] = U256::from(policy.max_da_gas);
        fields[6] = U256::from(policy.max_fee_per_l2_gas);
        fields[7] = U256::from(policy.max_fee_per_da_gas);
        // Written as `schedule_value_change` left it: from timestamp 1, the old value zero.
        storage.set(
            storage_policy_slot(),
            1,
            &vec![U256::ZERO; POLICY_FIELDS],
            &fields,
        );
        for (base, count) in [(CENSUS_COUNT, census), (INPUT_COUNT, inputs)] {
            storage.slots.lock().unwrap().insert(
                map_slot(U256::from(base), U256::from(ROUND_ID)),
                U256::from(count),
            );
        }
        let view = ChainView::new(
            storage.clone(),
            CRISP,
            FPC,
            (CENSUS_COUNT, INPUT_COUNT),
            fee_override,
        );
        (storage, view)
    }

    fn storage_policy_slot() -> U256 {
        U256::from(POLICY)
    }

    pub fn policy() -> Policy {
        Policy {
            max_l2_gas: 6_500_000,
            max_da_gas: 2_560,
            max_fee_per_l2_gas: 3_000_000_000_000,
            max_fee_per_da_gas: 1_000_000_000,
        }
    }

    // `MemoryStorage` answers every contract the same: the test chain keeps both in one map, which
    // is fine because the slots it uses do not overlap (the policy sits at 3..24, the counts at hashed slots).

    #[tokio::test]
    async fn the_policy_and_the_counts_are_read_from_storage() {
        let (_, view) = chain(policy(), 12, 7, (None, None));
        assert_eq!(view.policy(1_900_000_000).await.unwrap(), policy());
        assert_eq!(
            view.next_index(Tree::Census, U256::from(ROUND_ID))
                .await
                .unwrap(),
            12
        );
        assert_eq!(
            view.next_index(Tree::Inputs, U256::from(ROUND_ID))
                .await
                .unwrap(),
            7
        );
        // A round with nothing in it.
        assert_eq!(
            view.next_index(Tree::Census, U256::from(26)).await.unwrap(),
            0
        );
    }

    #[tokio::test]
    async fn the_prices_may_be_set_by_the_operator() {
        let (_, view) = chain(policy(), 0, 0, (Some(5), None));
        let read = view.policy(1_900_000_000).await.unwrap();
        assert_eq!(read.max_fee_per_l2_gas, 5);
        assert_eq!(read.max_fee_per_da_gas, 1_000_000_000);
        assert_eq!(read.cost(10, 3), 50 + 3_000_000_000);
    }

    #[tokio::test]
    async fn a_fee_payer_without_a_policy_issues_nothing() {
        let storage = Arc::new(MemoryStorage::default());
        let view = ChainView::new(
            storage,
            CRISP,
            FPC,
            (CENSUS_COUNT, INPUT_COUNT),
            (None, None),
        );
        assert!(view.policy(1_900_000_000).await.is_err());
    }

    /// The layout against the live Aztec testnet: `CrispFpc` v3's policy (5M L2 gas) and the census
    /// of a round of the live `CrispAztec`. `AZTEC_NODE_URL` names the node.
    /// `cargo test -p crisp -- --ignored chain_reads_the_testnet`
    #[tokio::test]
    #[ignore = "reads the Aztec testnet"]
    async fn chain_reads_the_testnet() {
        use crate::server::fee_ticket::registry::NodeStorage;
        let url =
            std::env::var("AZTEC_NODE_URL").expect("AZTEC_NODE_URL names an Aztec testnet node");
        let fpc = std::env::var("FEE_FPC_ADDRESS").expect("FEE_FPC_ADDRESS names the CrispFpc");
        let crisp = std::env::var("AZTEC_CONTRACT_ADDRESS")
            .expect("AZTEC_CONTRACT_ADDRESS names the CrispAztec");
        let parse =
            |value: String| U256::from_str_radix(value.trim_start_matches("0x"), 16).unwrap();
        let view = ChainView::new(
            Arc::new(NodeStorage::new(url).unwrap()),
            parse(crisp),
            parse(fpc),
            (
                std::env::var("FEE_CENSUS_COUNT_SLOT")
                    .map_or(CENSUS_COUNT, |slot| slot.parse().unwrap()),
                std::env::var("FEE_INPUT_COUNT_SLOT")
                    .map_or(INPUT_COUNT, |slot| slot.parse().unwrap()),
            ),
            (None, None),
        );
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let policy = view.policy(now).await.unwrap();
        println!("policy {policy:?}");
        assert!(policy.max_l2_gas >= 1_000_000 && policy.max_fee_per_l2_gas > 1_000_000_000);
        // `FEE_ROUND_ID`: the round to read (its id without the Interfold's address), 25 by default.
        let round: u64 = std::env::var("FEE_ROUND_ID").map_or(25, |id| id.parse().unwrap());
        let census = view
            .next_index(Tree::Census, U256::from(round))
            .await
            .unwrap();
        let inputs = view
            .next_index(Tree::Inputs, U256::from(round))
            .await
            .unwrap();
        println!("round {round}: census {census}, inputs {inputs}");
    }

    /// The node's nullifier tree against a nullifier of a real transaction (`FEE_TEST_NULLIFIER`, siloed:
    /// one a ticket spent) and one that is not there.
    #[tokio::test]
    #[ignore = "reads the Aztec testnet"]
    async fn the_node_knows_a_spent_nullifier() {
        use crate::server::fee_ticket::registry::NodeStorage;
        let url =
            std::env::var("AZTEC_NODE_URL").expect("AZTEC_NODE_URL names an Aztec testnet node");
        let spent = std::env::var("FEE_TEST_NULLIFIER")
            .expect("FEE_TEST_NULLIFIER is a siloed nullifier on chain");
        let node = NodeStorage::new(url).unwrap();
        let spent = U256::from_str_radix(spent.trim_start_matches("0x"), 16).unwrap();
        assert!(node.nullifier_exists(spent).await.unwrap());
        assert!(!node.nullifier_exists(spent + U256::from(1)).await.unwrap());
    }
}

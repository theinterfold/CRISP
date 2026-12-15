// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

//! The gas limits a ticket signs, sized to the action.
//!
//! A ticket pays for a transaction of exactly the limits it carries, so what an issuer signs bounds
//! what a ticket can cost. An action's cost is a fixed part and a part linear in the hashes it
//! computes in the tree it adds to. Measured on the live testnet `CrispAztec` (L2 gas = fee / price;
//! `extensions/aztec/contracts/crisp_fpc/README.md` "Sizing"):
//!
//! - `register*`: `787 793 + 271 251·h`, `h` the number of one bits of the census index (`lean_insert`);
//! - `cast`: `794 684 + 275 580` for the first hash and `270 834` for each further one, `h` the
//!   trailing one bits of the input index (`lazy_insert`).
//!
//! Both are bounded above by `800 000 + 276 000·h`, which is then given a 20 % margin. At the worst
//! index (`h = 16`) that is 6.26 M, under the policy's 6.5 M. The DA gas is 832 (register) or 928
//! (cast) at index zero, `+64` for each zero bit of a register index below the tree's depth, and
//! `+64` for the ticket's nullifier.
//!
//! Between the issue and the inclusion other transactions add leaves, and the index moves. The
//! limits therefore cover the dearest index in the next [`INDEX_SLACK`] leaves, not only the
//! current one; a transaction that finds more hashes than that runs out of gas in its public part
//! (it is still paid for, and its ticket is spent), so the slack is configurable.

use super::chain::{Policy, Tree};

/// Both trees have 16 levels.
const DEPTH: u32 = 16;
const FIXED_L2: u64 = 800_000;
const PER_HASH_L2: u64 = 276_000;
/// The model's margin, in percent.
const MARGIN_PERCENT: u64 = 20;
const FIXED_DA: u64 = 1_200;
const PER_ZERO_BIT_DA: u64 = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub l2_gas: u64,
    pub da_gas: u64,
}

fn hashes(tree: Tree, index: u32) -> u32 {
    match tree {
        Tree::Census => (index & 0xffff).count_ones(),
        Tree::Inputs => index.trailing_ones().min(DEPTH),
    }
}

fn zero_bits(index: u32) -> u32 {
    DEPTH - (index & 0xffff).count_ones()
}

/// The limits of an action that adds a leaf at `index` or at any of the next `slack` indices,
/// within the policy.
pub fn limits(tree: Tree, index: u32, slack: u32, policy: &Policy) -> Limits {
    let window = index..=index.saturating_add(slack).min((1 << DEPTH) - 1).max(index);
    let hashes = window
        .clone()
        .map(|index| hashes(tree, index))
        .max()
        .unwrap_or(0);
    let zeros = window.map(zero_bits).max().unwrap_or(0);
    let l2 = (FIXED_L2 + PER_HASH_L2 * u64::from(hashes)) * (100 + MARGIN_PERCENT) / 100;
    let da = match tree {
        Tree::Census => FIXED_DA + PER_ZERO_BIT_DA * u64::from(zeros),
        Tree::Inputs => FIXED_DA,
    };
    Limits {
        l2_gas: l2.min(policy.max_l2_gas),
        da_gas: da.min(policy.max_da_gas),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::fee_ticket::chain::tests::policy;

    #[test]
    fn the_model_bounds_what_was_measured() {
        let policy = policy();
        // The measured costs at the extremes of both trees (README "Sizing").
        for (tree, index, measured) in [
            (Tree::Census, 0, 787_793),
            (Tree::Census, 65_535, 787_793 + 16 * 271_251),
            (Tree::Inputs, 0, 794_684),
            (Tree::Inputs, 65_535, 794_684 + 275_580 + 15 * 270_834),
        ] {
            let l2 = limits(tree, index, 0, &policy).l2_gas;
            assert!(
                l2 >= measured && l2 <= policy.max_l2_gas,
                "{tree:?} {index}: {l2} vs {measured}"
            );
        }
        // A cheap action asks for little, the worst for the model's maximum under the policy.
        assert_eq!(limits(Tree::Census, 0, 0, &policy).l2_gas, 960_000);
        assert_eq!(limits(Tree::Census, 65_535, 0, &policy).l2_gas, 6_259_200);
        assert_eq!(limits(Tree::Inputs, 0, 0, &policy).l2_gas, 960_000);
    }

    #[test]
    fn the_limits_stay_within_the_policy_and_the_da_gas_follows_the_zero_bits() {
        let tight = Policy {
            max_l2_gas: 2_000_000,
            max_da_gas: 1_000,
            ..policy()
        };
        let capped = limits(Tree::Census, 65_535, 0, &tight);
        assert_eq!((capped.l2_gas, capped.da_gas), (2_000_000, 1_000));
        let wide = policy();
        assert_eq!(limits(Tree::Census, 65_535, 0, &wide).da_gas, 1_200);
        assert_eq!(limits(Tree::Census, 0, 0, &wide).da_gas, 1_200 + 16 * 64);
        assert_eq!(limits(Tree::Inputs, 7, 0, &wide).da_gas, 1_200);
    }

    /// An index near a carry costs more a few leaves on: the limits cover the leaves added meanwhile.
    #[test]
    fn the_limits_cover_the_leaves_added_before_inclusion() {
        let policy = policy();
        // Index 7 has three trailing ones; 8..=15 reaches 15 with four; 15 has four.
        let now = limits(Tree::Inputs, 8, 0, &policy).l2_gas;
        let later = limits(Tree::Inputs, 8, 7, &policy).l2_gas;
        assert!(later > now);
        assert_eq!(later, limits(Tree::Inputs, 15, 0, &policy).l2_gas);
        // A census index of 8 has one bit set; 8..=15 reaches 15 with four.
        assert!(
            limits(Tree::Census, 8, 7, &policy).l2_gas > limits(Tree::Census, 8, 0, &policy).l2_gas
        );
        // A full tree stays at its depth.
        assert_eq!(
            limits(Tree::Census, 65_535, 1_000, &policy),
            limits(Tree::Census, 65_535, 0, &policy)
        );
    }
}

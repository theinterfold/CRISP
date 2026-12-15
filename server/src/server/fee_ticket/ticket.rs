// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

//! The ticket `CrispFpc.sponsor` takes, and its signature.
//!
//! The digest is byte for byte the one of `extensions/aztec/contracts/crisp_fpc/src/ticket.nr` and
//! `extensions/aztec/sdk/src/fpc-ticket.ts`: SHA-256 of nine 32-byte big-endian words,
//! `tag ‖ fpc ‖ L1 chain id ‖ rollup version ‖ account ‖ ticket id ‖ expires at ‖ max L2 gas ‖ max DA gas`.
//! The gas limits are signed: a ticket pays for a transaction of exactly those limits, so a ticket
//! cannot be spent on a dearer transaction than the action it was issued for. The contract
//! verifies a bare secp256k1 signature, so the signature is `r ‖ s` with `s` in the lower half of
//! the curve order and no recovery byte.

use super::poseidon2::{self, FIELD_MODULUS};
use alloy::{
    primitives::{uint, B256, U256},
    signers::{local::PrivateKeySigner, SignerSync},
};
use sha2::{Digest, Sha256};

/// `"crisp-fpc-ticket-v2"` as a big-endian integer: the first word of the preimage.
pub const TICKET_TAG: U256 = uint!(0x63726973702d6670632d7469636b65742d7632_U256);

/// Domain of the nullifier that marks a ticket spent (`TICKET_NULLIFIER_DOMAIN` of `ticket.nr`).
const TICKET_NULLIFIER_DOMAIN: U256 = uint!(0x63726973702d6670632d6e756c6c_U256);
/// `DOM_SEP__SILOED_NULLIFIER` of the Aztec protocol circuits.
const SILOED_NULLIFIER_SEPARATOR: u32 = 57_496_191;

/// What the kernel makes of a nullifier a contract pushes: it is siloed by the contract's address,
/// and the siloed value is what the nullifier tree holds.
pub fn siloed_nullifier(contract: U256, nullifier: U256) -> U256 {
    poseidon2::hash_with_separator(&[contract, nullifier], SILOED_NULLIFIER_SEPARATOR)
}

/// The nullifier in the tree of the transaction that spends ticket `ticket_id` at the fee payer `fpc`
/// (`ticket_nullifier` of `ticket.nr`, siloed): the issuer checks it to learn whether a ticket was used.
pub fn spent_ticket_nullifier(fpc: U256, ticket_id: U256) -> U256 {
    siloed_nullifier(fpc, poseidon2::hash(&[TICKET_NULLIFIER_DOMAIN, ticket_id]))
}

/// Tickets expire on these boundaries, in seconds: a precise `expires_at` would single out one
/// transaction among the others of the pool.
pub const EXPIRY_GRANULARITY: u64 = 600;

/// What one ticket is bound to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TicketFacts {
    /// The `CrispFpc` that pays.
    pub fpc: U256,
    /// The L1 chain the rollup settles on.
    pub chain_id: u64,
    /// The rollup version.
    pub rollup_version: u64,
    /// The account that sends the transaction.
    pub account: U256,
    pub ticket_id: U256,
    pub expires_at: u64,
    /// The gas limits the transaction must declare.
    pub max_l2_gas: u64,
    pub max_da_gas: u64,
}

impl TicketFacts {
    /// What the operator signs.
    pub fn digest(&self) -> B256 {
        let words = [
            TICKET_TAG,
            self.fpc,
            U256::from(self.chain_id),
            U256::from(self.rollup_version),
            self.account,
            self.ticket_id,
            U256::from(self.expires_at),
            U256::from(self.max_l2_gas),
            U256::from(self.max_da_gas),
        ];
        let mut hasher = Sha256::new();
        for word in words {
            hasher.update(word.to_be_bytes::<32>());
        }
        B256::from_slice(&hasher.finalize())
    }
}

/// A signed ticket as the route answers it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IssuedTicket {
    pub ticket_id: U256,
    pub expires_at: u64,
    pub max_l2_gas: u64,
    pub max_da_gas: u64,
    pub signature: [u8; 64],
}

/// `expires_at` of a ticket issued at `now` and valid for about `ttl_seconds`: the instant rounded
/// down to a multiple of [`EXPIRY_GRANULARITY`]. Its real lifetime is `ttl_seconds` less up to ten
/// minutes, so the TTL must leave room for that and for the time to prove.
pub fn rounded_expiry(now: u64, ttl_seconds: u64) -> u64 {
    let at = now.saturating_add(ttl_seconds);
    at - at % EXPIRY_GRANULARITY
}

/// 31 random bytes, so that the id is below the field modulus; never zero.
fn random_ticket_id() -> U256 {
    loop {
        let mut bytes = [0u8; 32];
        bytes[1..].copy_from_slice(&rand::random::<[u8; 31]>());
        let id = U256::from_be_bytes(bytes);
        if !id.is_zero() {
            return id;
        }
    }
}

/// The operator key that signs tickets.
pub struct TicketSigner {
    signer: PrivateKeySigner,
}

impl TicketSigner {
    pub fn new(signer: PrivateKeySigner) -> Self {
        Self { signer }
    }

    /// The address of the key.
    #[cfg(test)]
    pub fn address(&self) -> alloy::primitives::Address {
        self.signer.address()
    }

    /// The uncompressed public key, `x ‖ y`: what the policy of `CrispFpc` holds, in halves.
    pub fn public_key(&self) -> [u8; 64] {
        let point = self
            .signer
            .credential()
            .verifying_key()
            .to_encoded_point(false);
        point.as_bytes()[1..]
            .try_into()
            .expect("an uncompressed point is a tag and two 32-byte coordinates")
    }

    /// Sign a fresh ticket of the facts given, with a new random id (the `ticket_id` of `facts` is
    /// replaced). The server keeps no copy of the id, only the siloed nullifier the ticket spends
    /// (`spent_ticket_nullifier`, in the ledger): enough to ask the chain whether it was used.
    pub fn issue(&self, facts: TicketFacts) -> eyre::Result<IssuedTicket> {
        let facts = TicketFacts {
            ticket_id: random_ticket_id(),
            ..facts
        };
        debug_assert!(facts.ticket_id < FIELD_MODULUS);
        self.sign(&facts)
    }

    pub fn sign(&self, facts: &TicketFacts) -> eyre::Result<IssuedTicket> {
        let signature = self
            .signer
            .sign_hash_sync(&facts.digest())
            .map_err(|error| eyre::eyre!("failed to sign a fee ticket: {error}"))?;
        // alloy normalizes `s`; the contract rejects a signature that is not, so never hand one out.
        eyre::ensure!(
            signature.normalize_s().is_none(),
            "the fee ticket signature is not normalized"
        );
        let mut rs = [0u8; 64];
        rs[..32].copy_from_slice(&signature.r().to_be_bytes::<32>());
        rs[32..].copy_from_slice(&signature.s().to_be_bytes::<32>());
        Ok(IssuedTicket {
            ticket_id: facts.ticket_id,
            expires_at: facts.expires_at,
            max_l2_gas: facts.max_l2_gas,
            max_da_gas: facts.max_da_gas,
            signature: rs,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::primitives::{b256, Address, Signature};

    fn template() -> TicketFacts {
        TicketFacts {
            ticket_id: U256::ZERO,
            expires_at: 1_900_000_200,
            ..pinned()
        }
    }

    fn pinned() -> TicketFacts {
        TicketFacts {
            fpc: U256::from(0x1111),
            chain_id: 11_155_111,
            rollup_version: 679_261_766,
            account: U256::from(0x2222),
            ticket_id: U256::from(0x33),
            expires_at: 1_900_000_000,
            max_l2_gas: 5_000_000,
            max_da_gas: 8_192,
        }
    }

    /// The vector pinned in `ticket.nr` and `sdk/tests/fpc.test.ts`.
    #[test]
    fn the_digest_is_the_pinned_cross_language_value() {
        assert_eq!(
            pinned().digest(),
            b256!("0xa606952396760cd99485ffd5c3d2b3c2451b404377283c6b4126738ab7c9b6a2")
        );
    }

    /// Values of `poseidon2Hash` / `poseidon2HashWithSeparator` of `@aztec-labs/foundation` for ticket
    /// id 0x33 at the fee payer 0x1111.
    #[test]
    fn the_spent_ticket_nullifier_is_what_the_contract_pushes() {
        assert_eq!(
            spent_ticket_nullifier(U256::from(0x1111), U256::from(0x33)),
            uint!(0x0552878ccd5078b7994ce55039849075cd510740b24aee7be6a32cb5772d33fe_U256)
        );
        assert_ne!(
            spent_ticket_nullifier(U256::from(0x1112), U256::from(0x33)),
            spent_ticket_nullifier(U256::from(0x1111), U256::from(0x33))
        );
    }

    #[test]
    fn the_tag_is_the_ascii_of_the_ticket_version() {
        let ascii = b"crisp-fpc-ticket-v2";
        let mut word = [0u8; 32];
        word[32 - ascii.len()..].copy_from_slice(ascii);
        assert_eq!(TICKET_TAG, U256::from_be_bytes(word));
    }

    #[test]
    fn every_field_of_the_ticket_changes_the_digest() {
        let base = pinned();
        let variants = [
            TicketFacts {
                fpc: U256::from(1),
                ..base
            },
            TicketFacts {
                chain_id: 1,
                ..base
            },
            TicketFacts {
                rollup_version: 1,
                ..base
            },
            TicketFacts {
                account: U256::from(1),
                ..base
            },
            TicketFacts {
                ticket_id: U256::from(1),
                ..base
            },
            TicketFacts {
                expires_at: 1,
                ..base
            },
            TicketFacts {
                max_l2_gas: 1,
                ..base
            },
            TicketFacts {
                max_da_gas: 1,
                ..base
            },
        ];
        for variant in variants {
            assert_ne!(variant.digest(), base.digest());
        }
    }

    #[test]
    fn a_ticket_is_signed_low_s_by_the_key_and_has_a_fresh_31_byte_id() {
        let signer = TicketSigner::new(PrivateKeySigner::random());
        let one = signer.issue(template()).unwrap();
        let two = signer.issue(template()).unwrap();
        assert_ne!(one.ticket_id, two.ticket_id);
        assert!(one.ticket_id < (U256::from(1) << 248));
        assert!(!one.ticket_id.is_zero());

        let facts = TicketFacts {
            ticket_id: one.ticket_id,
            ..TicketFacts {
                fpc: U256::from(0x1111),
                chain_id: 11_155_111,
                rollup_version: 679_261_766,
                account: U256::from(0x2222),
                ticket_id: U256::ZERO,
                expires_at: 1_900_000_200,
                max_l2_gas: 5_000_000,
                max_da_gas: 8_192,
            }
        };
        // Low s: the contract takes no other. The signature recovers to the key's address, for the
        // account it was made for and no other.
        let s_half = U256::from_be_slice(&one.signature[32..]);
        let order_half =
            uint!(0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0_U256);
        assert!(s_half <= order_half);
        let recovers = |digest: &B256| {
            [27u8, 28u8].into_iter().find_map(|v| {
                let mut bytes = one.signature.to_vec();
                bytes.push(v);
                Signature::from_raw(&bytes)
                    .ok()?
                    .recover_address_from_prehash(digest)
                    .ok()
                    .filter(|address| *address == signer.address())
            })
        };
        assert_eq!(recovers(&facts.digest()), Some(signer.address()));
        let other = TicketFacts {
            account: U256::from(0x2223),
            ..facts
        };
        assert_eq!(recovers(&other.digest()), None);
        // The published key is the one behind the address.
        let hash = alloy::primitives::keccak256(signer.public_key());
        assert_eq!(Address::from_slice(&hash[12..]), signer.address());
    }

    #[test]
    fn the_expiry_is_rounded_down_to_ten_minutes() {
        assert_eq!(rounded_expiry(1_000_000, 1_500), 1_001_400);
        assert_eq!(rounded_expiry(1_000_000, 1_500) % 600, 0);
        // The lifetime left is the TTL less up to ten minutes, never more.
        for now in [1_000_000u64, 1_000_001, 1_000_299, 1_000_599, 1_000_600] {
            let expiry = rounded_expiry(now, 1_500);
            assert!(expiry <= now + 1_500 && expiry + 600 > now + 1_500);
        }
        assert_eq!(rounded_expiry(u64::MAX, 10) % 600, 0);
    }
}

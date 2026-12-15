// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

//! What the issuer has handed out, kept in the server's database so that every limit survives a
//! restart and holds across the workers of one process.
//!
//! Three counters, all moved by one transaction, so a ticket is either counted against all of them
//! or issued against none:
//!
//! - the tickets of one credential in one round: a staging pass tag (cast), or a unique identifier
//!   of a ZKPassport proof (register);
//! - the budget units of the round;
//! - the budget units of the UTC day.
//!
//! The ledger holds counts and credentials, never an account, a ticket id or a caller address.
//! A credential is a tag or a scoped nullifier, which the voter reveals to the server only for this
//! purpose.

use alloy::primitives::{B256, U256};
use sled::{
    transaction::{ConflictableTransactionError, TransactionError, Transactional},
    Db, Tree,
};

const SECONDS_PER_DAY: u64 = 86_400;
/// Days of budget counters that are kept: the budget is per day, the rest is history.
const DAYS_KEPT: u64 = 30;

/// What a credential is, so that a tag and an identifier of equal bytes cannot share a counter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Credential {
    /// The tag of an accepted staging pass.
    Pass(B256),
    /// The scoped nullifier (unique identifier) of a ZKPassport proof.
    Identifier(B256),
}

impl Credential {
    fn key(self, e3_id: U256) -> [u8; 65] {
        let (kind, value) = match self {
            Self::Pass(tag) => (0u8, tag),
            Self::Identifier(identifier) => (1u8, identifier),
        };
        let mut key = [0u8; 65];
        key[..32].copy_from_slice(&e3_id.to_be_bytes::<32>());
        key[32] = kind;
        key[33..].copy_from_slice(value.as_slice());
        key
    }
}

/// One ticket to count.
#[derive(Clone, Copy, Debug)]
pub struct Claim {
    pub e3_id: U256,
    pub credential: Credential,
    /// The most tickets this credential may have in the round.
    pub credential_limit: u32,
    /// Budget units this ticket costs.
    pub cost: u64,
    pub round_budget: u64,
    pub daily_budget: u64,
    /// Unix seconds now: its UTC day is the day the ticket is counted in.
    pub now: u64,
}

/// Why a ticket was not counted. Each is a 429.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The credential has had all the tickets it may have.
    CredentialLimit,
    /// The round's budget is spent.
    RoundBudget,
    /// The day's budget is spent.
    DailyBudget,
}

#[derive(Clone)]
pub struct FeeLedger {
    /// Tickets per credential, keyed by round, kind and credential.
    credentials: Tree,
    /// Budget units per round, keyed by round.
    rounds: Tree,
    /// Budget units per UTC day, keyed by the day number.
    days: Tree,
}

fn count(value: Option<&[u8]>) -> u64 {
    value
        .and_then(|bytes| <[u8; 8]>::try_from(bytes).ok())
        .map_or(0, u64::from_be_bytes)
}

impl FeeLedger {
    pub fn open(db: &Db) -> sled::Result<Self> {
        Ok(Self {
            credentials: db.open_tree("fee-ticket-credentials")?,
            rounds: db.open_tree("fee-ticket-round-budgets")?,
            days: db.open_tree("fee-ticket-day-budgets")?,
        })
    }

    /// Whether a ticket of `cost` fits the budgets of the round and the day. A read, for refusing
    /// before work is done: `take` decides.
    pub fn has_budget(
        &self,
        e3_id: U256,
        cost: u64,
        round_budget: u64,
        daily_budget: u64,
        now: u64,
    ) -> sled::Result<Result<(), Refusal>> {
        let round = count(self.rounds.get(e3_id.to_be_bytes::<32>())?.as_deref());
        if round.saturating_add(cost) > round_budget {
            return Ok(Err(Refusal::RoundBudget));
        }
        let day = count(
            self.days
                .get((now / SECONDS_PER_DAY).to_be_bytes())?
                .as_deref(),
        );
        if day.saturating_add(cost) > daily_budget {
            return Ok(Err(Refusal::DailyBudget));
        }
        Ok(Ok(()))
    }

    /// Count one ticket, or say why not. The three counters change together or not at all.
    pub fn take(&self, claim: Claim) -> sled::Result<Result<(), Refusal>> {
        let credential_key = claim.credential.key(claim.e3_id);
        let round_key = claim.e3_id.to_be_bytes::<32>();
        let day = claim.now / SECONDS_PER_DAY;
        let outcome = (&self.credentials, &self.rounds, &self.days).transaction(
            |(credentials, rounds, days)| {
                let held = count(credentials.get(credential_key)?.as_deref());
                if held >= u64::from(claim.credential_limit) {
                    return Ok(Err(Refusal::CredentialLimit));
                }
                let round = count(rounds.get(round_key)?.as_deref());
                let round_total = round.saturating_add(claim.cost);
                if round_total > claim.round_budget {
                    return Ok(Err(Refusal::RoundBudget));
                }
                let today = count(days.get(day.to_be_bytes())?.as_deref());
                let day_total = today.saturating_add(claim.cost);
                if day_total > claim.daily_budget {
                    return Ok(Err(Refusal::DailyBudget));
                }
                credentials.insert(&credential_key[..], &(held + 1).to_be_bytes())?;
                rounds.insert(&round_key[..], &round_total.to_be_bytes())?;
                days.insert(&day.to_be_bytes()[..], &day_total.to_be_bytes())?;
                Ok::<_, ConflictableTransactionError<()>>(Ok(()))
            },
        );
        let outcome = match outcome {
            Ok(outcome) => outcome,
            Err(TransactionError::Storage(error)) => return Err(error),
            Err(TransactionError::Abort(())) => unreachable!("the transaction never aborts"),
        };
        if outcome.is_ok() {
            // A ticket is on its way to the caller: its count must not be lost to a crash.
            self.credentials.flush()?;
            self.rounds.flush()?;
            self.days.flush()?;
        }
        Ok(outcome)
    }

    /// The tickets issued so far for a credential.
    #[cfg(test)]
    pub fn issued(&self, e3_id: U256, credential: Credential) -> sled::Result<u64> {
        Ok(count(
            self.credentials.get(credential.key(e3_id))?.as_deref(),
        ))
    }

    /// Drop the credentials and the budget of a finished round, and the days that no budget needs
    /// any more. The daily budget of today stays: it is not the round's.
    pub fn forget_round(&self, e3_id: U256, now: u64) -> sled::Result<()> {
        let prefix = e3_id.to_be_bytes::<32>();
        for entry in self.credentials.scan_prefix(prefix) {
            self.credentials.remove(entry?.0)?;
        }
        self.rounds.remove(prefix)?;
        let oldest = (now / SECONDS_PER_DAY).saturating_sub(DAYS_KEPT);
        for entry in self.days.range(..oldest.to_be_bytes()) {
            self.days.remove(entry?.0)?;
        }
        self.credentials.flush()?;
        self.rounds.flush()?;
        self.days.flush()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROUND: U256 = U256::from_limbs([7, 0, 0, 0]);
    const NOW: u64 = 1_900_000_000;

    fn ledger() -> FeeLedger {
        FeeLedger::open(&sled::Config::new().temporary(true).open().unwrap()).unwrap()
    }

    fn claim(credential: Credential) -> Claim {
        Claim {
            e3_id: ROUND,
            credential,
            credential_limit: 3,
            cost: 3,
            round_budget: 300,
            daily_budget: 3_000,
            now: NOW,
        }
    }

    fn pass(byte: u8) -> Credential {
        Credential::Pass(B256::repeat_byte(byte))
    }

    #[test]
    fn a_credential_gets_its_tickets_and_no_more() {
        let ledger = ledger();
        for _ in 0..3 {
            assert_eq!(ledger.take(claim(pass(1))).unwrap(), Ok(()));
        }
        assert_eq!(
            ledger.take(claim(pass(1))).unwrap(),
            Err(Refusal::CredentialLimit)
        );
        // Another credential is not touched by it.
        assert_eq!(ledger.take(claim(pass(2))).unwrap(), Ok(()));
        // A tag and an identifier of the same bytes are two credentials.
        let identifier = Credential::Identifier(B256::repeat_byte(1));
        assert_eq!(ledger.take(claim(identifier)).unwrap(), Ok(()));
        assert_eq!(ledger.issued(ROUND, pass(1)).unwrap(), 3);
        assert_eq!(ledger.issued(ROUND, identifier).unwrap(), 1);
        // The same credential in another round starts again.
        let other = Claim {
            e3_id: ROUND + U256::from(1),
            ..claim(pass(1))
        };
        assert_eq!(ledger.take(other).unwrap(), Ok(()));
    }

    #[test]
    fn a_refused_ticket_counts_against_nothing() {
        let ledger = ledger();
        let tight = Claim {
            round_budget: 6,
            ..claim(pass(1))
        };
        assert_eq!(ledger.take(tight).unwrap(), Ok(()));
        assert_eq!(ledger.take(tight).unwrap(), Ok(()));
        // The round is at 6 of 6: the third refuses on the budget, not on the credential's limit.
        assert_eq!(ledger.take(tight).unwrap(), Err(Refusal::RoundBudget));
        assert_eq!(ledger.issued(ROUND, pass(1)).unwrap(), 2);
        // The refusal did not use the day's units either.
        assert_eq!(
            ledger
                .has_budget(ROUND + U256::from(1), 3, 300, 12, NOW)
                .unwrap(),
            Ok(())
        );
        assert_eq!(
            ledger
                .has_budget(ROUND + U256::from(1), 3, 300, 8, NOW)
                .unwrap(),
            Err(Refusal::DailyBudget)
        );
    }

    #[test]
    fn the_round_budget_is_shared_by_every_credential() {
        let ledger = ledger();
        for byte in 1..=100 {
            assert_eq!(ledger.take(claim(pass(byte))).unwrap(), Ok(()), "{byte}");
        }
        assert_eq!(
            ledger.take(claim(pass(101))).unwrap(),
            Err(Refusal::RoundBudget)
        );
        assert_eq!(
            ledger.has_budget(ROUND, 3, 300, 3_000, NOW).unwrap(),
            Err(Refusal::RoundBudget)
        );
        // Another round has its own.
        let other = Claim {
            e3_id: ROUND + U256::from(1),
            ..claim(pass(101))
        };
        assert_eq!(ledger.take(other).unwrap(), Ok(()));
    }

    #[test]
    fn the_daily_budget_is_shared_by_every_round_and_resets_at_midnight_utc() {
        let ledger = ledger();
        let day = NOW - NOW % SECONDS_PER_DAY;
        let tight = |round: u64, byte: u8, now: u64| Claim {
            e3_id: U256::from(round),
            now,
            daily_budget: 6,
            ..claim(pass(byte))
        };
        assert_eq!(ledger.take(tight(1, 1, day)).unwrap(), Ok(()));
        assert_eq!(ledger.take(tight(2, 2, day + 100)).unwrap(), Ok(()));
        assert_eq!(
            ledger.take(tight(3, 3, day + 86_399)).unwrap(),
            Err(Refusal::DailyBudget)
        );
        // The next UTC day, the same round.
        assert_eq!(ledger.take(tight(1, 4, day + 86_400)).unwrap(), Ok(()));
    }

    #[test]
    fn the_counts_survive_a_restart() {
        let dir =
            std::env::temp_dir().join(format!("crisp-fee-ledger-{:016x}", rand::random::<u64>()));
        {
            let ledger = FeeLedger::open(&sled::open(&dir).unwrap()).unwrap();
            for _ in 0..3 {
                assert_eq!(ledger.take(claim(pass(1))).unwrap(), Ok(()));
            }
        }
        let ledger = FeeLedger::open(&sled::open(&dir).unwrap()).unwrap();
        assert_eq!(
            ledger.take(claim(pass(1))).unwrap(),
            Err(Refusal::CredentialLimit)
        );
        assert_eq!(
            ledger.has_budget(ROUND, 3, 9, 3_000, NOW).unwrap(),
            Err(Refusal::RoundBudget)
        );
        drop(ledger);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_finished_round_is_forgotten_and_old_days_with_it() {
        let ledger = ledger();
        assert_eq!(ledger.take(claim(pass(1))).unwrap(), Ok(()));
        let old = Claim {
            now: NOW - 40 * SECONDS_PER_DAY,
            ..claim(pass(2))
        };
        assert_eq!(ledger.take(old).unwrap(), Ok(()));
        ledger.forget_round(ROUND, NOW).unwrap();
        assert_eq!(ledger.issued(ROUND, pass(1)).unwrap(), 0);
        assert_eq!(ledger.has_budget(ROUND, 3, 3, 3_000, NOW).unwrap(), Ok(()));
        // Today's units stay, the old day's are gone.
        assert_eq!(
            ledger.has_budget(ROUND, 3, 300, 3, NOW).unwrap(),
            Err(Refusal::DailyBudget)
        );
        assert_eq!(
            ledger
                .has_budget(ROUND, 3, 300, 3, NOW - 40 * SECONDS_PER_DAY)
                .unwrap(),
            Ok(())
        );
    }
}

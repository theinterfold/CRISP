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
//!   of a ZKPassport proof (register). A credential gets one ticket; it gets another only when the
//!   last one has expired (the caller did not use it), and at most `reissues` more;
//! - the budget of the round, in wei of Fee Juice. A share of it is kept for registrations
//!   (`priority`): every other ticket (a cast, whatever it is) is counted against the rest only;
//! - the budget of the UTC day.
//!
//! The ledger holds counts and credentials, never an account, a ticket id or a caller address.
//! A credential is a tag or a scoped nullifier, which the voter reveals to the server only for this
//! purpose.
//!
//! The database is the server's own sled directory, which one process opens: a second instance on
//! the same ledger is not possible, and two instances on two databases would each have the whole
//! budget (`server/Readme.md`).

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
    /// How many tickets the credential may have after its first, each after the last one expired.
    pub reissues: u32,
    /// What the ticket can cost, in wei of Fee Juice.
    pub cost: u128,
    pub round_budget: u128,
    /// The part of the round budget that tickets which are not `priority` may use.
    pub ordinary_round_budget: u128,
    pub daily_budget: u128,
    /// A registration: it may use the whole round budget, the part kept for registrations included.
    pub priority: bool,
    /// Unix seconds now: its UTC day is the day the ticket is counted in.
    pub now: u64,
    /// The clock a ticket's expiry is judged by: the earlier of now and the timestamp of the chain's
    /// newest block. A ticket is spendable until a block is stamped past its `expires_at`, so a credential's
    /// last ticket has lapsed only once this is past it.
    pub chain_time: u64,
    /// When the ticket expires.
    pub expires_at: u64,
    /// The nullifier (siloed) that the ticket puts in the tree when it is used. Kept, with nothing else
    /// of the ticket, so that the issuer can ask the chain whether the last ticket was used before it
    /// issues another.
    pub nullifier: U256,
}

/// What the ledger holds of a credential's last ticket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Last {
    /// Tickets issued to the credential.
    pub issued: u32,
    /// When the last one expires.
    pub expires_at: u64,
    /// What the last one spends.
    pub nullifier: U256,
}

/// Why a ticket was not counted. Each is a 429.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Refusal {
    /// The credential has had all the tickets it may have.
    CredentialLimit,
    /// The credential's last ticket has not expired: use it, or wait.
    Outstanding,
    /// The round's budget is spent.
    RoundBudget,
    /// What is left of the round's budget is kept for registrations.
    ReservedBudget,
    /// The day's budget is spent.
    DailyBudget,
}

#[derive(Clone)]
pub struct FeeLedger {
    /// `issued (u32) ‖ expires_at of the last (u64) ‖ its nullifier (32)` per credential, keyed by round,
    /// kind and credential.
    credentials: Tree,
    /// Wei per round, as 16 big-endian bytes, keyed by round.
    rounds: Tree,
    /// Wei per UTC day, keyed by the day number.
    days: Tree,
}

fn amount(value: Option<&[u8]>) -> u128 {
    value
        .and_then(|bytes| <[u8; 16]>::try_from(bytes).ok())
        .map_or(0, u128::from_be_bytes)
}

fn record(value: Option<&[u8]>) -> Option<Last> {
    value.filter(|bytes| bytes.len() >= 44).map(|bytes| Last {
        issued: u32::from_be_bytes(bytes[..4].try_into().expect("four bytes")),
        expires_at: u64::from_be_bytes(bytes[4..12].try_into().expect("eight bytes")),
        nullifier: U256::from_be_slice(&bytes[12..44]),
    })
}

/// What the last ticket was counted for, to give it back when it lapses unspent: its cost and the
/// UTC day it was counted in. Absent in a record from before it was kept (nothing is given back).
fn counted(value: Option<&[u8]>) -> Option<(u128, u64)> {
    value.filter(|bytes| bytes.len() >= 68).map(|bytes| {
        (
            u128::from_be_bytes(bytes[44..60].try_into().expect("sixteen bytes")),
            u64::from_be_bytes(bytes[60..68].try_into().expect("eight bytes")),
        )
    })
}

fn encode(last: Last, cost: u128, day: u64) -> [u8; 68] {
    let mut value = [0u8; 68];
    value[..4].copy_from_slice(&last.issued.to_be_bytes());
    value[4..12].copy_from_slice(&last.expires_at.to_be_bytes());
    value[12..44].copy_from_slice(&last.nullifier.to_be_bytes::<32>());
    value[44..60].copy_from_slice(&cost.to_be_bytes());
    value[60..68].copy_from_slice(&day.to_be_bytes());
    value
}

impl FeeLedger {
    pub fn open(db: &Db) -> sled::Result<Self> {
        Ok(Self {
            credentials: db.open_tree("fee-ticket-credentials-v2")?,
            rounds: db.open_tree("fee-ticket-round-wei")?,
            days: db.open_tree("fee-ticket-day-wei")?,
        })
    }

    /// What the ledger holds of a credential's last ticket, `None` before its first.
    pub fn last(&self, e3_id: U256, credential: Credential) -> sled::Result<Option<Last>> {
        Ok(record(
            self.credentials.get(credential.key(e3_id))?.as_deref(),
        ))
    }

    /// Whether a ticket of `cost` fits the budgets of the round and the day. A read, for refusing
    /// before work is done: `take` decides.
    pub fn has_budget(&self, claim: &Claim) -> sled::Result<Result<(), Refusal>> {
        let mut round = amount(self.rounds.get(claim.e3_id.to_be_bytes::<32>())?.as_deref());
        let today = claim.now / SECONDS_PER_DAY;
        let mut day = amount(self.days.get(today.to_be_bytes())?.as_deref());
        // What `take` would give back of the credential's lapsed ticket.
        let stored = self.credentials.get(claim.credential.key(claim.e3_id))?;
        if let (Credential::Pass(_), Some((cost, counted_day))) =
            (claim.credential, counted(stored.as_deref()))
        {
            round = round.saturating_sub(cost);
            if counted_day == today {
                day = day.saturating_sub(cost);
            }
        }
        Ok(Self::budgets(claim, round, day))
    }

    fn budgets(claim: &Claim, round: u128, day: u128) -> Result<(), Refusal> {
        let round_total = round.saturating_add(claim.cost);
        if round_total > claim.round_budget {
            return Err(Refusal::RoundBudget);
        }
        if !claim.priority && round_total > claim.ordinary_round_budget {
            return Err(Refusal::ReservedBudget);
        }
        if day.saturating_add(claim.cost) > claim.daily_budget {
            return Err(Refusal::DailyBudget);
        }
        Ok(())
    }

    /// Count one ticket, or say why not. The three counters change together or not at all.
    pub fn take(&self, claim: Claim) -> sled::Result<Result<(), Refusal>> {
        let credential_key = claim.credential.key(claim.e3_id);
        let round_key = claim.e3_id.to_be_bytes::<32>();
        let day = claim.now / SECONDS_PER_DAY;
        let outcome = (&self.credentials, &self.rounds, &self.days).transaction(
            |(credentials, rounds, days)| {
                let stored = credentials.get(credential_key)?;
                let held = record(stored.as_deref());
                let issued = held.map_or(0, |last| last.issued);
                if let Some(last) = held {
                    if last.issued > claim.reissues {
                        return Ok(Err(Refusal::CredentialLimit));
                    }
                    if claim.chain_time <= last.expires_at {
                        return Ok(Err(Refusal::Outstanding));
                    }
                }
                let mut round = amount(rounds.get(round_key)?.as_deref());
                let mut today = amount(days.get(day.to_be_bytes())?.as_deref());
                // A pass's previous ticket has lapsed, and the issuer established that it was not
                // spent (`ensure_unused`): it can never be, so its share of the budgets is given
                // back to be counted again by the ticket that replaces it. A registration's is not:
                // one that was included and reverted did spend its fee.
                if let (Credential::Pass(_), Some((cost, counted_day))) =
                    (claim.credential, counted(stored.as_deref()))
                {
                    round = round.saturating_sub(cost);
                    if counted_day == day {
                        today = today.saturating_sub(cost);
                    }
                }
                if let Err(refusal) = Self::budgets(&claim, round, today) {
                    return Ok(Err(refusal));
                }
                credentials.insert(
                    &credential_key[..],
                    &encode(
                        Last {
                            issued: issued + 1,
                            expires_at: claim.expires_at,
                            nullifier: claim.nullifier,
                        },
                        claim.cost,
                        day,
                    )[..],
                )?;
                rounds.insert(
                    &round_key[..],
                    &round.saturating_add(claim.cost).to_be_bytes(),
                )?;
                days.insert(
                    &day.to_be_bytes()[..],
                    &today.saturating_add(claim.cost).to_be_bytes(),
                )?;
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
    /// A ticket that lives twenty minutes.
    const LIFE: u64 = 1_200;

    fn ledger() -> FeeLedger {
        FeeLedger::open(&sled::Config::new().temporary(true).open().unwrap()).unwrap()
    }

    fn claim(credential: Credential) -> Claim {
        Claim {
            e3_id: ROUND,
            credential,
            reissues: 2,
            cost: 3,
            round_budget: 300,
            ordinary_round_budget: 210,
            daily_budget: 3_000,
            priority: true,
            now: NOW,
            chain_time: NOW,
            expires_at: NOW + LIFE,
            nullifier: U256::from(0x99),
        }
    }

    fn pass(byte: u8) -> Credential {
        Credential::Pass(B256::repeat_byte(byte))
    }

    #[test]
    fn a_credential_gets_a_ticket_and_another_only_after_it_expired() {
        let ledger = ledger();
        assert_eq!(ledger.take(claim(pass(1))).unwrap(), Ok(()));
        // The ticket is still valid: use it.
        let soon = Claim {
            now: NOW + LIFE - 1,
            chain_time: NOW + LIFE - 1,
            ..claim(pass(1))
        };
        assert_eq!(ledger.take(soon).unwrap(), Err(Refusal::Outstanding));
        assert_eq!(
            ledger.last(ROUND, pass(1)).unwrap(),
            Some(Last {
                issued: 1,
                expires_at: NOW + LIFE,
                nullifier: U256::from(0x99)
            })
        );
        // Expired, so unused: a second, and a third, and then no more.
        for round in 1..=2u64 {
            let later = Claim {
                now: NOW + LIFE * round,
                chain_time: NOW + LIFE * round + 1,
                expires_at: NOW + LIFE * (round + 1),
                ..claim(pass(1))
            };
            assert_eq!(ledger.take(later).unwrap(), Ok(()), "{round}");
        }
        let last = Claim {
            now: NOW + LIFE * 9,
            chain_time: NOW + LIFE * 9,
            ..claim(pass(1))
        };
        assert_eq!(ledger.take(last).unwrap(), Err(Refusal::CredentialLimit));
        assert_eq!(ledger.last(ROUND, pass(1)).unwrap().unwrap().issued, 3);
        // Another credential is not touched by it; a tag and an identifier of the same bytes are two.
        assert_eq!(ledger.take(claim(pass(2))).unwrap(), Ok(()));
        let identifier = Credential::Identifier(B256::repeat_byte(1));
        assert_eq!(ledger.take(claim(identifier)).unwrap(), Ok(()));
        // The same credential in another round starts again.
        let other = Claim {
            e3_id: ROUND + U256::from(1),
            ..claim(pass(1))
        };
        assert_eq!(ledger.take(other).unwrap(), Ok(()));
    }

    /// Expiry is judged by the chain's clock too: the server's being past it is not enough.
    #[test]
    fn a_ticket_has_lapsed_only_when_the_chain_is_past_its_expiry() {
        let ledger = ledger();
        assert_eq!(ledger.take(claim(pass(1))).unwrap(), Ok(()));
        let asked = |now: u64, chain_time: u64| Claim {
            now,
            chain_time,
            expires_at: now + LIFE,
            ..claim(pass(1))
        };
        // The server's clock is well past the expiry, the chain's newest block is at it or before it.
        for chain_time in [NOW + LIFE - 10, NOW + LIFE] {
            assert_eq!(
                ledger.take(asked(NOW + LIFE + 60, chain_time)).unwrap(),
                Err(Refusal::Outstanding)
            );
        }
        assert_eq!(
            ledger.take(asked(NOW + LIFE + 60, NOW + LIFE + 1)).unwrap(),
            Ok(())
        );
    }

    #[test]
    fn a_refused_ticket_counts_against_nothing() {
        let ledger = ledger();
        let tight = |byte: u8| Claim {
            round_budget: 6,
            ordinary_round_budget: 6,
            ..claim(pass(byte))
        };
        assert_eq!(ledger.take(tight(1)).unwrap(), Ok(()));
        assert_eq!(ledger.take(tight(2)).unwrap(), Ok(()));
        // The round is at 6 of 6: the third refuses on the budget, not on the credential's limit.
        assert_eq!(ledger.take(tight(3)).unwrap(), Err(Refusal::RoundBudget));
        assert_eq!(ledger.last(ROUND, pass(3)).unwrap(), None);
        // The refusal did not use the day's units either.
        let other = |daily_budget| Claim {
            e3_id: ROUND + U256::from(1),
            daily_budget,
            ..claim(pass(9))
        };
        assert_eq!(ledger.has_budget(&other(9)).unwrap(), Ok(()));
        assert_eq!(
            ledger.has_budget(&other(8)).unwrap(),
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
            ledger.has_budget(&claim(pass(101))).unwrap(),
            Err(Refusal::RoundBudget)
        );
        // Another round has its own.
        let other = Claim {
            e3_id: ROUND + U256::from(1),
            ..claim(pass(101))
        };
        assert_eq!(ledger.take(other).unwrap(), Ok(()));
    }

    /// Masks and re-votes stop at the ordinary part of the budget; registrations
    /// go on to the whole of it.
    #[test]
    fn a_share_of_the_round_budget_is_kept_for_registrations() {
        let ledger = ledger();
        let ordinary = |byte: u8| Claim {
            priority: false,
            ..claim(pass(byte))
        };
        // 210 of 300 are the ordinary part: 70 tickets of 3.
        for byte in 1..=70 {
            assert_eq!(ledger.take(ordinary(byte)).unwrap(), Ok(()), "{byte}");
        }
        assert_eq!(
            ledger.take(ordinary(71)).unwrap(),
            Err(Refusal::ReservedBudget)
        );
        // The reserved part is there for the others: 30 more.
        for byte in 72..=101 {
            assert_eq!(ledger.take(claim(pass(byte))).unwrap(), Ok(()), "{byte}");
        }
        assert_eq!(
            ledger.take(claim(pass(102))).unwrap(),
            Err(Refusal::RoundBudget)
        );
    }

    #[test]
    fn the_daily_budget_is_shared_by_every_round_and_resets_at_midnight_utc() {
        let ledger = ledger();
        let day = NOW - NOW % SECONDS_PER_DAY;
        let tight = |round: u64, byte: u8, now: u64| Claim {
            e3_id: U256::from(round),
            now,
            expires_at: now + LIFE,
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
            assert_eq!(ledger.take(claim(pass(1))).unwrap(), Ok(()));
        }
        // Sled releases its file lock on a background thread after the last handle drops, so the
        // reopening waits for it.
        let reopened = (0..100)
            .find_map(|_| {
                sled::open(&dir).ok().or_else(|| {
                    std::thread::sleep(std::time::Duration::from_millis(50));
                    None
                })
            })
            .expect("the database reopens once the lock is released");
        let ledger = FeeLedger::open(&reopened).unwrap();
        assert_eq!(
            ledger.last(ROUND, pass(1)).unwrap(),
            Some(Last {
                issued: 1,
                expires_at: NOW + LIFE,
                nullifier: U256::from(0x99)
            })
        );
        let again = Claim {
            now: NOW + 1,
            ..claim(pass(1))
        };
        assert_eq!(ledger.take(again).unwrap(), Err(Refusal::Outstanding));
        let tight = Claim {
            round_budget: 3,
            ..claim(pass(2))
        };
        assert_eq!(ledger.take(tight).unwrap(), Err(Refusal::RoundBudget));
        drop(ledger);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_finished_round_is_forgotten_and_old_days_with_it() {
        let ledger = ledger();
        assert_eq!(ledger.take(claim(pass(1))).unwrap(), Ok(()));
        let old_day = NOW - 40 * SECONDS_PER_DAY;
        let old = Claim {
            now: old_day,
            expires_at: old_day + LIFE,
            ..claim(pass(2))
        };
        assert_eq!(ledger.take(old).unwrap(), Ok(()));
        ledger.forget_round(ROUND, NOW).unwrap();
        assert_eq!(ledger.last(ROUND, pass(1)).unwrap(), None);
        let probe = |daily_budget: u128, now: u64| Claim {
            round_budget: 3,
            ordinary_round_budget: 3,
            daily_budget,
            now,
            ..claim(pass(9))
        };
        assert_eq!(ledger.has_budget(&probe(3_000, NOW)).unwrap(), Ok(()));
        // Today's units stay, the old day's are gone.
        assert_eq!(
            ledger.has_budget(&probe(3, NOW)).unwrap(),
            Err(Refusal::DailyBudget)
        );
        assert_eq!(ledger.has_budget(&probe(3, old_day)).unwrap(), Ok(()));
    }
}

#[cfg(test)]
mod lapse_tests {
    use super::*;

    const ROUND: U256 = U256::from_limbs([7, 0, 0, 0]);
    const NOW: u64 = 1_900_000_000;
    const LIFE: u64 = 1_200;

    fn ask(credential: Credential, step: u64) -> Claim {
        Claim {
            e3_id: ROUND,
            credential,
            reissues: 2,
            cost: 3,
            // A round budget of exactly three tickets.
            round_budget: 9,
            ordinary_round_budget: 9,
            daily_budget: 3_000,
            priority: false,
            now: NOW + LIFE * step,
            chain_time: NOW + LIFE * step + u64::from(step > 0),
            expires_at: NOW + LIFE * (step + 1),
            nullifier: U256::from(0x99),
        }
    }

    fn ledger() -> FeeLedger {
        FeeLedger::open(&sled::Config::new().temporary(true).open().unwrap()).unwrap()
    }

    /// A pass whose tickets lapse unused takes the budget of one ticket, not of every ticket it was
    /// given: the ones that lapsed can never be spent, so a voter who never sends a transaction does
    /// not use up the round's budget.
    #[test]
    fn a_lapsed_unused_pass_ticket_gives_its_budget_back() {
        let ledger = ledger();
        let pass = Credential::Pass(B256::repeat_byte(1));
        for step in 0..3 {
            assert_eq!(ledger.has_budget(&ask(pass, step)).unwrap(), Ok(()));
            assert_eq!(ledger.take(ask(pass, step)).unwrap(), Ok(()), "{step}");
        }
        // Three tickets issued, one of them still spendable: two more voters fit in the budget.
        for tag in 2..4 {
            let other = Credential::Pass(B256::repeat_byte(tag));
            assert_eq!(ledger.take(ask(other, 3)).unwrap(), Ok(()));
        }
        assert_eq!(
            ledger
                .take(ask(Credential::Pass(B256::repeat_byte(9)), 3))
                .unwrap(),
            Err(Refusal::RoundBudget)
        );
    }

    /// A registration whose ticket lapsed may have been included and reverted, which spends the
    /// fee: nothing is given back for it.
    #[test]
    fn a_lapsed_registration_ticket_keeps_its_budget() {
        let ledger = ledger();
        let document = Credential::Identifier(B256::repeat_byte(1));
        for step in 0..3 {
            assert_eq!(ledger.take(ask(document, step)).unwrap(), Ok(()), "{step}");
        }
        assert_eq!(
            ledger
                .take(ask(Credential::Pass(B256::repeat_byte(2)), 3))
                .unwrap(),
            Err(Refusal::RoundBudget)
        );
    }
}

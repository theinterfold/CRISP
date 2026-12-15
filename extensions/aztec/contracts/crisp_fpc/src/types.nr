use aztec::protocol::traits::{Deserialize, Packable, Serialize};

/// What the fee payer admits, scheduled by the admin and read in private by `sponsor`.
///
/// A sponsored transaction costs the contract `gas used * (base fee + priority fee)`, at most `gas limit * max fee`, so
/// the five numbers below bound what one voucher can spend. The all-zero value (before the first scheduled policy
/// takes effect) admits nothing.
#[derive(Deserialize, Eq, Packable, Serialize)]
pub struct Policy {
    /// secp256k1 public key (x, y) of the voucher signer, each as two 128-bit big-endian halves.
    pub signer_x: [Field; 2],
    pub signer_y: [Field; 2],
    /// Largest `gas_limits` of a sponsored transaction. Its `teardown_gas_limits` must be zero.
    pub max_l2_gas: u32,
    pub max_da_gas: u32,
    /// Largest `max_fees_per_gas` and `max_priority_fees_per_gas` it may declare (Fee Juice per unit of gas).
    pub max_fee_per_l2_gas: u128,
    pub max_fee_per_da_gas: u128,
    pub max_priority_fee_per_l2_gas: u128,
    pub max_priority_fee_per_da_gas: u128,
}

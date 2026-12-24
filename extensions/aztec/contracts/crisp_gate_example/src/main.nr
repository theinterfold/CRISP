use aztec::macros::aztec;

/// The smallest useful gate, to copy: one invited Aztec account per setting. `crisp_aztec_lib::gate` states the interface; a gate
/// does not have to depend on that library.
#[aztec]
pub contract CrispGateExample {
    use aztec::{macros::functions::external, protocol::{address::AztecAddress, traits::ToField}};
    use poseidon::poseidon2::Poseidon2;

    /// `config` is the invited account.
    #[external("private")]
    fn check(round_id: Field, _scope_hash: Field, account: AztecAddress, _slot: Field, config: Field) {
        assert_eq(account.to_field(), config, "account not invited");

        // Once per round: without this, the account could register any number of voting keys.
        self.context.push_nullifier_unsafe(
            Poseidon2::hash([self.msg_sender().to_field(), round_id, config], 3),
        );
    }
}

pub mod registration;

use aztec::macros::aztec;

/// A gate for a fixed list of Ethereum addresses: `config` is the root of the list (the tree of `CrispAztecList`), and the
/// voter shows that a listed wallet signed this registration. A wallet registers once per round and per list.
///
/// Which listed wallets registered is public, and with which voting key: anyone can compute the nullifier of an address. What
/// they vote is not. A contract wallet cannot register, for it cannot sign.
///
/// It keeps no state and has no owner, so one deployment serves every voting contract.
#[aztec]
pub contract CrispGateList {
    use crate::registration::{address_of, registration_digest, Witness};
    use aztec::{macros::functions::external, oracle::capsules, protocol::{address::AztecAddress, traits::ToField}};
    use binary_merkle_root::binary_merkle_root;
    use crisp_aztec_lib::{gate::capsule_slot, hashing::from_halves};
    use poseidon::{poseidon::bn254::hash_2, poseidon2::Poseidon2};

    #[external("private")]
    fn check(round_id: Field, _scope_hash: Field, account: AztecAddress, slot: Field, config: Field) {
        // Safety: untrusted input, constrained below to a listed address and its signature.
        let witness: Option<Witness> =
            unsafe { capsules::load(self.context.this_address(), capsule_slot(config), account) };
        assert(witness.is_some(), "missing voter list capsule");
        let w = witness.unwrap();

        let voting_contract = self.msg_sender();
        let public_key_x = from_halves(w.public_key_x);
        let public_key_y = from_halves(w.public_key_y);
        let r = from_halves(w.signature_r);
        let s = from_halves(w.signature_s);
        let mut signature = [0; 64];
        for i in 0..32 {
            signature[i] = r[i];
            signature[i + 32] = s[i];
        }
        assert(
            std::ecdsa_secp256k1::verify_signature(
                public_key_x,
                public_key_y,
                signature,
                registration_digest(self.context.chain_id(), voting_contract, round_id, slot, account),
            ),
            "invalid voter signature",
        );

        // The leaf of a census with one credit each. A list is not weighted.
        let voter = address_of(public_key_x, public_key_y);
        let root = binary_merkle_root(hash_2, hash_2([voter, 1]), w.depth, w.path, w.siblings);
        assert_eq(root, config, "address not on the voter list");

        self.context.push_nullifier_unsafe(Poseidon2::hash([voting_contract.to_field(), round_id, config, voter], 4));
    }
}

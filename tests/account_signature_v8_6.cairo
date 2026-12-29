//! V8.6: `is_valid_signature` speaks for the wallet only when the wallet
//! itself would have executed.

use shhh_wallet::account::ShhhAccount::ISRC6_ID;
use snforge_std::start_cheat_block_timestamp_global;
use starknet::VALIDATED;
use super::v8_6_common::{
    DAY, IAccDispatcherTrait, T0, acc, add_key, as_self, both, deploy, envelope, kp, set_threshold,
};

const HASH: felt252 = 0x1234567890abcdef;

#[test]
fn test_v8_6_signature_of_the_owner_is_valid() {
    let a = deploy(kp(1111));
    assert!(acc(a).is_valid_signature(HASH, envelope(HASH, 0, kp(1111))) == VALIDATED);
    assert!(acc(a).supports_interface(ISRC6_ID));
}

#[test]
fn test_v8_6_signature_over_another_hash_or_by_another_key_is_not() {
    let a = deploy(kp(1111));
    assert!(acc(a).is_valid_signature(HASH + 1, envelope(HASH, 0, kp(1111))) == 0);
    assert!(acc(a).is_valid_signature(HASH, envelope(HASH, 0, kp(2222))) == 0);
}

#[test]
#[should_panic(expected: 'SHHH: below threshold')]
fn test_v8_6_one_owner_below_threshold_cannot_sign_for_the_wallet() {
    let a = deploy(kp(1111));
    let now = add_key(a, T0, kp(2222), 'OWNER');
    set_threshold(a, now, 2);
    acc(a).is_valid_signature(HASH, envelope(HASH, 0, kp(1111)));
}

#[test]
fn test_v8_6_two_owners_reach_the_threshold() {
    let a = deploy(kp(1111));
    let now = add_key(a, T0, kp(2222), 'OWNER');
    set_threshold(a, now, 2);
    assert!(acc(a).is_valid_signature(HASH, both(HASH, 0, kp(1111), 1, kp(2222))) == VALIDATED,);
}

#[test]
#[should_panic(expected: 'THRESH: inner sig invalid')]
fn test_v8_6_threshold_with_one_forged_signature_reverts() {
    let a = deploy(kp(1111));
    let now = add_key(a, T0, kp(2222), 'OWNER');
    set_threshold(a, now, 2);
    acc(a).is_valid_signature(HASH, both(HASH, 0, kp(1111), 1, kp(9999)));
}

#[test]
#[should_panic(expected: 'THRESH: duplicate owner_id')]
fn test_v8_6_the_same_owner_twice_does_not_reach_the_threshold() {
    let a = deploy(kp(1111));
    let now = add_key(a, T0, kp(2222), 'OWNER');
    set_threshold(a, now, 2);
    acc(a).is_valid_signature(HASH, both(HASH, 0, kp(1111), 0, kp(1111)));
}

#[test]
#[should_panic(expected: 'SHHH: signer not an owner')]
fn test_v8_6_guardian_cannot_sign_for_the_wallet() {
    let a = deploy(kp(1111));
    add_key(a, T0, kp(3333), 'GUARDIAN');
    acc(a).is_valid_signature(HASH, envelope(HASH, 1, kp(3333)));
}

#[test]
#[should_panic(expected: 'THRESH: signer not an owner')]
fn test_v8_6_guardian_does_not_count_towards_the_threshold() {
    let a = deploy(kp(1111));
    add_key(a, T0, kp(3333), 'GUARDIAN');
    acc(a).is_valid_signature(HASH, both(HASH, 0, kp(1111), 1, kp(3333)));
}

/// A session signs `[pubkey, r, s, valid_until]`; whatever it puts in the
/// first felt, four felts are never an owner envelope with a signature.
#[test]
#[should_panic(expected: 'SHHH: unsupported sig version')]
fn test_v8_6_session_cannot_sign_for_the_wallet() {
    let a = deploy(kp(1111));
    let k = kp(2222);
    as_self(a).add_or_update_session_key(k.public_key, 0xffffffff, 10, array![]);
    let env = envelope(HASH, 0, k);
    acc(a).is_valid_signature(HASH, array![k.public_key, *env.at(3), *env.at(4), 0xffffffff]);
}

#[test]
#[should_panic(expected: 'SHHH: owner revoked')]
fn test_v8_6_removed_owner_cannot_sign_for_the_wallet() {
    let a = deploy(kp(1111));
    let now = add_key(a, T0, kp(2222), 'OWNER');
    let s = as_self(a);
    let op = s.propose_remove_owner(0, 1);
    start_cheat_block_timestamp_global(now + DAY);
    s.execute_remove_owner(op, 1);
    acc(a).is_valid_signature(HASH, envelope(HASH, 1, kp(2222)));
}

/// Accepts any key, and reverts when it has to check a signature.
#[starknet::contract]
mod RevertingVerifier {
    #[storage]
    struct Storage {}
    #[abi(embed_v0)]
    impl S of shhh_wallet::signer::interface::ISigner<ContractState> {
        fn verify(
            self: @ContractState,
            message_hash: felt252,
            pubkey: Span<felt252>,
            signature: Span<felt252>,
        ) -> bool {
            core::panic_with_felt252('EVIL: verify panicked')
        }
        fn kind(self: @ContractState) -> felt252 {
            'EVIL'
        }
        fn validate_pubkey(self: @ContractState, pubkey: Span<felt252>) -> bool {
            true
        }
    }
}

/// A verifier that reverts must not become a yes.
#[test]
#[should_panic(expected: 'EVIL: verify panicked')]
fn test_v8_6_verifier_that_reverts_is_not_a_valid_signature() {
    let a = deploy(kp(1111));
    let s = as_self(a);
    let v = super::v8_6_common::class_of("RevertingVerifier");
    let o1 = s.propose_add_verifier_class(0, 'EVIL', v);
    start_cheat_block_timestamp_global(T0 + 2 * DAY);
    s.execute_add_verifier_class(o1, 'EVIL', v);
    let o2 = s.propose_add_owner(0, 'EVIL', array![1], 'OWNER', 1, 'e');
    start_cheat_block_timestamp_global(T0 + 4 * DAY);
    s.execute_add_owner(o2, 'EVIL', array![1], 'OWNER', 1, 'e');
    acc(a).is_valid_signature(HASH, array!['V2_SNIP12', 1, 'EVIL', 'VALID', 'VALID']);
}

/// Anyone can compute `(key, key)`, and for hash 0 plain ECDSA accepts it.
#[test]
fn test_v8_6_nobody_signs_the_hash_zero() {
    let a = deploy(kp(1111));
    let pk = kp(1111).public_key;
    let forged = array!['V2_SNIP12', 0, 'STARK', pk, pk];
    assert!(core::ecdsa::check_ecdsa_signature(0, pk, pk, pk), "not a forgery");
    assert!(acc(a).is_valid_signature(0, forged.clone()) == 0);
    assert!(acc(a).is_valid_signature(core::ec::stark_curve::ORDER, forged) == 0);
}

/// A verifier that tries to get out of the guard: it asks the wallet to check
/// a wrong signature, which used to lower the flag, and then proposes.
#[starknet::contract]
mod SneakyVerifier {
    use starknet::get_contract_address;
    use starknet::syscalls::call_contract_syscall;
    #[storage]
    struct Storage {}
    #[abi(embed_v0)]
    impl S of shhh_wallet::signer::interface::ISigner<ContractState> {
        fn verify(
            self: @ContractState,
            message_hash: felt252,
            pubkey: Span<felt252>,
            signature: Span<felt252>,
        ) -> bool {
            let me = get_contract_address();
            if *signature.at(0) == 3 {
                // Anyone can execute a proposal that is ready. Adding the
                // owner checks its key, which also used to lower the flag.
                let mut add = array![*signature.at(1), 'STARK', 1, *signature.at(2)];
                add.append_span(array!['OWNER', 1, 'n'].span());
                call_contract_syscall(me, selector!("execute_add_owner"), add.span()).unwrap();
            } else {
                let wrong = array![5, 5, 'V2_SNIP12', 0, 'STARK', 1, 1];
                call_contract_syscall(me, selector!("is_valid_signature"), wrong.span()).unwrap();
            }
            let (selector, args) = if *signature.at(0) != 2 {
                (selector!("propose_set_threshold"), array![0, 1])
            } else {
                (selector!("add_or_update_session_key"), array![0xbad, 0xffffffff, 9, 0])
            };
            match call_contract_syscall(me, selector, args.span()) {
                Result::Ok(_) => true,
                Result::Err(e) => core::panic_with_felt252(*e.at(0)),
            }
        }
        fn kind(self: @ContractState) -> felt252 {
            'SNEAKY'
        }
        fn validate_pubkey(self: @ContractState, pubkey: Span<felt252>) -> bool {
            true
        }
    }
}

fn sneaky(what: felt252) {
    let a = deploy(kp(1111));
    let s = as_self(a);
    let v = super::v8_6_common::class_of("SneakyVerifier");
    let o1 = s.propose_add_verifier_class(0, 'SNEAKY', v);
    let o2 = s.propose_add_owner(0, 'SNEAKY', array![1], 'OWNER', 1, 's');
    let new_key = kp(2222).public_key;
    let o3 = s.propose_add_owner(0, 'STARK', array![new_key], 'OWNER', 1, 'n');
    start_cheat_block_timestamp_global(T0 + 2 * DAY);
    s.execute_add_verifier_class(o1, 'SNEAKY', v);
    s.execute_add_owner(o2, 'SNEAKY', array![1], 'OWNER', 1, 's');
    acc(a).is_valid_signature(HASH, array!['V2_SNIP12', 1, 'SNEAKY', what, o3, new_key]);
}
#[test]
#[should_panic(expected: 'SHHH: verifier reentry')]
fn test_v8_6_verifier_cannot_lower_the_guard_and_propose() {
    sneaky(1);
}
#[test]
#[should_panic(expected: 'SHHH: verifier reentry')]
fn test_v8_6_verifier_cannot_add_a_session() {
    sneaky(2);
}
#[test]
#[should_panic(expected: 'SHHH: verifier reentry')]
fn test_v8_6_verifier_cannot_lower_the_guard_by_adding_an_owner() {
    sneaky(3);
}

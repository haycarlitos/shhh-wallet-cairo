//! V8.6: changing the wallet's class. Only the owners can, with 48 hours of
//! notice. Every other way in is tried here.

use core::poseidon::poseidon_hash_span;
use shhh_wallet::account::ShhhAccount::ISRC6_ID;
use shhh_wallet::migration::{KIND_MOVE, UPGRADE_ACCEPTED};
use shhh_wallet::outside_execution::{ISRC9_V2Dispatcher, ISRC9_V2DispatcherTrait};
use snforge_std::{
    ContractClassTrait, DeclareResultTrait, declare, get_class_hash, map_entry_address,
    start_cheat_block_timestamp_global, start_cheat_caller_address,
    start_cheat_transaction_version_global, store,
};
use starknet::account::Call;
use starknet::syscalls::call_contract_syscall;
use starknet::{ClassHash, ContractAddress};
use super::v8_6_common::{
    DAY, IAccDispatcherTrait, T0, acc, add_key, addr, as_self, class_of, deploy, kp, run_owner,
    run_session, set_threshold,
};

/// Stands for the next class: accepts the wallet and says who it is.
#[starknet::contract]
mod NextClass {
    #[storage]
    struct Storage {}
    #[external(v0)]
    fn accept_upgrade(ref self: ContractState, data: Array<felt252>) -> felt252 {
        assert(starknet::get_caller_address() == starknet::get_contract_address(), 'not self');
        shhh_wallet::migration::UPGRADE_ACCEPTED
    }
}

/// A class that has the function but doesn't take the wallet.
#[starknet::contract]
mod RefusingClass {
    #[storage]
    struct Storage {}
    #[external(v0)]
    fn accept_upgrade(ref self: ContractState, data: Array<felt252>) -> felt252 {
        0
    }
}

/// Any contract can start a version 0 transaction
/// on any account with this syscall.
#[starknet::contract]
mod MetaTxAttacker {
    use starknet::{ContractAddress, SyscallResultTrait};
    #[storage]
    struct Storage {}
    #[external(v0)]
    fn attack(ref self: ContractState, target: ContractAddress, calldata: Array<felt252>) {
        starknet::syscalls::meta_tx_v0_syscall(
            target, selector!("__execute__"), calldata.span(), array![].span(),
        )
            .unwrap_syscall();
    }
}

fn next() -> ClassHash {
    class_of("NextClass")
}
fn propose_call(a: ContractAddress, class: ClassHash) -> Call {
    Call {
        to: a, selector: selector!("propose_upgrade"), calldata: array![0, class.into(), 0].span(),
    }
}

#[test]
fn test_v8_6_owner_upgrades_after_48_hours() {
    let a = deploy(kp(1111));
    let class = next();
    let op = as_self(a).propose_upgrade(0, class, array![]);
    start_cheat_block_timestamp_global(T0 + 2 * DAY);
    start_cheat_caller_address(a, a);
    acc(a).execute_upgrade(op, class, array![]);
    assert!(get_class_hash(a) == class);
}

#[test]
#[should_panic(expected: 'OP: timelock not elapsed')]
fn test_v8_6_upgrade_waits() {
    let a = deploy(kp(1111));
    let class = next();
    let op = as_self(a).propose_upgrade(0, class, array![]);
    start_cheat_block_timestamp_global(T0 + 2 * DAY - 1);
    acc(a).execute_upgrade(op, class, array![]);
}

#[test]
#[should_panic(expected: 'OP: payload mismatch')]
fn test_v8_6_upgrade_only_to_the_approved_class() {
    let a = deploy(kp(1111));
    let op = as_self(a).propose_upgrade(0, next(), array![]);
    start_cheat_block_timestamp_global(T0 + 2 * DAY);
    acc(a).execute_upgrade(op, class_of("Target"), array![]);
}

#[test]
#[should_panic(expected: 'OP: payload mismatch')]
fn test_v8_6_upgrade_only_with_the_approved_data() {
    let a = deploy(kp(1111));
    let class = next();
    let op = as_self(a).propose_upgrade(0, class, array![]);
    start_cheat_block_timestamp_global(T0 + 2 * DAY);
    acc(a).execute_upgrade(op, class, array![1]);
}

#[test]
#[should_panic(expected: 'OP: cancelled')]
fn test_v8_6_owner_cancels_an_upgrade() {
    let a = deploy(kp(1111));
    let class = next();
    let s = as_self(a);
    let op = s.propose_upgrade(0, class, array![]);
    s.cancel_pending_op(op);
    start_cheat_block_timestamp_global(T0 + 2 * DAY);
    acc(a).execute_upgrade(op, class, array![]);
}

#[test]
#[should_panic(expected: 'OP: voided by owner change')]
fn test_v8_6_rotating_a_stolen_key_drops_its_upgrade() {
    let a = deploy(kp(1111));
    let class = next();
    let s = as_self(a);
    let op = s.propose_upgrade(0, class, array![]);
    let rot = s.propose_rotate_owner(0, 0, array![kp(5555).public_key]);
    start_cheat_block_timestamp_global(T0 + DAY);
    s.execute_rotate_owner(rot, 0, array![kp(5555).public_key]);
    start_cheat_block_timestamp_global(T0 + 2 * DAY);
    acc(a).execute_upgrade(op, class, array![]);
}

/// A class that can't take over would leave the wallet without a signer.
#[test]
#[should_panic(expected: 'ENTRYPOINT_NOT_FOUND')]
fn test_v8_6_upgrade_to_a_class_that_does_not_accept_reverts() {
    let a = deploy(kp(1111));
    let class = class_of("Target");
    let op = as_self(a).propose_upgrade(0, class, array![]);
    start_cheat_block_timestamp_global(T0 + 2 * DAY);
    acc(a).execute_upgrade(op, class, array![]);
}

#[test]
#[should_panic(expected: 'UPGRADE: not accepted')]
fn test_v8_6_upgrade_to_a_class_that_refuses_reverts() {
    let a = deploy(kp(1111));
    let class = class_of("RefusingClass");
    let op = as_self(a).propose_upgrade(0, class, array![]);
    start_cheat_block_timestamp_global(T0 + 2 * DAY);
    acc(a).execute_upgrade(op, class, array![]);
}

/// Both payloads hash two felts, so a proposal to add a verifier can carry
/// the payload of an upgrade. The kind of operation tells them apart.
#[test]
#[should_panic(expected: 'OP: wrong op_kind')]
fn test_v8_6_another_operation_cannot_pass_for_an_upgrade() {
    let a = deploy(kp(1111));
    let class = next();
    let mut data = array![];
    while TryInto::<felt252, ClassHash>::try_into(poseidon_hash_span(data.span())).is_none() {
        data.append(1);
    }
    let disguised = poseidon_hash_span(data.span()).try_into().unwrap();
    let op = as_self(a).propose_add_verifier_class(0, class.into(), disguised);
    start_cheat_block_timestamp_global(T0 + 2 * DAY);
    acc(a).execute_upgrade(op, class, data);
}

/// A wallet that came from V8.4 or V8.5 kept its nonces under another name.
#[test]
fn test_v8_6_nonces_of_the_older_classes_stay_used() {
    let a = deploy(kp(1111));
    let oe = ISRC9_V2Dispatcher { contract_address: a };
    assert!(oe.is_valid_outside_execution_nonce(7));
    store(a, map_entry_address(selector!("oe_nonces"), array![7].span()), array![1].span());
    assert!(!oe.is_valid_outside_execution_nonce(7));
}

#[test]
#[should_panic(expected: 'SRC9: duplicate nonce')]
fn test_v8_6_execution_of_the_older_classes_cannot_be_repeated() {
    let a = deploy(kp(1111));
    store(a, map_entry_address(selector!("oe_nonces"), array![7].span()), array![1].span());
    let call = propose_call(a, next());
    run_owner(a, T0, 7, 0, kp(1111), array![call]);
}

#[test]
fn test_v8_6_accept_upgrade_drops_recovery_and_mover() {
    let a = deploy(kp(1111));
    let now = add_key(a, T0, kp(3333), 'GUARDIAN');
    let s = as_self(a);
    let op = s.propose_add_verifier_class(0, KIND_MOVE, class_of("InPlaceMover"));
    start_cheat_block_timestamp_global(now + 2 * DAY);
    s.execute_add_verifier_class(op, KIND_MOVE, class_of("InPlaceMover"));
    s.initiate_recovery(1, 'STARK', array![kp(4444).public_key], 'OWNER', 1, 'x');
    s.accept_upgrade(array![]);
    assert!(!s.get_pending_recovery().is_active);
    let zero: ClassHash = 0.try_into().unwrap();
    assert!(s.get_verifier_class(KIND_MOVE) == zero);
}

/// Sessions end with the class; a used nonce stays used.
#[test]
fn test_v8_6_upgrade_ends_sessions_and_keeps_nonces() {
    let a = deploy(kp(1111));
    let class = class_of("ShhhAccount");
    let s = as_self(a);
    s.add_or_update_session_key(kp(2222).public_key, 0xffffffff, 10, array![]);
    acc(a);
    let call = propose_call(a, class);
    run_owner(a, T0, 7, 0, kp(1111), array![call]);
    let s = as_self(a);
    let op = s.propose_upgrade(0, class, array![]);
    start_cheat_block_timestamp_global(T0 + 2 * DAY);
    acc(a).execute_upgrade(op, class, array![]);
    assert!(acc(a).get_session_data(kp(2222).public_key).valid_until == 0);
    assert!(acc(a).supports_interface(ISRC6_ID));
    let used = ISRC9_V2Dispatcher { contract_address: a };
    assert!(!used.is_valid_outside_execution_nonce(7));
}

// ---- who can't ----

#[test]
#[should_panic(expected: 'SHHH: caller != self')]
fn test_v8_6_stranger_cannot_propose_an_upgrade() {
    acc(deploy(kp(1111))).propose_upgrade(0, next(), array![]);
}

#[test]
#[should_panic(expected: 'SHHH: caller != self')]
fn test_v8_6_stranger_cannot_call_accept_upgrade() {
    acc(deploy(kp(1111))).accept_upgrade(array![]);
}

fn session_tries(selector: felt252, calldata: Span<felt252>) {
    let a = deploy(kp(1111));
    as_self(a).add_or_update_session_key(kp(2222).public_key, 0xffffffff, 10, array![selector]);
    acc(a);
    run_session(a, T0, 1, kp(2222), Call { to: a, selector, calldata });
}
#[test]
#[should_panic(expected: 'SESSION: V8-blocked selector')]
fn test_v8_6_session_cannot_propose_an_upgrade() {
    session_tries(selector!("propose_upgrade"), array![0, next().into(), 0].span());
}
#[test]
#[should_panic(expected: 'SESSION: V8-blocked selector')]
fn test_v8_6_session_cannot_execute_an_upgrade() {
    session_tries(selector!("execute_upgrade"), array![1, next().into(), 0].span());
}
#[test]
#[should_panic(expected: 'SESSION: V8-blocked selector')]
fn test_v8_6_session_cannot_call_accept_upgrade() {
    session_tries(selector!("accept_upgrade"), array![0].span());
}

#[test]
#[should_panic(expected: 'SHHH: signer not an owner')]
fn test_v8_6_guardian_cannot_propose_an_upgrade() {
    let a = deploy(kp(1111));
    let now = add_key(a, T0, kp(3333), 'GUARDIAN');
    let call = propose_call(a, next());
    run_owner(a, now, 1, 1, kp(3333), array![call]);
}

#[test]
#[should_panic(expected: 'SHHH: below threshold')]
fn test_v8_6_one_owner_of_two_cannot_propose_an_upgrade() {
    let a = deploy(kp(1111));
    let now = set_threshold(a, add_key(a, T0, kp(2222), 'OWNER'), 2);
    let call = propose_call(a, next());
    run_owner(a, now, 1, 0, kp(1111), array![call]);
}

#[test]
#[should_panic(expected: 'C1: invalid tx version')]
fn test_v8_6_version_zero_transaction_cannot_propose_an_upgrade() {
    let a = deploy(kp(1111));
    start_cheat_caller_address(a, addr(0));
    start_cheat_transaction_version_global(0);
    let calldata = array![1, a.into(), selector!("propose_upgrade"), 3, 0, next().into(), 0];
    match call_contract_syscall(a, selector!("__execute__"), calldata.span()) {
        Result::Ok(_) => {},
        Result::Err(e) => core::panic_with_felt252(*e.at(0)),
    }
}

/// The same with the real syscall.
#[test]
#[should_panic(expected: 'C1: invalid tx version')]
fn test_v8_6_meta_transaction_cannot_propose_an_upgrade() {
    let a = deploy(kp(1111));
    let (attacker, _) = declare("MetaTxAttacker")
        .unwrap()
        .contract_class()
        .deploy(@array![])
        .unwrap();
    // attack(target, [one call: account.propose_upgrade(0, class, [])])
    let calldata = array![
        a.into(), 7, 1, a.into(), selector!("propose_upgrade"), 3, 0, next().into(), 0,
    ];
    match call_contract_syscall(attacker, selector!("attack"), calldata.span()) {
        Result::Ok(_) => {},
        Result::Err(e) => core::panic_with_felt252(*e.at(0)),
    }
}

/// The mover carries this hash. It is the one `scarb build` gives.
#[test]
fn test_v8_6_mover_points_at_this_account() {
    let class: felt252 = class_of("ShhhAccount").into();
    println!("ShhhAccount {:x}", class);
    assert!(shhh_wallet::migration::SHHH_ACCOUNT_V8_6 == class);
}

// ---- the mover does nothing on V8.6 ----

/// Even if it stayed registered.
#[test]
#[should_panic(expected: 'M1: invalid pubkey')]
fn test_v8_6_mover_is_inert_after_the_move() {
    let a = deploy(kp(1111));
    let now = add_key(a, T0, kp(3333), 'GUARDIAN');
    let s = as_self(a);
    let mover = class_of("InPlaceMover");
    let op = s.propose_add_verifier_class(0, KIND_MOVE, mover);
    start_cheat_block_timestamp_global(now + 2 * DAY);
    s.execute_add_verifier_class(op, KIND_MOVE, mover);
    s.initiate_recovery(1, KIND_MOVE, array![class_of("ShhhAccount").into()], 'OWNER', 1, 'x');
}

#[test]
fn test_v8_6_accept_upgrade_can_be_repeated() {
    let a = deploy(kp(1111));
    let s = as_self(a);
    assert!(s.accept_upgrade(array![]) == UPGRADE_ACCEPTED);
    assert!(s.accept_upgrade(array![]) == UPGRADE_ACCEPTED);
}

// ---- a key of zeros ----

fn zero_key(kind: felt252, verifier: ByteArray, key: Array<felt252>) {
    let a = deploy(kp(1111));
    let v = class_of(verifier);
    let s = as_self(a);
    let o1 = s.propose_add_verifier_class(0, kind, v);
    let o2 = s.propose_add_owner(0, kind, key.clone(), 'OWNER', 1, 'z');
    start_cheat_block_timestamp_global(T0 + 2 * DAY);
    s.execute_add_verifier_class(o1, kind, v);
    s.execute_add_owner(o2, kind, key, 'OWNER', 1, 'z');
}
#[test]
#[should_panic(expected: 'M1: key is zero')]
fn test_v8_6_zero_key_secp256k1() {
    zero_key('SECP256K1', "Secp256k1Verifier", array![0, 0, 0, 0]);
}
#[test]
#[should_panic(expected: 'M1: key is zero')]
fn test_v8_6_zero_key_p256() {
    zero_key('P256', "P256Verifier", array![0, 0, 0, 0]);
}
#[test]
#[should_panic(expected: 'M1: key is zero')]
fn test_v8_6_zero_key_eip191() {
    zero_key('EIP191_SECP256K1', "EIP191Secp256k1Verifier", array![0, 0, 0, 0]);
}
#[test]
#[should_panic(expected: 'M1: key is zero')]
fn test_v8_6_zero_key_eip712() {
    zero_key('EIP712_SECP256K1', "EIP712Secp256k1Verifier", array![0, 0, 0, 0]);
}
#[test]
#[should_panic(expected: 'M1: key is zero')]
fn test_v8_6_zero_key_webauthn() {
    zero_key('WEBAUTHN_P256', "WebAuthnP256Verifier", array![0, 0, 0, 0]);
}
/// The fifth felt is the user's id, so the key is not all zeros.
#[test]
#[should_panic(expected: 'M1: key is zero')]
fn test_v8_6_zero_key_apple_sub() {
    zero_key('JWT_ES256_APPLE_SUB', "JwtES256AppleSubVerifier", array![0, 0, 0, 0, 0x1234]);
}
/// Halves of the field modulus are zero for the curve but not as felts.
#[test]
#[should_panic(expected: 'M1: invalid pubkey')]
fn test_v8_6_zero_key_written_as_the_modulus() {
    zero_key(
        'SECP256K1',
        "Secp256k1Verifier",
        array![
            0xfffffffffffffffffffffffefffffc2f, 0xffffffffffffffffffffffffffffffff,
            0xfffffffffffffffffffffffefffffc2f, 0xffffffffffffffffffffffffffffffff,
        ],
    );
}

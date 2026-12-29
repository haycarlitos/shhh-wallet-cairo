//! V8.6: what a session, a key or a recovery leaves behind. Each test is
//! one attack or lockout proved against V8.5.

use shhh_wallet::governance::pending_ops::PendingOp;
use shhh_wallet::outside_execution::{
    ISRC9_V2Dispatcher, ISRC9_V2DispatcherTrait, OutsideExecution, SIG_VERSION_V2_SNIP12,
    compute_snip12_hash,
};
use shhh_wallet::recovery::component::RecoveryComponent::PendingRecovery;
use shhh_wallet::session_key::interface::SessionData;
use shhh_wallet::test_helpers::ledger_erc20::{ILedgerErc20Dispatcher, ILedgerErc20DispatcherTrait};
use snforge_std::signature::stark_curve::{StarkCurveKeyPairImpl, StarkCurveSignerImpl};
use snforge_std::signature::{KeyPair, SignerTrait};
use snforge_std::{
    ContractClassTrait, DeclareResultTrait, declare, start_cheat_block_timestamp_global,
    start_cheat_caller_address, start_cheat_chain_id_global, stop_cheat_caller_address,
};
use starknet::account::Call;
use starknet::{ClassHash, ContractAddress};

type KP = KeyPair<felt252, felt252>;

#[starknet::interface]
trait IAcc<T> {
    fn add_or_update_session_key(
        ref self: T,
        session_key: felt252,
        valid_until: u64,
        max_calls: u32,
        allowed_entrypoints: Array<felt252>,
    );
    fn revoke_session_key(ref self: T, session_key: felt252);
    fn get_spending_policy(
        self: @T, session_key: felt252, token: ContractAddress,
    ) -> shhh_wallet::spending_policy::interface::SpendingPolicy;
    fn remove_spending_policy(ref self: T, session_key: felt252, token: ContractAddress);
    fn set_spending_policy(
        ref self: T,
        session_key: felt252,
        token: ContractAddress,
        max_per_call: u256,
        max_per_window: u256,
        window_seconds: u64,
    );
    fn propose_add_owner(
        ref self: T,
        proposer: u32,
        kind: felt252,
        pubkey_bytes: Array<felt252>,
        role: felt252,
        weight: u8,
        label: felt252,
    ) -> felt252;
    fn execute_add_owner(
        ref self: T,
        op_id: felt252,
        kind: felt252,
        pubkey_bytes: Array<felt252>,
        role: felt252,
        weight: u8,
        label: felt252,
    ) -> u32;
    fn propose_remove_owner(ref self: T, proposer: u32, owner_id: u32) -> felt252;
    fn execute_remove_owner(ref self: T, op_id: felt252, owner_id: u32);
    fn propose_rotate_owner(
        ref self: T, proposer: u32, owner_id: u32, new_pubkey_bytes: Array<felt252>,
    ) -> felt252;
    fn execute_rotate_owner(
        ref self: T, op_id: felt252, owner_id: u32, new_pubkey_bytes: Array<felt252>,
    );
    fn propose_add_verifier_class(
        ref self: T, proposer: u32, kind: felt252, class_hash: ClassHash,
    ) -> felt252;
    fn execute_add_verifier_class(
        ref self: T, op_id: felt252, kind: felt252, class_hash: ClassHash,
    );
    fn propose_remove_verifier_class(ref self: T, proposer: u32, kind: felt252) -> felt252;
    fn execute_remove_verifier_class(ref self: T, op_id: felt252, kind: felt252);
    fn initiate_recovery(
        ref self: T,
        proposer: u32,
        new_owner_kind: felt252,
        new_pubkey_bytes: Array<felt252>,
        new_role: felt252,
        new_weight: u8,
        new_label: felt252,
    );
    fn finalize_recovery(
        ref self: T,
        new_owner_kind: felt252,
        new_pubkey_bytes: Array<felt252>,
        new_role: felt252,
        new_weight: u8,
        new_label: felt252,
    ) -> u32;
    fn get_pending_recovery(self: @T) -> PendingRecovery;
    fn get_pending_op(self: @T, op_id: felt252) -> PendingOp;
    fn get_session_data(self: @T, session_key: felt252) -> SessionData;
    fn revoke_all_session_keys(ref self: T);
    fn cancel_recovery(ref self: T, canceller: u32);
}

fn kp(s: felt252) -> KP {
    StarkCurveKeyPairImpl::from_secret_key(s)
}
fn addr(f: felt252) -> ContractAddress {
    f.try_into().unwrap()
}
const T0: u64 = 1_000_000;
const DAY: u64 = 86_400;

fn deploy(owner: KP) -> ContractAddress {
    let v = *declare("StarkVerifier").unwrap().contract_class().class_hash;
    let (a, _) = declare("ShhhAccount")
        .unwrap()
        .contract_class()
        .deploy(@array!['STARK', v.into(), 1, owner.public_key, 'p'])
        .unwrap();
    start_cheat_chain_id_global('SN_MAIN');
    start_cheat_block_timestamp_global(T0);
    a
}
fn token(holder: ContractAddress) -> ILedgerErc20Dispatcher {
    let (t, _) = declare("LedgerErc20").unwrap().contract_class().deploy(@array![0]).unwrap();
    let t = ILedgerErc20Dispatcher { contract_address: t };
    t.mint(holder, 1_000_000);
    t
}
fn oe(now: u64, nonce: felt252, calls: Array<Call>) -> OutsideExecution {
    OutsideExecution {
        caller: addr('ANY_CALLER'),
        nonce,
        execute_after: now - 1,
        execute_before: now + 3_600,
        calls: calls.span(),
    }
}
fn sess_sig(a: ContractAddress, o: @OutsideExecution, k: KP) -> Array<felt252> {
    let (r, s) = k.sign(compute_snip12_hash(o, a, 'SN_MAIN')).unwrap();
    array![k.public_key, r, s, 0xffffffff]
}
fn own_sig(a: ContractAddress, o: @OutsideExecution, id: u32, k: KP) -> Array<felt252> {
    let (r, s) = k.sign(compute_snip12_hash(o, a, 'SN_MAIN')).unwrap();
    array![SIG_VERSION_V2_SNIP12, id.into(), 'STARK', r, s]
}
fn run_session(a: ContractAddress, now: u64, nonce: felt252, k: KP, c: Call) {
    start_cheat_block_timestamp_global(now);
    let o = oe(now, nonce, array![c]);
    let sig = sess_sig(a, @o, k);
    ISRC9_V2Dispatcher { contract_address: a }.execute_from_outside_v2(o, sig.span());
}
fn run_owner(a: ContractAddress, now: u64, nonce: felt252, id: u32, k: KP, calls: Array<Call>) {
    start_cheat_block_timestamp_global(now);
    let o = oe(now, nonce, calls);
    let sig = own_sig(a, @o, id, k);
    ISRC9_V2Dispatcher { contract_address: a }.execute_from_outside_v2(o, sig.span());
}
fn as_self(a: ContractAddress) -> IAccDispatcher {
    start_cheat_caller_address(a, a);
    IAccDispatcher { contract_address: a }
}
fn acc(a: ContractAddress) -> IAccDispatcher {
    stop_cheat_caller_address(a);
    IAccDispatcher { contract_address: a }
}
const THIEF: felt252 = 0xbad;

fn with_guardian(owner: KP, g: KP) -> ContractAddress {
    let a = deploy(owner);
    let s = as_self(a);
    let op = s.propose_add_owner(0, 'STARK', array![g.public_key], 'GUARDIAN', 1, 'g');
    start_cheat_block_timestamp_global(T0 + 2 * DAY);
    s.execute_add_owner(op, 'STARK', array![g.public_key], 'GUARDIAN', 1, 'g');
    acc(a);
    a
}
fn init_call(a: ContractAddress, id: u32, kind: felt252, pk: felt252) -> Call {
    Call {
        to: a,
        selector: selector!("initiate_recovery"),
        calldata: array![id.into(), kind, 1, pk, 'OWNER', 1, 'r'].span(),
    }
}

fn send(t: ILedgerErc20Dispatcher, amount: felt252) -> Call {
    Call {
        to: t.contract_address,
        selector: selector!("transfer"),
        calldata: array![THIEF, amount, 0].span(),
    }
}
/// Session on `transfer` with a limit on `usdc` only.
fn limited_session(a: ContractAddress, usdc: ContractAddress, k: KP, allowed: Array<felt252>) {
    let s = as_self(a);
    s.add_or_update_session_key(k.public_key, 0xffffffff, 10, allowed);
    s.set_spending_policy(k.public_key, usdc, 100, 100, DAY);
    acc(a);
}

// ---- a limit covers every token ----

#[test]
#[should_panic(expected: 'Spending: token has no limit')]
fn test_v8_6_limited_session_cannot_spend_another_token() {
    let a = deploy(kp(1111));
    let (usdc, strk) = (token(a), token(a));
    let k = kp(2222);
    limited_session(a, usdc.contract_address, k, array![selector!("transfer")]);
    run_session(a, T0, 1, k, send(strk, 1));
}

#[test]
fn test_v8_6_limited_session_spends_its_token() {
    let a = deploy(kp(1111));
    let usdc = token(a);
    let k = kp(2222);
    limited_session(a, usdc.contract_address, k, array![selector!("transfer")]);
    run_session(a, T0, 1, k, send(usdc, 100));
    assert!(usdc.balance_of(addr(THIEF)) == 100);
}

#[test]
#[should_panic(expected: 'SESSION: limit needs whitelist')]
fn test_v8_6_limit_without_whitelist_is_refused() {
    let a = deploy(kp(1111));
    let usdc = token(a);
    let k = kp(2222);
    limited_session(a, usdc.contract_address, k, array![]);
    run_session(a, T0, 1, k, send(usdc, 1));
}

/// Updating a policy counts once, and removing the last one lifts the limit.
#[test]
fn test_v8_6_policy_count_follows_updates_and_removal() {
    let a = deploy(kp(1111));
    let (usdc, strk) = (token(a), token(a));
    let k = kp(2222);
    limited_session(a, usdc.contract_address, k, array![selector!("transfer")]);
    let s = as_self(a);
    s.set_spending_policy(k.public_key, usdc.contract_address, 50, 50, DAY);
    s.remove_spending_policy(k.public_key, usdc.contract_address);
    s.remove_spending_policy(k.public_key, usdc.contract_address);
    acc(a);
    run_session(a, T0, 1, k, send(strk, 7));
    assert!(strk.balance_of(addr(THIEF)) == 7);
}

// ---- ending every session ----

#[test]
#[should_panic(expected: 'SESSION: call not allowed')]
fn test_v8_6_revoke_all_ends_sessions() {
    let a = deploy(kp(1111));
    let t = token(a);
    let k = kp(2222);
    let s = as_self(a);
    s.add_or_update_session_key(k.public_key, 0xffffffff, 10, array![selector!("transfer")]);
    s.revoke_all_session_keys();
    assert!(s.get_session_data(k.public_key).valid_until == 0);
    acc(a);
    run_session(a, T0, 1, k, send(t, 1));
}

#[test]
fn test_v8_6_session_added_after_revoke_all_works() {
    let a = deploy(kp(1111));
    let t = token(a);
    let k = kp(2222);
    let s = as_self(a);
    s.revoke_all_session_keys();
    s.add_or_update_session_key(k.public_key, 0xffffffff, 10, array![selector!("transfer")]);
    acc(a);
    run_session(a, T0, 1, k, send(t, 1));
    assert!(t.balance_of(addr(THIEF)) == 1);
}

#[test]
#[should_panic(expected: 'SHHH: caller != self')]
fn test_v8_6_revoke_all_needs_the_account() {
    let a = deploy(kp(1111));
    acc(a).revoke_all_session_keys();
}

#[test]
#[should_panic(expected: 'SESSION: call not allowed')]
fn test_v8_6_session_cannot_revoke_all() {
    let a = deploy(kp(1111));
    let k = kp(2222);
    as_self(a)
        .add_or_update_session_key(
            k.public_key, 0xffffffff, 10, array![selector!("revoke_all_session_keys")],
        );
    acc(a);
    run_session(
        a,
        T0,
        1,
        k,
        Call { to: a, selector: selector!("revoke_all_session_keys"), calldata: array![].span() },
    );
}

// ---- a rotated or removed key leaves nothing behind ----

/// The stolen key added a session and proposed an owner; then it's rotated.
fn rotated_after_theft() -> (ContractAddress, KP, KP, felt252) {
    let (stolen, clean, back, evil) = (kp(1111), kp(5555), kp(2222), kp(4444));
    let a = deploy(stolen);
    let s = as_self(a);
    s.add_or_update_session_key(back.public_key, 0xffffffffffffffff, 0xffffffff, array![]);
    let op_add = s.propose_add_owner(0, 'STARK', array![evil.public_key], 'OWNER', 1, 'x');
    let op = s.propose_rotate_owner(0, 0, array![clean.public_key]);
    start_cheat_block_timestamp_global(T0 + DAY);
    s.execute_rotate_owner(op, 0, array![clean.public_key]);
    assert!(s.get_pending_op(op).executed && !s.get_pending_op(op).cancelled);
    assert!(s.get_pending_op(op_add).cancelled);
    acc(a);
    (a, back, evil, op_add)
}

#[test]
#[should_panic(expected: 'SESSION: call not allowed')]
fn test_v8_6_rotation_ends_sessions() {
    let (a, back, _, _) = rotated_after_theft();
    run_session(a, T0 + 30 * DAY, 2, back, send(token(a), 1));
}

#[test]
#[should_panic(expected: 'OP: voided by owner change')]
fn test_v8_6_rotation_voids_pending_ops() {
    let (a, _, evil, op_add) = rotated_after_theft();
    start_cheat_block_timestamp_global(T0 + 3 * DAY);
    acc(a).execute_add_owner(op_add, 'STARK', array![evil.public_key], 'OWNER', 1, 'x');
}

#[test]
fn test_v8_6_ops_proposed_after_rotation_work() {
    let (a, _, evil, _) = rotated_after_theft();
    let s = as_self(a);
    let op = s.propose_add_owner(0, 'STARK', array![evil.public_key], 'OWNER', 1, 'x');
    start_cheat_block_timestamp_global(T0 + 4 * DAY);
    assert!(s.execute_add_owner(op, 'STARK', array![evil.public_key], 'OWNER', 1, 'x') == 1);
}

// ---- recovery ----

#[test]
#[should_panic(expected: 'SHHH: verifier missing')]
fn test_v8_6_recovery_to_an_unregistered_kind_is_refused_at_start() {
    let g = kp(3333);
    let a = with_guardian(kp(1111), g);
    as_self(a).initiate_recovery(1, 'SECP256K1', array![kp(4444).public_key], 'OWNER', 1, 'r');
}

#[test]
#[should_panic(expected: 'OWNERS: duplicate pubkey_hash')]
fn test_v8_6_recovery_to_an_existing_key_is_refused_at_start() {
    let g = kp(3333);
    let a = with_guardian(kp(1111), g);
    as_self(a).initiate_recovery(1, 'STARK', array![g.public_key], 'OWNER', 1, 'r');
}

fn started(a: ContractAddress, g: KP, new: KP, now: u64, nonce: felt252) {
    run_owner(a, now, nonce, 1, g, array![init_call(a, 1, 'STARK', new.public_key)]);
}

#[test]
fn test_v8_6_expired_recovery_can_be_started_again_and_finishes() {
    let (g, lost, new) = (kp(3333), kp(4444), kp(5555));
    let a = with_guardian(kp(1111), g);
    let t1 = T0 + 3 * DAY;
    started(a, g, lost, t1, 1);
    let t2 = t1 + 21 * DAY + 1;
    started(a, g, new, t2, 2);
    start_cheat_block_timestamp_global(t2 + 7 * DAY);
    let id = acc(a).finalize_recovery('STARK', array![new.public_key], 'OWNER', 1, 'r');
    let t = token(a);
    run_owner(a, t2 + 7 * DAY, 3, id, new, array![send(t, 5)]);
    assert!(t.balance_of(addr(THIEF)) == 5);
}

#[test]
#[should_panic(expected: 'H1: subcall failed')]
fn test_v8_6_live_recovery_cannot_be_replaced() {
    let (g, first, second) = (kp(3333), kp(4444), kp(5555));
    let a = with_guardian(kp(1111), g);
    let t1 = T0 + 3 * DAY;
    started(a, g, first, t1, 1);
    started(a, g, second, t1 + 21 * DAY, 2);
}

#[test]
#[should_panic(expected: 'RECOVERY: expired')]
fn test_v8_6_expired_recovery_cannot_finalize() {
    let (g, new) = (kp(3333), kp(4444));
    let a = with_guardian(kp(1111), g);
    let t1 = T0 + 3 * DAY;
    started(a, g, new, t1, 1);
    start_cheat_block_timestamp_global(t1 + 21 * DAY + 1);
    acc(a).finalize_recovery('STARK', array![new.public_key], 'OWNER', 1, 'r');
}

#[test]
#[should_panic(expected: 'RECOVERY: no pending op')]
fn test_v8_6_removing_the_guardian_stops_its_recovery() {
    let (g, evil) = (kp(3333), kp(4444));
    let a = with_guardian(kp(1111), g);
    let t1 = T0 + 3 * DAY;
    started(a, g, evil, t1, 1);
    let s = as_self(a);
    let op = s.propose_remove_owner(0, 1);
    start_cheat_block_timestamp_global(t1 + DAY);
    s.execute_remove_owner(op, 1);
    acc(a);
    start_cheat_block_timestamp_global(t1 + 7 * DAY);
    acc(a).finalize_recovery('STARK', array![evil.public_key], 'OWNER', 1, 'r');
}

/// An owner's signature may name any guardian as the proposer, so a stolen
/// owner key can start a recovery in the guardian's name.
#[test]
#[should_panic(expected: 'RECOVERY: no pending op')]
fn test_v8_6_rotating_a_stolen_key_stops_the_recovery_it_started() {
    let (stolen, evil) = (kp(1111), kp(4444));
    let a = with_guardian(stolen, kp(3333));
    let t1 = T0 + 3 * DAY;
    run_owner(a, t1, 1, 0, stolen, array![init_call(a, 1, 'STARK', evil.public_key)]);
    let clean = kp(5555).public_key;
    let s = as_self(a);
    let op = s.propose_rotate_owner(0, 0, array![clean]);
    start_cheat_block_timestamp_global(t1 + DAY);
    s.execute_rotate_owner(op, 0, array![clean]);
    start_cheat_block_timestamp_global(t1 + 7 * DAY);
    acc(a).finalize_recovery('STARK', array![evil.public_key], 'OWNER', 1, 'r');
}

/// The guardian can start over right after the rotation.
#[test]
fn test_v8_6_recovery_can_restart_after_a_rotation() {
    let (g, new) = (kp(3333), kp(4444));
    let a = with_guardian(kp(1111), g);
    let t1 = T0 + 3 * DAY;
    started(a, g, new, t1, 1);
    let clean = kp(5555).public_key;
    let s = as_self(a);
    let op = s.propose_rotate_owner(0, 0, array![clean]);
    start_cheat_block_timestamp_global(t1 + DAY);
    s.execute_rotate_owner(op, 0, array![clean]);
    acc(a);
    started(a, g, new, t1 + DAY, 2);
    assert!(acc(a).get_pending_recovery().is_active);
}

#[test]
#[should_panic(expected: 'SESSION: call not allowed')]
fn test_v8_6_recovery_ends_sessions() {
    let (g, new, k) = (kp(3333), kp(4444), kp(2222));
    let a = with_guardian(kp(1111), g);
    as_self(a)
        .add_or_update_session_key(k.public_key, 0xffffffff, 10, array![selector!("transfer")]);
    let t1 = T0 + 3 * DAY;
    acc(a);
    started(a, g, new, t1, 1);
    start_cheat_block_timestamp_global(t1 + 7 * DAY);
    acc(a).finalize_recovery('STARK', array![new.public_key], 'OWNER', 1, 'r');
    run_session(a, t1 + 7 * DAY, 2, k, send(token(a), 1));
}

// ---- keys that could never sign ----

#[test]
#[should_panic(expected: 'SHHH: kind in use')]
fn test_v8_6_verifier_of_an_active_owner_cannot_be_removed() {
    let a = deploy(kp(1111));
    let v = *declare("StarkVerifier").unwrap().contract_class().class_hash;
    let s = as_self(a);
    let op = s.propose_add_verifier_class(0, 'K2', v);
    start_cheat_block_timestamp_global(T0 + 2 * DAY);
    s.execute_add_verifier_class(op, 'K2', v);
    let op = s.propose_add_owner(0, 'K2', array![kp(6666).public_key], 'OWNER', 1, 'b');
    start_cheat_block_timestamp_global(T0 + 4 * DAY);
    s.execute_add_owner(op, 'K2', array![kp(6666).public_key], 'OWNER', 1, 'b');
    let op = s.propose_remove_verifier_class(0, 'K2');
    start_cheat_block_timestamp_global(T0 + 5 * DAY);
    s.execute_remove_verifier_class(op, 'K2');
}

#[test]
fn test_v8_6_bls_account_cannot_be_deployed() {
    let v = *declare("Bls12_381MinSigVerifier").unwrap().contract_class().class_hash;
    let mut cd: Array<felt252> = array!['BLS12_381', v.into()];
    super::signer_bls12_381_fixture::fixture_pubkey().serialize(ref cd);
    cd.append('bls');
    match declare("ShhhAccount").unwrap().contract_class().deploy(@cd) {
        Result::Ok(_) => core::panic_with_felt252('deployed'),
        Result::Err(e) => assert!(*e.at(0) == 'SHHH: BLS cannot sign'),
    }
}

#[test]
fn test_v8_6_primary_key_off_its_curve_cannot_be_deployed() {
    let v = *declare("P256Verifier").unwrap().contract_class().class_hash;
    let cd: Array<felt252> = array!['P256', v.into(), 4, 1, 1, 1, 1, 'bad'];
    match declare("ShhhAccount").unwrap().contract_class().deploy(@cd) {
        Result::Ok(_) => core::panic_with_felt252('deployed'),
        Result::Err(e) => assert!(*e.at(0) == 'M1: invalid pubkey'),
    }
}

// ---- migration ----

/// A limit stored by the legacy contract isn't shown as current: the owner
/// sets it again, and then the V8.6 rules apply.
#[test]
fn test_v8_6_legacy_limits_read_as_empty() {
    let a = deploy(kp(1111));
    let t = token(a).contract_address;
    let slot = snforge_std::map_entry_address(selector!("policies"), array![7, t.into()].span());
    snforge_std::store(a, slot, array![100, 0, 100, 0, DAY.into(), 0, 0, T0.into()].span());
    assert!(acc(a).get_spending_policy(7, t).max_per_window == 0);
}

/// The nonces live where the legacy contract (OpenZeppelin SRC9Component)
/// wrote them, so a payment it already made can't be replayed.
#[test]
fn test_v8_6_reads_legacy_nonces() {
    let a = deploy(kp(1111));
    snforge_std::store(
        a,
        snforge_std::map_entry_address(selector!("SRC9_nonces"), array![77].span()),
        array![1].span(),
    );
    let src9 = ISRC9_V2Dispatcher { contract_address: a };
    assert!(!src9.is_valid_outside_execution_nonce(77));
    assert!(src9.is_valid_outside_execution_nonce(78));
}

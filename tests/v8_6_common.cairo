//! What the V8.6 test files share.

use shhh_wallet::governance::pending_ops::PendingOp;
use shhh_wallet::outside_execution::{
    ISRC9_V2Dispatcher, ISRC9_V2DispatcherTrait, OutsideExecution, SIG_VERSION_V2_SNIP12,
    SIG_VERSION_V2_THRESHOLD, compute_snip12_hash,
};
use shhh_wallet::owner_set::interface::OwnerRecord;
use shhh_wallet::recovery::component::RecoveryComponent::PendingRecovery;
use shhh_wallet::session_key::interface::SessionData;
use shhh_wallet::spending_policy::interface::SpendingPolicy;
use snforge_std::signature::stark_curve::{StarkCurveKeyPairImpl, StarkCurveSignerImpl};
use snforge_std::signature::{KeyPair, SignerTrait};
use snforge_std::{
    ContractClassTrait, DeclareResultTrait, declare, start_cheat_block_timestamp_global,
    start_cheat_caller_address, start_cheat_chain_id_global, stop_cheat_caller_address,
};
use starknet::account::Call;
use starknet::{ClassHash, ContractAddress};

#[starknet::interface]
pub trait IAcc<T> {
    fn is_valid_signature(self: @T, hash: felt252, signature: Array<felt252>) -> felt252;
    fn supports_interface(self: @T, interface_id: felt252) -> bool;
    fn propose_upgrade(
        ref self: T, proposer: u32, new_class: ClassHash, data: Array<felt252>,
    ) -> felt252;
    fn execute_upgrade(ref self: T, op_id: felt252, new_class: ClassHash, data: Array<felt252>);
    fn accept_upgrade(ref self: T, data: Array<felt252>) -> felt252;
    fn cancel_pending_op(ref self: T, op_id: felt252);
    fn propose_set_threshold(ref self: T, proposer: u32, new: u8) -> felt252;
    fn execute_set_threshold(ref self: T, op_id: felt252, new: u8);
    fn get_owner(self: @T, owner_id: u32) -> OwnerRecord;
    fn get_verifier_class(self: @T, kind: felt252) -> ClassHash;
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
    ) -> SpendingPolicy;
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

pub type KP = KeyPair<felt252, felt252>;

pub fn kp(s: felt252) -> KP {
    StarkCurveKeyPairImpl::from_secret_key(s)
}
pub fn addr(f: felt252) -> ContractAddress {
    f.try_into().unwrap()
}
pub const T0: u64 = 1_000_000;
pub const DAY: u64 = 86_400;

pub fn deploy(owner: KP) -> ContractAddress {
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
pub fn oe(now: u64, nonce: felt252, calls: Array<Call>) -> OutsideExecution {
    OutsideExecution {
        caller: addr('ANY_CALLER'),
        nonce,
        execute_after: now - 1,
        execute_before: now + 3_600,
        calls: calls.span(),
    }
}
pub fn sess_sig(a: ContractAddress, o: @OutsideExecution, k: KP) -> Array<felt252> {
    let (r, s) = k.sign(compute_snip12_hash(o, a, 'SN_MAIN')).unwrap();
    array![k.public_key, r, s, 0xffffffff]
}
pub fn own_sig(a: ContractAddress, o: @OutsideExecution, id: u32, k: KP) -> Array<felt252> {
    let (r, s) = k.sign(compute_snip12_hash(o, a, 'SN_MAIN')).unwrap();
    array![SIG_VERSION_V2_SNIP12, id.into(), 'STARK', r, s]
}
pub fn run_session(a: ContractAddress, now: u64, nonce: felt252, k: KP, c: Call) {
    start_cheat_block_timestamp_global(now);
    let o = oe(now, nonce, array![c]);
    let sig = sess_sig(a, @o, k);
    ISRC9_V2Dispatcher { contract_address: a }.execute_from_outside_v2(o, sig.span());
}
pub fn run_owner(a: ContractAddress, now: u64, nonce: felt252, id: u32, k: KP, calls: Array<Call>) {
    start_cheat_block_timestamp_global(now);
    let o = oe(now, nonce, calls);
    let sig = own_sig(a, @o, id, k);
    ISRC9_V2Dispatcher { contract_address: a }.execute_from_outside_v2(o, sig.span());
}
pub fn as_self(a: ContractAddress) -> IAccDispatcher {
    start_cheat_caller_address(a, a);
    IAccDispatcher { contract_address: a }
}
pub fn acc(a: ContractAddress) -> IAccDispatcher {
    stop_cheat_caller_address(a);
    IAccDispatcher { contract_address: a }
}
pub fn class_of(name: ByteArray) -> ClassHash {
    *declare(name).unwrap().contract_class().class_hash
}
/// `[V2_SNIP12, id, 'STARK', r, s]` over any hash.
pub fn envelope(hash: felt252, id: u32, k: KP) -> Array<felt252> {
    let (r, s) = k.sign(hash).unwrap();
    array![SIG_VERSION_V2_SNIP12, id.into(), 'STARK', r, s]
}
/// Threshold envelope with two STARK owners.
pub fn both(hash: felt252, id_a: u32, a: KP, id_b: u32, b: KP) -> Array<felt252> {
    let (ra, sa) = a.sign(hash).unwrap();
    let (rb, sb) = b.sign(hash).unwrap();
    array![
        SIG_VERSION_V2_THRESHOLD, 2, 4, id_a.into(), 'STARK', ra, sa, 4, id_b.into(), 'STARK', rb,
        sb,
    ]
}
/// Adds a STARK key with `role` and returns the time after its timelock.
pub fn add_key(a: ContractAddress, now: u64, k: KP, role: felt252) -> u64 {
    let s = as_self(a);
    start_cheat_block_timestamp_global(now);
    let op = s.propose_add_owner(0, 'STARK', array![k.public_key], role, 1, 'k');
    start_cheat_block_timestamp_global(now + 2 * DAY);
    s.execute_add_owner(op, 'STARK', array![k.public_key], role, 1, 'k');
    acc(a);
    now + 2 * DAY
}
pub fn set_threshold(a: ContractAddress, now: u64, new: u8) -> u64 {
    let s = as_self(a);
    start_cheat_block_timestamp_global(now);
    let op = s.propose_set_threshold(0, new);
    start_cheat_block_timestamp_global(now + 2 * DAY);
    s.execute_set_threshold(op, new);
    acc(a);
    now + 2 * DAY
}

//! This class against mainnet's own classes and tokens. Reads a public node and
//! executes locally: nothing is sent, and the new class never leaves the
//! machine. Skipped by default because it needs the network:
//!
//!   snforge test fork_v8_6 --include-ignored

use core::poseidon::poseidon_hash_span;
use shhh_wallet::account::ShhhAccount::ISRC6_ID;
use shhh_wallet::governance::pending_ops::OP_UPGRADE;
use shhh_wallet::migration::KIND_MOVE;
use shhh_wallet::outside_execution::{ISRC9_V2Dispatcher, ISRC9_V2DispatcherTrait};
use shhh_wallet::signer::interface::{ISignerDispatcherTrait, ISignerLibraryDispatcher};
use snforge_std::{
    Token, get_class_hash, set_balance, start_cheat_block_timestamp_global,
    start_cheat_chain_id_global,
};
use starknet::account::Call;
use starknet::syscalls::deploy_syscall;
use starknet::{ClassHash, ContractAddress, SyscallResultTrait, VALIDATED, get_block_timestamp};
use super::signer_ed25519_fixture::{
    fixture_message_hash, fixture_pubkey_high, fixture_pubkey_low, fixture_signature_envelope,
};
use super::signer_eip191_fixture::{eip191_message_hash, eip191_pubkey, eip191_signature};
use super::signer_p256_fixture::{p256_message_hash, p256_pubkey, p256_signature_y_parity_0};
use super::signer_secp256k1_fixture::{
    secp256k1_message_hash, secp256k1_pubkey, secp256k1_signature,
};
use super::signer_webauthn_fixture::{
    webauthn_message_hash, webauthn_pubkey, webauthn_signature_envelope,
};
use super::v8_6_common::{
    DAY, IAccDispatcher, IAccDispatcherTrait, acc, addr, as_self, class_of, deploy, envelope, kp,
    run_owner, run_session,
};

const V8_4: felt252 = 0x075dfb396145926bffa6beb659897f46cc082a50b211d80871cff7f1038fa58a;
const V8_5: felt252 = 0x067828c8b82ac723b4adb141f9aa8975e296d8c11179d22bb8d7203b32abd96a;
/// The `StarkVerifier` every mainnet wallet uses.
const STARK_VERIFIER: felt252 = 0x00d09209b2da9d49fc805ba26380ba4ce25aa641116c10eb178e1051a71dbf68;
/// Declared on mainnet on 2026-12-29.
const V8_6: felt252 = 0x048bf44a11a18aaa32f9d0ea54af1004215b35063d03964f4856dce7c0302606;
/// The `.stark` names, an ERC-721 anyone can mint.
const STARKNET_ID: felt252 = 0x05dbdedc203e92749e2e746e2d40a768d966bd243df04a6b712e222bc040a9af;
const STRK: felt252 = 0x04718f5a0fc34cc1af16a1cdee98ffb20c31f5cd61d6ab07201858f4287c938d;

#[starknet::interface]
trait IErc20<T> {
    fn allowance(self: @T, owner: ContractAddress, spender: ContractAddress) -> u256;
    fn balanceOf(self: @T, account: ContractAddress) -> u256;
}
fn erc20(token: felt252) -> IErc20Dispatcher {
    IErc20Dispatcher { contract_address: addr(token) }
}
fn send_strk(amount: felt252) -> Call {
    Call {
        to: addr(STRK), selector: selector!("transfer"), calldata: array![0xcafe, amount, 0].span(),
    }
}

/// A wallet of an old class, with everything an old class can leave behind:
/// a used nonce, a session, a guardian, a proposal and a recovery. Then the
/// owner moves it and stays with the same address, key and funds.
fn moves_in_place(old: felt252) {
    let (owner, session, guardian, evil) = (kp(1111), kp(2222), kp(3333), kp(4444));
    start_cheat_chain_id_global('SN_MAIN');
    let t0 = get_block_timestamp();
    start_cheat_block_timestamp_global(t0);
    let (a, _) = deploy_syscall(
        old.try_into().unwrap(),
        1,
        array!['STARK', STARK_VERIFIER, 1, owner.public_key, 'p'].span(),
        false,
    )
        .unwrap_syscall();
    set_balance(a, 1000, Token::STRK);

    let s = as_self(a);
    s.add_or_update_session_key(session.public_key, 0xffffffffffff, 100, array![]);
    let op = s.propose_add_owner(0, 'STARK', array![guardian.public_key], 'GUARDIAN', 1, 'g');
    start_cheat_block_timestamp_global(t0 + 2 * DAY);
    s.execute_add_owner(op, 'STARK', array![guardian.public_key], 'GUARDIAN', 1, 'g');
    acc(a);
    let now = t0 + 2 * DAY;
    run_owner(a, now, 7, 0, owner, array![send_strk(10)]);
    run_session(a, now, 8, session, send_strk(1));
    let s = as_self(a);
    let evil_op = s.propose_add_owner(0, 'STARK', array![evil.public_key], 'OWNER', 1, 'e');
    s.initiate_recovery(1, 'STARK', array![evil.public_key], 'OWNER', 1, 'r');
    acc(a);

    // One signature, two proposals.
    let new = class_of("ShhhAccount");
    let mover = class_of("InPlaceMover");
    run_owner(
        a,
        now,
        9,
        0,
        owner,
        array![
            Call {
                to: a,
                selector: selector!("propose_add_verifier_class"),
                calldata: array![0, KIND_MOVE, mover.into()].span(),
            },
            Call {
                to: a,
                selector: selector!("propose_add_owner"),
                calldata: array![0, KIND_MOVE, 1, new.into(), 'RECOVERY_ONLY', 1, 'move'].span(),
            },
        ],
    );
    let ids = proposed(a, now, mover, new);
    let now = now + 2 * DAY;
    start_cheat_block_timestamp_global(now);
    // The test itself calls, a stranger to the wallet.
    let anyone = IAccDispatcher { contract_address: a };
    anyone.execute_add_verifier_class(*ids.at(0), KIND_MOVE, mover);
    assert!(get_class_hash(a) == old.try_into().unwrap(), "moved too early");
    anyone.execute_add_owner(*ids.at(1), KIND_MOVE, array![new.into()], 'RECOVERY_ONLY', 1, 'move');

    // Same wallet, new class.
    assert!(get_class_hash(a) == new, "not moved");
    assert!(erc20(STRK).balanceOf(a) == 989);
    run_owner(a, now, 10, 0, owner, array![send_strk(9)]);
    assert!(erc20(STRK).balanceOf(a) == 980);
    assert!(acc(a).is_valid_signature(5, envelope(5, 0, owner)) == VALIDATED);
    assert!(acc(a).supports_interface(ISRC6_ID));

    // Nothing the old class had delegated is alive.
    let oe = ISRC9_V2Dispatcher { contract_address: a };
    assert!(!oe.is_valid_outside_execution_nonce(7), "old nonce free again");
    assert!(!oe.is_valid_outside_execution_nonce(8), "old nonce free again");
    assert!(acc(a).get_session_data(session.public_key).valid_until == 0, "session alive");
    assert!(acc(a).get_pending_op(evil_op).cancelled, "proposal alive");
    assert!(!acc(a).get_pending_recovery().is_active, "recovery alive");
    let zero: ClassHash = 0.try_into().unwrap();
    assert!(acc(a).get_verifier_class(KIND_MOVE) == zero, "mover registered");

    // The guardian is still there, and the entry the move left can go.
    assert!(acc(a).get_owner(1).role == 'GUARDIAN');
    assert!(acc(a).get_owner(2).role == 'RECOVERY_ONLY');
    let s = as_self(a);
    let op = s.propose_remove_owner(0, 2);
    start_cheat_block_timestamp_global(now + DAY);
    s.execute_remove_owner(op, 2);
    acc(a);
    run_owner(a, now + DAY, 11, 0, owner, array![send_strk(1)]);
}

/// Op ids are a hash of the proposal and the running count.
fn proposed(a: ContractAddress, now: u64, mover: ClassHash, new: ClassHash) -> Array<felt252> {
    let key = shhh_wallet::signer::interface::owner_commitment(
        KIND_MOVE, array![new.into()].span(),
    );
    let verifier = poseidon_hash_span(array![KIND_MOVE, mover.into()].span());
    let owner = poseidon_hash_span(array![KIND_MOVE, key, 'RECOVERY_ONLY', 1, 'move'].span());
    // The guardian and the hostile proposal came first.
    array![
        poseidon_hash_span(array!['ADD_VERIFIER', verifier, 0, now.into(), 2].span()),
        poseidon_hash_span(array!['ADD_OWNER', owner, 0, now.into(), 3].span()),
    ]
}

#[test]
#[ignore]
#[fork(url: "https://api.zan.top/public/starknet-mainnet/rpc/v0_10", block_number: 20245268)]
fn fork_v8_6_mainnet_v8_5_wallet_moves_in_place() {
    moves_in_place(V8_5);
}

#[test]
#[ignore]
#[fork(url: "https://api.zan.top/public/starknet-mainnet/rpc/v0_10", block_number: 20245268)]
fn fork_v8_6_mainnet_v8_4_wallet_moves_in_place() {
    moves_in_place(V8_4);
}

#[starknet::interface]
trait INames<T> {
    fn get_approved(self: @T, token_id: u256) -> ContractAddress;
}

/// A V8.6 wallet with a session that approved an NFT, moved to this class
/// with V8.6's own upgrade.
fn from_v8_6() -> (ContractAddress, u64) {
    let (owner, session) = (kp(1111), kp(2222));
    start_cheat_chain_id_global('SN_MAIN');
    let t0 = get_block_timestamp();
    start_cheat_block_timestamp_global(t0);
    let (a, _) = deploy_syscall(
        V8_6.try_into().unwrap(),
        3,
        array!['STARK', STARK_VERIFIER, 1, owner.public_key, 'p'].span(),
        false,
    )
        .unwrap_syscall();
    set_balance(a, 1000, Token::STRK);
    let s = as_self(a);
    s.add_or_update_session_key(session.public_key, 0xffffffff, 100, array![]);
    acc(a);
    let new = class_of("ShhhAccount");
    let mint = Call {
        to: addr(STARKNET_ID), selector: selector!("mint"), calldata: array![NAME].span(),
    };
    let propose = Call {
        to: a, selector: selector!("propose_upgrade"), calldata: array![0, new.into(), 0].span(),
    };
    run_owner(a, t0, 7, 0, owner, array![mint, propose]);
    run_session(a, t0, 8, session, approve_name());
    let approved = INamesDispatcher { contract_address: addr(STARKNET_ID) }
        .get_approved(NAME.into());
    assert!(approved == addr(0xbad), "V8.6 leaves the NFT approved");

    let payload = poseidon_hash_span(
        array![new.into(), poseidon_hash_span(array![].span())].span(),
    );
    let op = poseidon_hash_span(array![OP_UPGRADE, payload, 0, t0.into(), 0].span());
    let now = t0 + 2 * DAY;
    start_cheat_block_timestamp_global(now);
    IAccDispatcher { contract_address: a }.execute_upgrade(op, new, array![]);
    assert!(get_class_hash(a) == new, "not moved");
    (a, now)
}
const NAME: felt252 = 987654321012;
fn approve_name() -> Call {
    Call {
        to: addr(STARKNET_ID),
        selector: selector!("approve"),
        calldata: array![0xbad, NAME, 0].span(),
    }
}

#[test]
#[ignore]
#[fork(url: "https://api.zan.top/public/starknet-mainnet/rpc/v0_10", block_number: 20270859)]
fn fork_v8_7_mainnet_v8_6_wallet_upgrades() {
    let (owner, session) = (kp(1111), kp(2222));
    let (a, now) = from_v8_6();
    run_owner(a, now, 10, 0, owner, array![send_strk(9)]);
    assert!(erc20(STRK).balanceOf(a) == 991);
    let oe = ISRC9_V2Dispatcher { contract_address: a };
    assert!(!oe.is_valid_outside_execution_nonce(7), "old nonce free again");
    assert!(!oe.is_valid_outside_execution_nonce(8), "old nonce free again");
    assert!(acc(a).get_session_data(session.public_key).valid_until == 0, "session alive");
    assert!(acc(a).is_valid_signature(5, envelope(5, 0, owner)) == VALIDATED);
}

/// The same call that V8.6 let through.
#[test]
#[ignore]
#[should_panic(expected: 'Spending: allowance unreadable')]
#[fork(url: "https://api.zan.top/public/starknet-mainnet/rpc/v0_10", block_number: 20270859)]
fn fork_v8_7_session_cannot_approve_a_real_nft() {
    let (a, now) = from_v8_6();
    let s = as_self(a);
    s.add_or_update_session_key(kp(2222).public_key, 0xffffffff, 100, array![]);
    acc(a);
    run_session(a, now, 11, kp(2222), approve_name());
}

/// A session with a limit approves a spender on a real token. Afterwards the
/// allowance must be zero, whatever the token's own code does.
fn allowance_is_cleared(token: felt252) {
    let (owner, session) = (kp(1111), kp(2222));
    let a = deploy(owner);
    let now = super::v8_6_common::T0;
    let s = as_self(a);
    s
        .add_or_update_session_key(
            session.public_key, 0xffffffffffff, 100, array![selector!("approve")],
        );
    s.set_spending_policy(session.public_key, addr(token), 100, 100, DAY);
    acc(a);
    let approve = Call {
        to: addr(token), selector: selector!("approve"), calldata: array![0xbad, 100, 0].span(),
    };
    run_session(a, now, 1, session, approve);
    assert!(erc20(token).allowance(a, addr(0xbad)) == 0);
    // The token does keep what the owner approves, so zero means cleared.
    run_owner(a, now, 2, 0, owner, array![approve]);
    assert!(erc20(token).allowance(a, addr(0xbad)) == 100);
}

#[test]
#[ignore]
#[fork(url: "https://api.zan.top/public/starknet-mainnet/rpc/v0_10", block_number: 20245268)]
fn fork_v8_6_allowance_cleared_on_strk() {
    allowance_is_cleared(0x04718f5a0fc34cc1af16a1cdee98ffb20c31f5cd61d6ab07201858f4287c938d);
}

#[test]
#[ignore]
#[fork(url: "https://api.zan.top/public/starknet-mainnet/rpc/v0_10", block_number: 20245268)]
fn fork_v8_6_allowance_cleared_on_usdc() {
    allowance_is_cleared(0x033068f6539f8e6e6b131e6b2b814e6c34a5224bc66947c47dab9dfee93b35fb);
}

#[test]
#[ignore]
#[fork(url: "https://api.zan.top/public/starknet-mainnet/rpc/v0_10", block_number: 20245268)]
fn fork_v8_6_allowance_cleared_on_bridged_usdc() {
    allowance_is_cleared(0x053c91253bc9682c04929ca02ed00b3e423f6710d2ee7e0d5ebb06f3ecf368a8);
}

#[test]
#[ignore]
#[fork(url: "https://api.zan.top/public/starknet-mainnet/rpc/v0_10", block_number: 20245268)]
fn fork_v8_6_allowance_cleared_on_usdt() {
    allowance_is_cleared(0x068f5c6a61780768455de69077e07e89787839bf8166decfbf92b645209c0fb8);
}

#[test]
#[ignore]
#[fork(url: "https://api.zan.top/public/starknet-mainnet/rpc/v0_10", block_number: 20245268)]
fn fork_v8_6_allowance_cleared_on_eth() {
    allowance_is_cleared(0x049d36570d4e46f48e99674bd3fcc84644ddd6b96f7c741b1562b82f9e004dc7);
}

#[test]
#[ignore]
#[fork(url: "https://api.zan.top/public/starknet-mainnet/rpc/v0_10", block_number: 20245268)]
fn fork_v8_6_allowance_cleared_on_old_dai() {
    allowance_is_cleared(0x00da114221cb83fa859dbdb4c44beeaa0bb37c7537ad5ae66fe5e0efd20e6eb3);
}

#[test]
#[ignore]
#[fork(url: "https://api.zan.top/public/starknet-mainnet/rpc/v0_10", block_number: 20245268)]
fn fork_v8_6_allowance_cleared_on_wbtc() {
    allowance_is_cleared(0x03fe2b97c1fd336e750087d68b9b867997fd64a2661ff3ca5a7c771641e8e7ac);
}

/// A guardian whose recovery names the mover and a class of its own, ready
/// before the owners' second proposal is executed.
#[test]
#[ignore]
#[should_panic(expected: 'M1: invalid pubkey')]
#[fork(url: "https://api.zan.top/public/starknet-mainnet/rpc/v0_10", block_number: 20245268)]
fn fork_v8_6_guardian_cannot_choose_the_class_during_the_move() {
    let (owner, guardian) = (kp(1111), kp(3333));
    start_cheat_chain_id_global('SN_MAIN');
    let t0 = get_block_timestamp();
    start_cheat_block_timestamp_global(t0);
    let (a, _) = deploy_syscall(
        V8_5.try_into().unwrap(),
        2,
        array!['STARK', STARK_VERIFIER, 1, owner.public_key, 'p'].span(),
        false,
    )
        .unwrap_syscall();
    let s = as_self(a);
    let op = s.propose_add_owner(0, 'STARK', array![guardian.public_key], 'GUARDIAN', 1, 'g');
    start_cheat_block_timestamp_global(t0 + 2 * DAY);
    s.execute_add_owner(op, 'STARK', array![guardian.public_key], 'GUARDIAN', 1, 'g');
    let hostile: felt252 = class_of("NextClass").into();
    s.initiate_recovery(1, KIND_MOVE, array![hostile], 'OWNER', 1, 'x');
    let mover = class_of("InPlaceMover");
    let op = s.propose_add_verifier_class(0, KIND_MOVE, mover);
    acc(a);
    start_cheat_block_timestamp_global(t0 + 10 * DAY);
    acc(a).execute_add_verifier_class(op, KIND_MOVE, mover);
    acc(a).finalize_recovery(KIND_MOVE, array![hostile], 'OWNER', 1, 'x');
}

/// The verifier classes wallets use today were built with the previous
/// toolchain. The new account must keep understanding them.
fn declared_verifier(
    class: felt252, hash: felt252, key: Array<felt252>, signature: Array<felt252>,
) {
    let v = ISignerLibraryDispatcher { class_hash: class.try_into().unwrap() };
    assert!(v.validate_pubkey(key.span()), "key refused");
    assert!(v.verify(hash, key.span(), signature.span()), "signature refused");
    assert!(!v.verify(hash + 1, key.span(), signature.span()), "wrong hash accepted");
}

#[test]
#[ignore]
#[fork(url: "https://api.zan.top/public/starknet-mainnet/rpc/v0_10", block_number: 20245268)]
fn fork_v8_6_declared_verifier_p256() {
    declared_verifier(
        0x01b600709af54c8838e5f18ddad3a26feeb47cb124c239f55a0f1b7a780e2d8a,
        p256_message_hash(),
        p256_pubkey(),
        p256_signature_y_parity_0(),
    );
}

#[test]
#[ignore]
#[fork(url: "https://api.zan.top/public/starknet-mainnet/rpc/v0_10", block_number: 20245268)]
fn fork_v8_6_declared_verifier_webauthn() {
    declared_verifier(
        0x074f6efd2af9025cd8cab41a4565bc73b6ef097214c31352838fcdbac0a44657,
        webauthn_message_hash(),
        webauthn_pubkey(),
        webauthn_signature_envelope(),
    );
}

#[test]
#[ignore]
#[fork(url: "https://api.zan.top/public/starknet-mainnet/rpc/v0_10", block_number: 20245268)]
fn fork_v8_6_declared_verifier_eip191() {
    declared_verifier(
        0x03a75997862059c36cb8e204fb3027eb6d1fdf933488d42c2db4528118d084e6,
        eip191_message_hash(),
        eip191_pubkey(),
        eip191_signature(),
    );
}

#[test]
#[ignore]
#[fork(url: "https://api.zan.top/public/starknet-mainnet/rpc/v0_10", block_number: 20245268)]
fn fork_v8_6_declared_verifier_secp256k1() {
    declared_verifier(
        0x03e81667a46bd5287e09a9600fa98d28fdc477735f2689f5f4e8e95f37b67b74,
        secp256k1_message_hash(),
        secp256k1_pubkey(),
        secp256k1_signature(),
    );
}

#[test]
#[ignore]
#[fork(url: "https://api.zan.top/public/starknet-mainnet/rpc/v0_10", block_number: 20245268)]
fn fork_v8_6_declared_verifier_ed25519() {
    declared_verifier(
        0x030a7dfc03e59cef6e41699e734abd2df53ce393a052221c02c6e07665949f74,
        fixture_message_hash(),
        array![fixture_pubkey_low(), fixture_pubkey_high()],
        fixture_signature_envelope(),
    );
}

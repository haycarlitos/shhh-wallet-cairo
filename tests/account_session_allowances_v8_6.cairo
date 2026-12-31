//! V8.6: an allowance granted by a session does not outlive the
//! transaction that grants it. Every test goes through a signed session
//! outside execution.

use shhh_wallet::outside_execution::{
    ISRC9_V2Dispatcher, ISRC9_V2DispatcherTrait, OutsideExecution, compute_snip12_hash,
};
use shhh_wallet::test_helpers::ledger_erc20::{
    IApproveOnlyDispatcher, IApproveOnlyDispatcherTrait, ILedgerErc20Dispatcher,
    ILedgerErc20DispatcherTrait,
};
use snforge_std::signature::SignerTrait;
use snforge_std::signature::stark_curve::{StarkCurveKeyPairImpl, StarkCurveSignerImpl};
use snforge_std::{
    ContractClassTrait, DeclareResultTrait, declare, start_cheat_block_timestamp_global,
    start_cheat_caller_address, start_cheat_chain_id_global, stop_cheat_caller_address,
};
use starknet::ContractAddress;
use starknet::account::Call;

#[starknet::interface]
trait IAdmin<T> {
    fn add_or_update_session_key(
        ref self: T,
        session_key: felt252,
        valid_until: u64,
        max_calls: u32,
        allowed: Array<felt252>,
    );
    fn revoke_session_key(ref self: T, session_key: felt252);
    fn set_spending_policy(
        ref self: T,
        session_key: felt252,
        token: ContractAddress,
        max_per_call: u256,
        max_per_window: u256,
        window_seconds: u64,
    );
}

const SESSION_SECRET: felt252 = 0x5E5510_05E55_BEEF;
const VALID_UNTIL: u64 = 90_000_000;
const T0: u64 = 1_000_001;
const DAY: u64 = 86_400;
const SPENDER: felt252 = 0xB000;

fn addr(v: felt252) -> ContractAddress {
    v.try_into().unwrap()
}

fn token_at(token: ContractAddress) -> ILedgerErc20Dispatcher {
    ILedgerErc20Dispatcher { contract_address: token }
}

/// Account with 2000 tokens and a session that may move them in any way.
fn setup(free_self_pull: bool) -> (ContractAddress, ContractAddress, felt252) {
    let verifier = *declare("StarkVerifier").unwrap().contract_class().class_hash;
    let owner = StarkCurveKeyPairImpl::from_secret_key(0xA11CE);
    let (account, _) = declare("ShhhAccount")
        .unwrap()
        .contract_class()
        .deploy(@array!['STARK', verifier.into(), 1, owner.public_key, 'primary'])
        .unwrap();
    let (token, _) = declare("LedgerErc20")
        .unwrap()
        .contract_class()
        .deploy(@array![free_self_pull.into()])
        .unwrap();
    token_at(token).mint(account, 2000);
    let session = StarkCurveKeyPairImpl::from_secret_key(SESSION_SECRET).public_key;
    start_cheat_chain_id_global('SN_MAIN');
    start_cheat_block_timestamp_global(T0);
    as_account(account);
    IAdminDispatcher { contract_address: account }
        .add_or_update_session_key(
            session,
            VALID_UNTIL,
            100,
            array![
                selector!("approve"), selector!("increase_allowance"),
                selector!("increaseAllowance"), selector!("transfer_from"),
                selector!("transferFrom"), selector!("pull"),
            ],
        );
    stop_cheat_caller_address(account);
    (account, token, session)
}

fn as_account(account: ContractAddress) {
    start_cheat_caller_address(account, account);
}

/// 50 per call, 50 per day.
fn limit(account: ContractAddress, session: felt252, token: ContractAddress) {
    as_account(account);
    IAdminDispatcher { contract_address: account }.set_spending_policy(session, token, 50, 50, DAY);
    stop_cheat_caller_address(account);
}

fn grant(token: ContractAddress, selector: felt252, spender: felt252, amount: felt252) -> Call {
    Call { to: token, selector, calldata: array![spender, amount, 0].span() }
}

fn run(account: ContractAddress, calls: Array<Call>, nonce: felt252) {
    let now = starknet::get_block_timestamp();
    let oe = OutsideExecution {
        caller: addr('ANY_CALLER'),
        nonce,
        execute_after: now - 1,
        execute_before: now + 600,
        calls: calls.span(),
    };
    let key = StarkCurveKeyPairImpl::from_secret_key(SESSION_SECRET);
    let (r, s) = key.sign(compute_snip12_hash(@oe, account, 'SN_MAIN')).unwrap();
    ISRC9_V2Dispatcher { contract_address: account }
        .execute_from_outside_v2(oe, array![key.public_key, r, s, VALID_UNTIL.into()].span());
}

/// One grant a day for 30 days, then the owner revokes the session.
/// Returns the allowance left, added over the spenders.
fn thirty_days(selector: felt252, many_spenders: bool, limited: bool) -> u256 {
    let (account, token, session) = setup(false);
    if limited {
        limit(account, session, token);
    }
    let mut day: u64 = 0;
    while day != 30 {
        start_cheat_block_timestamp_global(T0 + day * DAY);
        let spender = if many_spenders {
            SPENDER + day.into()
        } else {
            SPENDER
        };
        run(account, array![grant(token, selector, spender, 50)], day.into());
        day += 1;
    }
    as_account(account);
    IAdminDispatcher { contract_address: account }.revoke_session_key(session);
    stop_cheat_caller_address(account);

    let mut left: u256 = 0;
    let mut i: felt252 = 0;
    while i != 30 {
        left += token_at(token).allowance(account, addr(SPENDER + i));
        i += 1;
    }
    left
}

#[test]
fn test_v8_6_increase_allowance_leaves_nothing_after_revoke() {
    assert!(thirty_days(selector!("increase_allowance"), false, true) == 0);
}

#[test]
fn test_v8_6_increase_allowance_camel_leaves_nothing_after_revoke() {
    assert!(thirty_days(selector!("increaseAllowance"), false, true) == 0);
}

#[test]
fn test_v8_6_approve_to_many_spenders_leaves_nothing_after_revoke() {
    assert!(thirty_days(selector!("approve"), true, true) == 0);
}

#[test]
fn test_v8_6_approve_without_a_policy_leaves_nothing_after_revoke() {
    assert!(thirty_days(selector!("approve"), false, false) == 0);
}

/// The normal use: approve a router and have it collect in the same batch.
#[test]
fn test_v8_6_approve_and_use_in_one_batch_works() {
    let (account, token, session) = setup(false);
    limit(account, session, token);
    let (router, _) = declare("Puller").unwrap().contract_class().deploy(@array![]).unwrap();
    let pull = Call {
        to: router,
        selector: selector!("pull"),
        calldata: array![token.into(), account.into(), 30, 0].span(),
    };
    run(account, array![grant(token, selector!("approve"), router.into(), 50), pull], 'swap');
    assert!(token_at(token).balance_of(router) == 30);
    assert!(token_at(token).allowance(account, router) == 0, "the unused 20 stays approved");
}

/// The same spender twice in one batch, and a batch with several tokens.
#[test]
fn test_v8_6_every_grant_of_a_batch_is_cleared() {
    let (account, token, _) = setup(false);
    let (other, _) = declare("LedgerErc20").unwrap().contract_class().deploy(@array![0]).unwrap();
    run(
        account,
        array![
            grant(token, selector!("approve"), SPENDER, 10),
            grant(token, selector!("increase_allowance"), SPENDER, 10),
            grant(other, selector!("approve"), SPENDER, 10),
        ],
        'batch',
    );
    assert!(token_at(token).allowance(account, addr(SPENDER)) == 0);
    assert!(token_at(other).allowance(account, addr(SPENDER)) == 0);
}

/// 2^128 has nothing in its low half.
#[test]
fn test_v8_7_allowance_only_in_the_high_half_is_cleared() {
    let (account, token, _) = setup(false);
    let huge = Call {
        to: token, selector: selector!("approve"), calldata: array![SPENDER, 0, 1].span(),
    };
    run(account, array![huge], 'huge');
    assert!(token_at(token).allowance(account, addr(SPENDER)) == 0);
}

/// The owner's own approvals to other spenders are not touched.
#[test]
fn test_v8_6_owner_allowance_to_another_spender_stays() {
    let (account, token, _) = setup(false);
    start_cheat_caller_address(token, account);
    token_at(token).approve(addr(0xC0FFEE), 700);
    stop_cheat_caller_address(token);
    run(account, array![grant(token, selector!("approve"), SPENDER, 10)], 'one');
    assert!(token_at(token).allowance(account, addr(0xC0FFEE)) == 700);
}

fn nft() -> ContractAddress {
    let (nft, _) = declare("ApproveOnlyNft").unwrap().contract_class().deploy(@array![]).unwrap();
    nft
}

/// `approve` on an NFT gives away a token id, and nothing here could take it
/// back afterwards. V8.6 let it through.
#[test]
#[should_panic(expected: 'Spending: allowance unreadable')]
fn test_v8_7_nft_approve_is_refused() {
    let (account, _, _) = setup(false);
    run(account, array![grant(nft(), selector!("approve"), SPENDER, 7)], 'nft');
}

#[test]
#[should_panic(expected: 'Spending: allowance unreadable')]
fn test_v8_6_policy_on_a_contract_without_allowance_reverts() {
    let (account, _, session) = setup(false);
    let nft = nft();
    limit(account, session, nft);
    run(account, array![grant(nft, selector!("approve"), SPENDER, 7)], 'nft');
}

fn stubborn(short_answer: felt252) -> ContractAddress {
    let (token, _) = declare("StubbornErc20")
        .unwrap()
        .contract_class()
        .deploy(@array![short_answer])
        .unwrap();
    token
}

/// A token may answer `false` instead of failing.
#[test]
#[should_panic(expected: 'Spending: allowance not cleared')]
fn test_v8_7_token_that_keeps_the_allowance_reverts() {
    let (account, _, _) = setup(false);
    run(account, array![grant(stubborn(0), selector!("approve"), SPENDER, 7)], 'keep');
}

/// One felt is not a u256: it can't be read as "nothing left".
#[test]
#[should_panic(expected: 'Spending: allowance unreadable')]
fn test_v8_7_allowance_that_is_not_an_amount_reverts() {
    let (account, _, _) = setup(false);
    run(account, array![grant(stubborn(1), selector!("approve"), SPENDER, 7)], 'short');
}

#[test]
#[should_panic(expected: 'Spending: no spender')]
fn test_v8_7_grant_without_a_spender_reverts() {
    let (account, _, _) = setup(false);
    let empty = Call {
        to: permissive(), selector: selector!("approve"), calldata: array![].span(),
    };
    run(account, array![empty], 'empty');
}

/// Its functions succeed, so only the account can refuse the call.
#[starknet::contract]
mod Permissive {
    use starknet::ContractAddress;
    #[storage]
    struct Storage {}
    #[external(v0)]
    fn approve(ref self: ContractState) {}
    #[external(v0)]
    fn set_approval_for_all(ref self: ContractState, operator: ContractAddress, approved: bool) {}
    #[external(v0)]
    fn setApprovalForAll(ref self: ContractState, operator: ContractAddress, approved: bool) {}
    #[external(v0)]
    fn set_operator(ref self: ContractState, spender: ContractAddress, approved: bool) {}
    #[external(v0)]
    fn setOperator(ref self: ContractState, spender: ContractAddress, approved: bool) {}
}
fn permissive() -> ContractAddress {
    let (a, _) = declare("Permissive").unwrap().contract_class().deploy(@array![]).unwrap();
    a
}

/// Gives a whole collection to an operator, for good. Refused also when the
/// owner put it in the session's list.
fn operator(selector: felt252) {
    let (account, _, session) = setup(false);
    as_account(account);
    IAdminDispatcher { contract_address: account }
        .add_or_update_session_key(session, VALID_UNTIL, 100, array![selector]);
    stop_cheat_caller_address(account);
    let all = Call { to: permissive(), selector, calldata: array![SPENDER, 1].span() };
    run(account, array![all], 'all');
}

#[test]
#[should_panic(expected: 'Spending: operator refused')]
fn test_v8_7_operator_approval_is_refused() {
    operator(selector!("set_approval_for_all"));
}

#[test]
#[should_panic(expected: 'Spending: operator refused')]
fn test_v8_7_operator_approval_camel_is_refused() {
    operator(selector!("setApprovalForAll"));
}

#[test]
#[should_panic(expected: 'Spending: operator refused')]
fn test_v8_7_erc6909_operator_is_refused() {
    operator(selector!("set_operator"));
}

#[test]
#[should_panic(expected: 'Spending: operator refused')]
fn test_v8_7_erc6909_operator_camel_is_refused() {
    operator(selector!("setOperator"));
}

/// The new rules are for sessions. The owner still approves an NFT.
#[test]
fn test_v8_7_owner_approves_an_nft() {
    let owner = super::v8_6_common::kp(1111);
    let account = super::v8_6_common::deploy(owner);
    let nft = nft();
    super::v8_6_common::run_owner(
        account,
        super::v8_6_common::T0,
        1,
        0,
        owner,
        array![
            grant(nft, selector!("approve"), SPENDER, 7),
            Call {
                to: permissive(),
                selector: selector!("set_approval_for_all"),
                calldata: array![SPENDER, 1].span(),
            },
        ],
    );
    assert!(IApproveOnlyDispatcher { contract_address: nft }.approve_calls() == 1);
}

fn pull_from_self(account: ContractAddress, token: ContractAddress, selector: felt252) -> Call {
    Call { to: token, selector, calldata: array![account.into(), SPENDER, 60, 0].span() }
}

#[test]
#[should_panic(expected: 'Spending: exceeds per-call')]
fn test_v8_6_transfer_from_self_counts() {
    let (account, token, session) = setup(true);
    limit(account, session, token);
    run(account, array![pull_from_self(account, token, selector!("transfer_from"))], 'self');
}

#[test]
#[should_panic(expected: 'Spending: exceeds per-call')]
fn test_v8_6_transfer_from_self_camel_counts() {
    let (account, token, session) = setup(true);
    limit(account, session, token);
    run(account, array![pull_from_self(account, token, selector!("transferFrom"))], 'self');
}

/// Collecting what someone else approved to the account is not spending.
#[test]
fn test_v8_6_transfer_from_someone_else_does_not_count() {
    let (account, token, session) = setup(false);
    limit(account, session, token);
    let payer = addr(0xFA7E);
    token_at(token).mint(payer, 500);
    start_cheat_caller_address(token, payer);
    token_at(token).approve(account, 500);
    stop_cheat_caller_address(token);
    let collect = Call {
        to: token,
        selector: selector!("transfer_from"),
        calldata: array![payer.into(), account.into(), 500, 0].span(),
    };
    run(account, array![collect], 'collect');
    assert!(token_at(token).balance_of(account) == 2500);
}

/// Before V8.6 a limit of 0 was stored as "no policy" and lifted the cap.
#[test]
#[should_panic(expected: 'Spending: zero window limit')]
fn test_v8_6_zero_window_limit_is_refused() {
    let (account, token, session) = setup(false);
    as_account(account);
    IAdminDispatcher { contract_address: account }.set_spending_policy(session, token, 0, 0, DAY);
}

#[test]
#[should_panic(expected: 'Spending: zero window')]
fn test_v8_6_zero_seconds_window_is_refused() {
    let (account, token, session) = setup(false);
    as_account(account);
    IAdminDispatcher { contract_address: account }.set_spending_policy(session, token, 50, 50, 0);
}

/// Spending policy interface for session key per-token spending limits.
///
/// This optional extension adds per-call and rolling-window spending caps
/// on ERC-20 operations performed by session keys.

use starknet::ContractAddress;

/// Stored per-(session_key, token) spending policy.
#[derive(Drop, Copy, Serde, starknet::Store)]
pub struct SpendingPolicy {
    /// Maximum amount a single call can spend.
    pub max_per_call: u256,
    /// Maximum cumulative amount within the current time window.
    pub max_per_window: u256,
    /// Duration of the rolling window in seconds (e.g. 86400 for 24h).
    pub window_seconds: u64,
    /// Amount spent in the current window so far.
    pub spent_in_window: u256,
    /// Timestamp when the current window started.
    pub window_start: u64,
}

/// External interface for managing per-token spending policies.
#[starknet::interface]
pub trait ISessionSpendingPolicy<TContractState> {
    fn set_spending_policy(
        ref self: TContractState,
        session_key: felt252,
        token: ContractAddress,
        max_per_call: u256,
        max_per_window: u256,
        window_seconds: u64,
    );
    fn get_spending_policy(
        self: @TContractState, session_key: felt252, token: ContractAddress,
    ) -> SpendingPolicy;
    fn remove_spending_policy(
        ref self: TContractState, session_key: felt252, token: ContractAddress,
    );
}

/// Well-known ERC-20 selectors that represent spending operations.
/// Matches the 4 selectors tracked by starknet-agentic.
pub const TRANSFER_SELECTOR: felt252 = selector!("transfer");
pub const APPROVE_SELECTOR: felt252 = selector!("approve");
pub const INCREASE_ALLOWANCE_SELECTOR: felt252 = selector!("increase_allowance");
pub const INCREASE_ALLOWANCE_CAMEL_SELECTOR: felt252 = selector!("increaseAllowance");
/// V8.6: `transfer_from` counts when the account itself is the sender.
pub const TRANSFER_FROM_SELECTOR: felt252 = selector!("transfer_from");
pub const TRANSFER_FROM_CAMEL_SELECTOR: felt252 = selector!("transferFrom");
/// V8.7: a session can't name an operator, who moves everything the wallet
/// holds in a contract. `set_operator` is the one of ERC-6909.
pub const SET_OPERATOR_SELECTOR: felt252 = selector!("set_operator");
pub const SET_OPERATOR_CAMEL_SELECTOR: felt252 = selector!("setOperator");
pub const SET_APPROVAL_FOR_ALL_SELECTOR: felt252 = selector!("set_approval_for_all");
pub const SET_APPROVAL_FOR_ALL_CAMEL_SELECTOR: felt252 = selector!("setApprovalForAll");

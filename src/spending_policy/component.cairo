/// Reusable spending policy component for session keys.
///
/// Provides per-(session_key, token) spending limits with per-call caps
/// and rolling-window cumulative caps.  Designed to be embedded alongside
/// the SessionKeyComponent.

#[starknet::component]
pub mod SpendingPolicyComponent {
    use starknet::account::Call;
    use starknet::storage::{Map, StorageMapReadAccess, StorageMapWriteAccess};
    use starknet::syscalls::call_contract_syscall;
    use starknet::{ContractAddress, get_block_timestamp, get_contract_address};
    use crate::spending_policy::interface::{
        APPROVE_SELECTOR, INCREASE_ALLOWANCE_CAMEL_SELECTOR, INCREASE_ALLOWANCE_SELECTOR,
        SET_APPROVAL_FOR_ALL_CAMEL_SELECTOR, SET_APPROVAL_FOR_ALL_SELECTOR,
        SET_OPERATOR_CAMEL_SELECTOR, SET_OPERATOR_SELECTOR, SpendingPolicy,
        TRANSFER_FROM_CAMEL_SELECTOR, TRANSFER_FROM_SELECTOR, TRANSFER_SELECTOR,
    };

    // ----------------------------------------------------------------
    // Storage
    // ----------------------------------------------------------------

    #[storage]
    pub struct Storage {
        /// Spending policies keyed by (session_key, token_address). V8.6:
        /// renamed from `policies`, the name the legacy sessions contract
        /// used, so a migrated account doesn't show old limits as current.
        pub session_policies: Map<(felt252, ContractAddress), SpendingPolicy>,
        /// V8.6: how many tokens the session has a policy on, counted
        /// from `policy_counted` so an update doesn't count twice.
        pub policy_count: Map<felt252, u32>,
        pub policy_counted: Map<(felt252, ContractAddress), bool>,
    }

    // ----------------------------------------------------------------
    // Events
    // ----------------------------------------------------------------

    #[event]
    #[derive(Drop, starknet::Event)]
    pub enum Event {
        SpendingPolicySet: SpendingPolicySet,
        SpendingPolicyRemoved: SpendingPolicyRemoved,
    }

    #[derive(Drop, starknet::Event)]
    pub struct SpendingPolicySet {
        #[key]
        pub session_key: felt252,
        #[key]
        pub token: ContractAddress,
        pub max_per_call: u256,
        pub max_per_window: u256,
        pub window_seconds: u64,
    }

    #[derive(Drop, starknet::Event)]
    pub struct SpendingPolicyRemoved {
        #[key]
        pub session_key: felt252,
        #[key]
        pub token: ContractAddress,
    }

    // ----------------------------------------------------------------
    // Trait bound: embedding contract must provide owner check
    // ----------------------------------------------------------------

    pub trait HasAccountOwner<TContractState> {
        fn assert_only_self(self: @TContractState);
    }

    // ----------------------------------------------------------------
    // Internal implementation
    // ----------------------------------------------------------------

    #[generate_trait]
    pub impl InternalImpl<
        TContractState,
        +HasComponent<TContractState>,
        +HasAccountOwner<TContractState>,
        +Drop<TContractState>,
    > of InternalTrait<TContractState> {
        // ---------- policy management (owner-gated) ----------

        fn set_spending_policy(
            ref self: ComponentState<TContractState>,
            session_key: felt252,
            token: ContractAddress,
            max_per_call: u256,
            max_per_window: u256,
            window_seconds: u64,
        ) {
            let contract_state = self.get_contract();
            HasAccountOwner::assert_only_self(contract_state);

            // V8.6: a window limit of 0 is how "no policy" is stored, so
            // writing one would lift the limit instead of closing it, and
            // a window of 0 seconds would start again at every call. To
            // block a token, set `max_per_call` to 0.
            assert(max_per_window > 0, 'Spending: zero window limit');
            assert(window_seconds > 0, 'Spending: zero window');

            // Audit H-3 (2026-05-07 self-review): preserve in-flight
            // window state when an existing policy is updated. The
            // previous behavior unconditionally reset
            // `spent_in_window: 0` and `window_start: now`, which meant
            // an owner *tightening* a leaking session's cap actually
            // handed the running session a fresh window-worth of budget.
            // Now: when a policy already exists for `(session_key, token)`,
            // we keep its accumulated spend and original window start;
            // only the caps and window length are mutated. New policies
            // (existing.window_start == 0) start a fresh window at `now`
            // as before.
            let existing = self.session_policies.read((session_key, token));
            let (preserved_spent, preserved_start) = if existing.window_start == 0 {
                (0_u256, get_block_timestamp())
            } else {
                (existing.spent_in_window, existing.window_start)
            };

            let policy = SpendingPolicy {
                max_per_call,
                max_per_window,
                window_seconds,
                spent_in_window: preserved_spent,
                window_start: preserved_start,
            };
            self.session_policies.write((session_key, token), policy);
            if !self.policy_counted.read((session_key, token)) {
                self.policy_counted.write((session_key, token), true);
                self.policy_count.write(session_key, self.policy_count.read(session_key) + 1);
            }

            self
                .emit(
                    SpendingPolicySet {
                        session_key, token, max_per_call, max_per_window, window_seconds,
                    },
                );
        }

        fn get_spending_policy(
            self: @ComponentState<TContractState>, session_key: felt252, token: ContractAddress,
        ) -> SpendingPolicy {
            self.session_policies.read((session_key, token))
        }

        fn remove_spending_policy(
            ref self: ComponentState<TContractState>, session_key: felt252, token: ContractAddress,
        ) {
            let contract_state = self.get_contract();
            HasAccountOwner::assert_only_self(contract_state);

            let empty = SpendingPolicy {
                max_per_call: 0,
                max_per_window: 0,
                window_seconds: 0,
                spent_in_window: 0,
                window_start: 0,
            };
            self.session_policies.write((session_key, token), empty);
            if self.policy_counted.read((session_key, token)) {
                self.policy_counted.write((session_key, token), false);
                self.policy_count.write(session_key, self.policy_count.read(session_key) - 1);
            }

            self.emit(SpendingPolicyRemoved { session_key, token });
        }

        // ---------- spending enforcement ----------

        /// True if the owner limited this session, on any token.
        fn is_limited(self: @ComponentState<TContractState>, session_key: felt252) -> bool {
            self.policy_count.read(session_key) > 0
        }

        /// Returns true if the given selector is a tracked ERC-20 spending operation.
        fn is_spending_selector(selector: felt252) -> bool {
            selector == TRANSFER_SELECTOR
                || selector == APPROVE_SELECTOR
                || selector == INCREASE_ALLOWANCE_SELECTOR
                || selector == INCREASE_ALLOWANCE_CAMEL_SELECTOR
        }

        /// True for the calls that grant an ERC-20 allowance.
        fn is_allowance_selector(selector: felt252) -> bool {
            selector == APPROVE_SELECTOR
                || selector == INCREASE_ALLOWANCE_SELECTOR
                || selector == INCREASE_ALLOWANCE_CAMEL_SELECTOR
        }

        /// True for the calls that let someone move everything this account
        /// holds in an ERC-721, ERC-1155 or ERC-6909 contract.
        fn names_operator(selector: felt252) -> bool {
            selector == SET_APPROVAL_FOR_ALL_SELECTOR
                || selector == SET_APPROVAL_FOR_ALL_CAMEL_SELECTOR
                || selector == SET_OPERATOR_SELECTOR
                || selector == SET_OPERATOR_CAMEL_SELECTOR
        }

        /// Position of the u256 amount in the calldata of a call that
        /// spends this account's tokens, or None for any other call.
        fn amount_position(call: @Call) -> Option<u32> {
            let sel = *call.selector;
            if Self::is_spending_selector(sel) {
                return Option::Some(1);
            }
            if sel == TRANSFER_FROM_SELECTOR || sel == TRANSFER_FROM_CAMEL_SELECTOR {
                // [sender, recipient, amount_low, amount_high]
                let calldata = *call.calldata;
                if calldata.len() > 0 && *calldata.at(0) == get_contract_address().into() {
                    return Option::Some(2);
                }
            }
            Option::None
        }

        /// No allowance a session grants outlives the transaction that grants
        /// it (SNIP-41 Part H). Call it after the session's calls have run.
        ///
        /// The window limit counts what a session grants, not what stays
        /// outstanding. Left standing, allowances add up window after
        /// window (`increase_allowance`, or `approve` with a new spender
        /// each time) and survive `revoke_session_key`, so the spenders
        /// could collect all of it at once after the revocation.
        ///
        /// Applies with and without a policy: an allowance given on an
        /// unrestricted token would also reach funds that arrive after
        /// the session ended.
        ///
        /// V8.7: the allowance is read again after the reset, because a
        /// token may answer `false` instead of failing. A contract without a
        /// readable `allowance` makes the transaction revert: `approve` on an
        /// NFT gives away a token id, and an owner has to do that.
        fn clear_session_allowances(self: @ComponentState<TContractState>, calls: Span<Call>) {
            for call in calls {
                if !Self::is_allowance_selector(*call.selector) {
                    continue;
                }
                let calldata = *call.calldata;
                assert(calldata.len() > 0, 'Spending: no spender');
                let token = *call.to;
                let spender = *calldata.at(0);
                if Self::is_allowance_zero(token, spender) {
                    continue;
                }
                call_contract_syscall(token, APPROVE_SELECTOR, array![spender, 0, 0].span())
                    .expect('Spending: allowance not cleared');
                assert(Self::is_allowance_zero(token, spender), 'Spending: allowance not cleared');
            }
        }

        /// Reverts when the answer isn't one u256.
        fn is_allowance_zero(token: ContractAddress, spender: felt252) -> bool {
            let left = call_contract_syscall(
                token,
                selector!("allowance"),
                array![get_contract_address().into(), spender].span(),
            )
                .expect('Spending: allowance unreadable');
            assert(left.len() == 2, 'Spending: allowance unreadable');
            *left.at(0) == 0 && *left.at(1) == 0
        }

        /// Check and update spending for a batch of calls.
        /// Should be called from `__execute__` (not `__validate__`) because
        /// spending state mutation in validate would be reverted on execution failure.
        ///
        /// For each call with a spending selector targeting a token with a policy:
        /// 1. Extract the u256 amount (see `amount_position`)
        /// 2. Check amount <= policy.max_per_call
        /// 3. Auto-reset window if now >= window_start + window_seconds
        /// 4. Check spent_in_window + amount <= policy.max_per_window
        /// 5. Update spent_in_window
        fn check_and_update_spending(
            ref self: ComponentState<TContractState>, session_key: felt252, calls: Span<Call>,
        ) {
            let now = get_block_timestamp();
            let limited = self.is_limited(session_key);

            let mut i: u32 = 0;
            loop {
                if i >= calls.len() {
                    break;
                }
                let call = calls.at(i);

                // V8.7: an operator stays after the session, and no later call
                // here could find it.
                assert(!Self::names_operator(*call.selector), 'Spending: operator refused');

                if let Option::Some(at) = Self::amount_position(call) {
                    let token: ContractAddress = *call.to;
                    let mut policy = self.session_policies.read((session_key, token));

                    // V8.6: a session with a limit on one token can't spend
                    // the others freely. A session with no policy at all
                    // stays unrestricted, as SNIP-41 says.
                    assert(!limited || policy.max_per_window > 0, 'Spending: token has no limit');

                    // Only enforce if a policy exists (max_per_window > 0)
                    if policy.max_per_window > 0 {
                        // Extract u256 amount from calldata.
                        // ERC-20 transfer/approve: calldata = [recipient, amount_low, amount_high]
                        // increase_allowance: calldata = [spender, amount_low, amount_high]
                        // transfer_from: calldata = [sender, recipient, amount_low, amount_high]
                        assert(call.calldata.len() >= at + 2, 'Spending: calldata too short');
                        let amount_low: u128 = match (*call.calldata.at(at)).try_into() {
                            Option::Some(v) => v,
                            Option::None => {
                                panic!("Spending: invalid amount");
                                0
                            },
                        };
                        let amount_high: u128 = match (*call.calldata.at(at + 1)).try_into() {
                            Option::Some(v) => v,
                            Option::None => {
                                panic!("Spending: invalid amount");
                                0
                            },
                        };
                        let amount: u256 = u256 { low: amount_low, high: amount_high };

                        // Check per-call limit
                        assert(amount <= policy.max_per_call, 'Spending: exceeds per-call');

                        // Auto-reset window if expired
                        if now >= policy.window_start + policy.window_seconds.into() {
                            policy.spent_in_window = 0;
                            policy.window_start = now;
                        }

                        // Check cumulative window limit
                        assert(
                            policy.spent_in_window + amount <= policy.max_per_window,
                            'Spending: exceeds window limit',
                        );

                        // Update spent amount
                        policy.spent_in_window = policy.spent_in_window + amount;
                        self.session_policies.write((session_key, token), policy);
                    }
                }
                i += 1;
            };
        }
    }
}

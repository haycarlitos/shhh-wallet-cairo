//! Test-only ERC-20 with real balances and allowances, for the V8.6
//! session allowance tests. `free_self_pull` copies tokens like the first
//! DAI on Starknet, whose `transferFrom` asks no allowance of the sender.
//! Declaring it does not affect the `ShhhAccount` class hash.

use starknet::ContractAddress;

#[starknet::interface]
pub trait ILedgerErc20<T> {
    fn mint(ref self: T, to: ContractAddress, amount: u256);
    fn balance_of(self: @T, owner: ContractAddress) -> u256;
    fn allowance(self: @T, owner: ContractAddress, spender: ContractAddress) -> u256;
    fn transfer(ref self: T, to: ContractAddress, amount: u256) -> bool;
    fn approve(ref self: T, spender: ContractAddress, amount: u256) -> bool;
    fn increase_allowance(ref self: T, spender: ContractAddress, amount: u256) -> bool;
    fn increaseAllowance(ref self: T, spender: ContractAddress, amount: u256) -> bool;
    fn transfer_from(ref self: T, from: ContractAddress, to: ContractAddress, amount: u256) -> bool;
    fn transferFrom(ref self: T, from: ContractAddress, to: ContractAddress, amount: u256) -> bool;
}

/// A contract that collects what it was approved for, like a DEX router.
#[starknet::interface]
pub trait IPuller<T> {
    fn pull(ref self: T, token: ContractAddress, from: ContractAddress, amount: u256);
}

#[starknet::contract]
pub mod LedgerErc20 {
    use starknet::storage::{
        Map, StorageMapReadAccess, StorageMapWriteAccess, StoragePointerReadAccess,
        StoragePointerWriteAccess,
    };
    use starknet::{ContractAddress, get_caller_address};

    #[storage]
    struct Storage {
        balances: Map<ContractAddress, u256>,
        allowances: Map<(ContractAddress, ContractAddress), u256>,
        free_self_pull: bool,
    }

    #[constructor]
    fn constructor(ref self: ContractState, free_self_pull: bool) {
        self.free_self_pull.write(free_self_pull);
    }

    #[generate_trait]
    impl Internal of InternalTrait {
        fn move_tokens(
            ref self: ContractState, from: ContractAddress, to: ContractAddress, amount: u256,
        ) {
            let balance = self.balances.read(from);
            assert(balance >= amount, 'ERC20: balance');
            self.balances.write(from, balance - amount);
            self.balances.write(to, self.balances.read(to) + amount);
        }
    }

    #[abi(embed_v0)]
    impl LedgerErc20Impl of super::ILedgerErc20<ContractState> {
        fn mint(ref self: ContractState, to: ContractAddress, amount: u256) {
            self.balances.write(to, self.balances.read(to) + amount);
        }
        fn balance_of(self: @ContractState, owner: ContractAddress) -> u256 {
            self.balances.read(owner)
        }
        fn allowance(
            self: @ContractState, owner: ContractAddress, spender: ContractAddress,
        ) -> u256 {
            self.allowances.read((owner, spender))
        }
        fn transfer(ref self: ContractState, to: ContractAddress, amount: u256) -> bool {
            self.move_tokens(get_caller_address(), to, amount);
            true
        }
        fn approve(ref self: ContractState, spender: ContractAddress, amount: u256) -> bool {
            self.allowances.write((get_caller_address(), spender), amount);
            true
        }
        fn increase_allowance(
            ref self: ContractState, spender: ContractAddress, amount: u256,
        ) -> bool {
            let key = (get_caller_address(), spender);
            self.allowances.write(key, self.allowances.read(key) + amount);
            true
        }
        fn increaseAllowance(
            ref self: ContractState, spender: ContractAddress, amount: u256,
        ) -> bool {
            self.increase_allowance(spender, amount)
        }
        fn transfer_from(
            ref self: ContractState, from: ContractAddress, to: ContractAddress, amount: u256,
        ) -> bool {
            let caller = get_caller_address();
            if !(self.free_self_pull.read() && caller == from) {
                let left = self.allowances.read((from, caller));
                assert(left >= amount, 'ERC20: allowance');
                self.allowances.write((from, caller), left - amount);
            }
            self.move_tokens(from, to, amount);
            true
        }
        fn transferFrom(
            ref self: ContractState, from: ContractAddress, to: ContractAddress, amount: u256,
        ) -> bool {
            self.transfer_from(from, to, amount)
        }
    }
}

#[starknet::contract]
pub mod Puller {
    use starknet::{ContractAddress, get_contract_address};
    use super::{ILedgerErc20Dispatcher, ILedgerErc20DispatcherTrait};

    #[storage]
    struct Storage {}

    #[abi(embed_v0)]
    impl PullerImpl of super::IPuller<ContractState> {
        fn pull(
            ref self: ContractState, token: ContractAddress, from: ContractAddress, amount: u256,
        ) {
            ILedgerErc20Dispatcher { contract_address: token }
                .transfer_from(from, get_contract_address(), amount);
        }
    }
}

/// `approve(to, token_id)` and no `allowance`, like an ERC-721.
#[starknet::interface]
pub trait IApproveOnly<T> {
    fn approve(ref self: T, to: ContractAddress, token_id: u256);
    fn approve_calls(self: @T) -> u32;
}

#[starknet::contract]
pub mod ApproveOnlyNft {
    use starknet::ContractAddress;
    use starknet::storage::{StoragePointerReadAccess, StoragePointerWriteAccess};

    #[storage]
    struct Storage {
        approve_calls: u32,
    }

    #[abi(embed_v0)]
    impl ApproveOnlyImpl of super::IApproveOnly<ContractState> {
        fn approve(ref self: ContractState, to: ContractAddress, token_id: u256) {
            self.approve_calls.write(self.approve_calls.read() + 1);
        }
        fn approve_calls(self: @ContractState) -> u32 {
            self.approve_calls.read()
        }
    }
}

/// Answers `false` to `approve(spender, 0)` and keeps the allowance, or
/// answers `allowance` with one felt when `short_answer` is set.
#[starknet::contract]
pub mod StubbornErc20 {
    use starknet::ContractAddress;
    use starknet::storage::{StoragePointerReadAccess, StoragePointerWriteAccess};

    #[storage]
    struct Storage {
        left: felt252,
        short_answer: bool,
    }

    #[constructor]
    fn constructor(ref self: ContractState, short_answer: bool) {
        self.short_answer.write(short_answer);
    }

    #[external(v0)]
    fn approve(
        ref self: ContractState,
        spender: ContractAddress,
        amount_low: felt252,
        amount_high: felt252,
    ) -> bool {
        if amount_low == 0 {
            return false;
        }
        self.left.write(amount_low);
        true
    }

    #[external(v0)]
    #[raw_output]
    fn allowance(
        self: @ContractState, owner: ContractAddress, spender: ContractAddress,
    ) -> Span<felt252> {
        if self.short_answer.read() {
            array![0].span()
        } else {
            array![self.left.read(), 0].span()
        }
    }
}

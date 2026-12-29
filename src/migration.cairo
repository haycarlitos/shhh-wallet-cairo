//! Moving a wallet to another class without changing its address.
//!
//! From V8.6 on the owners use `propose_upgrade` and `execute_upgrade`.
//! V8.4 and V8.5 have no such function, so `InPlaceMover` gives them one
//! through what they do have: verifier classes run inside the wallet, and
//! registering one takes the owners' signature and 48 hours.

use starknet::ClassHash;

/// Kind a V8.4 or V8.5 wallet registers `InPlaceMover` under.
pub const KIND_MOVE: felt252 = 'MOVE_V8_6';
/// What a class answers when it takes over a wallet.
pub const UPGRADE_ACCEPTED: felt252 = 'UPGRADE_ACCEPTED';

/// A class that can take over a V8 wallet. Called by the wallet on itself
/// right after the class change, in the same transaction.
#[starknet::interface]
pub trait IUpgradeTarget<TContractState> {
    fn accept_upgrade(ref self: TContractState, data: Array<felt252>) -> felt252;
}

/// The only class `InPlaceMover` moves a wallet to: `ShhhAccount` V8.6.
/// `test_v8_6_mover_points_at_this_account` fails when it is out of date.
pub const SHHH_ACCOUNT_V8_6: felt252 =
    0x48bf44a11a18aaa32f9d0ea54af1004215b35063d03964f4856dce7c0302606;

/// The only two classes `InPlaceMover` moves.
pub fn is_movable_class(class_hash: ClassHash) -> bool {
    let class: felt252 = class_hash.into();
    // V8.4 and V8.5, declared on mainnet. See docs/class-hashes.md.
    class == 0x075dfb396145926bffa6beb659897f46cc082a50b211d80871cff7f1038fa58a
        || class == 0x067828c8b82ac723b4adb141f9aa8975e296d8c11179d22bb8d7203b32abd96a
}

/// A verifier class that never verifies. Its key check moves the wallet.
///
/// The owners sign one outside execution with two calls:
///
///   propose_add_verifier_class(KIND_MOVE, InPlaceMover)
///   propose_add_owner(KIND_MOVE, [new class], 'RECOVERY_ONLY', 1, label)
///
/// After 48 hours anyone can execute both, in that order. The second one
/// checks the "key", which is the new class, and that check changes the
/// class.
///
/// The destination is fixed. On V8.4 and V8.5 a guardian can start a recovery
/// with this kind and any class as its key, wait seven days, and finalize it
/// once the owners have registered the mover. With a fixed destination all it
/// gets is the move the owners wanted.
///
/// It leaves one entry in the owner list with a role that can't sign and a
/// kind without verifier. The owners can remove it.
///
/// Once the wallet has moved this class does nothing, even if it stayed
/// registered.
#[starknet::contract]
pub mod InPlaceMover {
    use starknet::{ClassHash, SyscallResultTrait, get_contract_address, syscalls};
    use crate::signer::interface::ISigner;
    use super::{
        IUpgradeTargetDispatcher, IUpgradeTargetDispatcherTrait, KIND_MOVE, SHHH_ACCOUNT_V8_6,
        UPGRADE_ACCEPTED, is_movable_class,
    };

    #[storage]
    struct Storage {}

    /// Emitted from the wallet's address, like the one in `ShhhAccount`.
    #[event]
    #[derive(Drop, starknet::Event)]
    enum Event {
        Upgraded: Upgraded,
    }

    #[derive(Drop, starknet::Event)]
    struct Upgraded {
        class_hash: ClassHash,
    }

    #[abi(embed_v0)]
    impl ISignerImpl of ISigner<ContractState> {
        fn verify(
            self: @ContractState,
            message_hash: felt252,
            pubkey: Span<felt252>,
            signature: Span<felt252>,
        ) -> bool {
            false
        }

        fn kind(self: @ContractState) -> felt252 {
            KIND_MOVE
        }

        fn validate_pubkey(self: @ContractState, pubkey: Span<felt252>) -> bool {
            let wallet = get_contract_address();
            if pubkey.len() != 1
                || *pubkey.at(0) != SHHH_ACCOUNT_V8_6
                || !is_movable_class(syscalls::get_class_hash_at_syscall(wallet).unwrap_syscall()) {
                return false;
            }
            let new_class: ClassHash = (*pubkey.at(0)).try_into().expect('MOVE: bad class');
            syscalls::replace_class_syscall(new_class).expect('MOVE: class not declared');
            let accepted = IUpgradeTargetDispatcher { contract_address: wallet }
                .accept_upgrade(array![]);
            let mut state = unsafe_new_contract_state();
            state.emit(Upgraded { class_hash: new_class });
            accepted == UPGRADE_ACCEPTED
        }
    }
}

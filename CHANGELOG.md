# Changelog

What changed in each version of the account. Dates are when the class was declared on mainnet. Hashes and transactions: [`docs/class-hashes.md`](./docs/class-hashes.md).

## V8.7, 2026-12-31, in testing

[Full record](./docs/v8-7-audit-entry.md).

**Fixed**
- An allowance is read again after it is set to 0. If anything is left, the transaction reverts.
- A session can't approve NFTs or name an operator (`set_approval_for_all`, `set_operator`). An owner can.

**Changed**
- `InPlaceMover` takes V8.4 and V8.5 wallets to V8.7. V8.6 wallets use their own upgrade.

## V8.6, 2026-12-29, in testing

[Full record](./docs/v8-6-audit-entry.md).

**Fixed**
- Allowances a session grants go back to 0 in the same transaction.
- A session with a limit needs a function list, and a limit on every token it moves.
- Rotating or removing a key, or finishing a recovery, ends every session and pending operation.
- A recovery that could never finish no longer blocks the next ones.
- After a move from the sessions contract, a used signature can't run again.
- Keys of zeros and BLS keys are refused.

**Added**
- `is_valid_signature` (SNIP-6), with the same threshold as a transaction.
- `propose_upgrade` and `execute_upgrade`, 48 hours apart.
- `revoke_all_session_keys`.
- `InPlaceMover`: V8.4 and V8.5 wallets move to V8.6 and keep their address.

**Changed for integrators**
- Approve and use tokens in the same batch: a session's `approve` doesn't outlive its transaction.
- Changing an owner cancels the other pending operations.
- `get_pending_recovery` returns one more field at the end, `expires_at`.
- Built with Scarb 2.22.0.

## V8.5, 2026-10-14

[Full record](./docs/v8-5-audit-entry.md).

- **Fixed:** one owner alone could act on a wallet that asked for more signatures. No mainnet wallet had a threshold above 1.
- **Added:** `StarkSnip12Verifier`, for Starknet browser wallets. It also works on earlier V8 accounts, from V8.2.

## V8.4, 2026-05-15, deprecated

[Full record](./docs/v8-4-audit-entry.md).

- **Added:** `bootstrap_from_sessions_signed`, to rescue a move from the sessions contract that stopped halfway.
- **Added:** a guardian can start a recovery with a signature that someone else delivers.

## V8.3, 2026-05-11, deprecated

- **Fixed:** the new key is checked when a recovery finishes and when a sessions wallet moves.
- **Fixed:** the guard against calls back from a verifier covers both of its functions.

## V8.2, 2026-05-10, deprecated

- **Changed:** verifiers check that a key is valid before it is stored (`validate_pubkey`). All of them were declared again.

## V8.1, 2026-05-07, deprecated

- **Fixed:** a guardian could act as an owner, and someone else could take over a wallet while it moved from the sessions contract.

## V8.0, 2026-04-28, deprecated

- First version with several kinds of key, several owners, waiting times, recovery and sessions.

## V7, 2026-02

- One owner, Ed25519 only.

# V8.7: what a session approves is checked after it is closed

> **Status**: declared on mainnet on 2026-12-31. The first stage of its tests passed; the ones that wait 48 hours and 7 days are pending. V8.5 stays the class for new wallets until they end.

## 1. Pinned reference

| Item | Value |
|---|---|
| Base | V8.6 at `af6538e` |
| Toolchain | Scarb `2.22.0` (Sierra `1.10.0`), snforge `0.65.0`, OpenZeppelin `4.0.1`, Garaga `2.0.0`. The same as V8.6 |
| `snforge test` | 387 passed, 0 failed, 17 ignored. The 17 need a node and also pass: `snforge test fork_ --include-ignored` |
| `ShhhAccount` | `0x079d20029c70e7d44e7a382528c4e8cf006b529631a0fa40140425860f7a8154` |
| `InPlaceMover` | `0x050155310abb739b8197a6be3ca21f230a8e3a223cd0fe016afd9496c7b2af5f` |

The verifiers don't change.

## 2. Why

On 2026-12-29 the [SNIP-41 draft](https://github.com/starknet-foundation/SNIPs/pull/180) began to require that no allowance outlives the transaction of the session that granted it. V8.6 already closed them. The text asks for two things V8.6 didn't do: read the allowance again, and revert if it can't be read. CodeRabbit had reported the first one on V8.6.

## 3. What changes

| # | Severity | V8.6 | V8.7 |
|---|---|---|---|
| 1 | Low | After setting an allowance to 0, the account didn't read it again. A token that answers `false` instead of failing could keep it open. Seven mainnet tokens tested, none does | It is read again, and the transaction reverts if anything is left |
| 2 | Low | A session could approve an NFT, and the approval stayed after the session. Shown with the `.stark` names contract | A session can't call `approve`, `increase_allowance` or `increaseAllowance` on a contract without a readable `allowance` |
| 3 | Low | A session could name an operator, who moves everything the wallet holds in an ERC-721, ERC-1155 or ERC-6909 contract, and stays after the session | A session can't call `set_approval_for_all`, `set_operator`, or their camelCase names. The SNIP doesn't ask for this one, but without it the second rule protects little |

The rules are for sessions. An owner approves whatever they want.

**For integrators:** no function changes its name, arguments or answer. If your app approves NFTs with a session, ask the owner to sign that call.

## 4. Moving a wallet

- **From V8.6:** `propose_upgrade` with this class, 48 hours, `execute_upgrade`. Sessions, limits and pending operations end. Address, keys, guardians and funds stay.
- **From V8.4 and V8.5:** as in [the V8.6 record](./v8-6-audit-entry.md#moving-a-v84-or-v85-wallet), with the kind `MOVE_V8_7`, the mover and the class of this page. Cancel any pending `MOVE_V8_6` operation first: anyone can execute it once it is ready, and then the wallet lands on V8.6 and needs the upgrade above, with another 48 hours.

## 5. Tests

- An independent AI review of the change found nothing critical, high or medium. It found that ERC-6909 operators were missing from rule 3, and they were added.
- Each rule has a test that fails on the V8.6 code, and removing the rule makes a test fail.
- 17 tests against real mainnet contracts: a wallet of the declared V8.6 class upgrades to this one, V8.4 and V8.5 wallets move, seven tokens are cleared, and a session can't approve a real `.stark` name.
- `scripts/ts/mainnet-suite.ts` ran its three stages on a local copy of mainnet: 137 checks, 0 failed, 13.8 STRK in fees.

On mainnet, with new wallets:

| What | Date | Result |
|---|---|---|
| `ShhhAccount` declared | 2026-12-31 | `0x78211c74c406f528b89c92289576350dac98229e7c4a5e23ffdc7f765b53fe0`, 26.69 STRK |
| `InPlaceMover` declared | 2026-12-31 | `0x53e1e8ddc3b3103dd6c8bef66fe33e54b8a042ad1f539762ad519845008c8b2`, 0.69 STRK |
| Stage `now` | 2026-12-31 | 62 of 62, 4.54 STRK |
| Stage `48h` | from 2027-01-02 06:01 UTC | pending |
| Stage `9d` | 7 days after `48h` | pending |

## 6. Not the same as SNIP-41

- **There is no `max_fee_per_tx`.** `__validate__` always reverts, so a session never pays network fees: someone else sends the transaction. `add_or_update_session_key` and `get_session_data` keep the shape they have had since V8, so the account doesn't register the interface id of the draft.
- **An approval for one NFT can stay** on a contract that is both an ERC-20 and an ERC-721, because its `allowance` answers 0.

The rest of [section 7 of the V8.6 record](./v8-6-audit-entry.md#7-known-and-not-fixed-here) still applies, except the read-back and the NFT approvals.

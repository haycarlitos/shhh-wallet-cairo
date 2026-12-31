# V8.6: nothing left behind, a wallet that signs, and a way to change class

> **Status**: declared on mainnet on 2026-12-29. The first two stages of its mainnet tests passed, 118 of 118 checks; the last one waits 7 days and ends on 2027-01-07. V8.5 stays the class for new deploys until the suite in section 5 ends. V8.4 and V8.5 wallets can move to it and keep their address: see section 5.

## 1. Pinned reference

| Item | Value |
|---|---|
| Base | `main` at `ab9a9e9` (V8.5) |
| Toolchain | Scarb `2.22.0` (Sierra `1.10.0`), snforge `0.65.0`, OpenZeppelin `4.0.1`, Garaga `2.0.0` |
| `snforge test` | 378 passed, 0 failed, 15 ignored (292 before V8.6). The 15 need a node and also pass: `snforge test fork_v8_6 --include-ignored` |
| `ShhhAccount` | `0x048bf44a11a18aaa32f9d0ea54af1004215b35063d03964f4856dce7c0302606` |

Mainnet has refused any Sierra other than `1.10.0` since 2026-12-10, so the earlier build with Scarb 2.14 could not be declared.

Two classes are new: the account and `InPlaceMover` (`0x0534f7aaa3c979aedbe611cb9e37d4c745bcd6cd110035e3ba44ea187b61b3af`, which carries the account's hash). The verifiers already declared stay in use. Rebuilding them with this toolchain gives other hashes, so check a declared verifier against the toolchain in its own record.

## 2. Where it came from

On 2026-12-28 an outside researcher reported that a session's spending limit doesn't bound the allowance the session leaves behind. We reproduced it, then audited the whole account and all signature verifiers again, in two independent passes, and had a third reviewer attack the fix. A fourth reviewed the additions in section 3 and found no way to take funds or change the class; its low findings are fixed or listed in section 7. Every finding marked "proved" has a test that succeeds on V8.5 and fails on V8.6.

## 3. Findings and fixes

| # | Severity | Finding on V8.5 | V8.6 |
|---|---|---|---|
| 1 | High | A session's limit covered only the tokens that had one. Any other token was unlimited. Proved | A session with a limit on any token can't transfer or approve a token without one |
| 2 | High | With an empty whitelist, a limited session could move the token through functions the limit doesn't count: burn, redeem, a bridge. Proved | A limited session needs a whitelist |
| 3 | High | A recovery that could never finalize (key type without a verifier, repeated key, bad role or weight) blocked every later recovery, for ever, on a wallet whose owner had lost the key. Proved | All of it is checked when the recovery starts. A recovery expires 14 days after it could have been finalized |
| 4 | Medium | Allowances granted by a session added up window after window and survived `revoke_session_key`. Reported from outside. Proved | Allowances granted by a session go back to 0 at the end of the same transaction, with or without a limit |
| 5 | Medium | Removing a guardian didn't stop the recovery it had started. Proved | Removing or rotating any key cancels a pending recovery, whoever started it. The third reviewer found that an owner key can start one in a guardian's name |
| 6 | Medium | After rotating or removing a stolen key, or after a recovery, the sessions and pending operations it had left behind still worked. Proved | All three end every session and void every pending operation. New `revoke_all_session_keys` |
| 7 | Medium | After migrating from the legacy sessions contract, an outside execution that had already run could run again while its signature was valid. Legacy sessions also stayed active. Proved with the real legacy class | Used nonces carry over. The bootstrap ends every legacy session, and old limits read as empty |
| 8 | Medium | A BLS wallet could be deployed and funded but never sign: its signature is 4,276 felts and the limit is 1,024. Proved | BLS keys are refused |
| 9 | Low | The constructor didn't validate the primary key. Reported as L-1 in April 2026, fixed, then lost in the V8 rewrite | Validated at deploy, like added, rotated and recovered keys |
| 10 | Low | Removing the verifier of an active owner could lock the wallet. Proved | Refused while an active owner or guardian uses it |
| 11 | Low | A limit of 0 was stored as "no limit". Proved | Refused |
| 12 | Low | `transfer_from` from the account itself wasn't counted. The legacy DAI on mainnet allows it without an allowance. Proved | Counted |
| 13 | Low | The secp256k1 and P-256 verifiers accept the key `(0, 0)`, the point at infinity. On secp256k1 anyone can sign for it ([cairo#10571](https://github.com/starkware-libs/cairo/issues/10571)). An owner had to register that key to be exposed. Forgery proved on secp256k1. No owner event on mainnet carries such a key (2026-12-28) | The account refuses a key of zeros for every kind |

### New in the account

- **`is_valid_signature` (SNIP-6)**, with the `ISRC6` id registered. It takes the owner envelopes `execute_from_outside_v2` takes and asks for the same threshold. Sessions and guardians can't sign for the wallet. The hash 0 and the curve order are refused, because plain ECDSA lets anyone sign them.
- **`propose_upgrade` and `execute_upgrade`**, with 48 hours in between. The new class must answer `accept_upgrade` in the same transaction, or everything reverts. Rotating or removing a key voids a pending upgrade.
- **Sessions never call the wallet itself.** Until V8.5 a list named the forbidden functions.
- **A verifier can't get out of its guard.** While one runs, the account refuses its calls back. Until V8.5 it could add a session, or lower the guard by executing a proposal that was ready.

### Attacks tried

| Attack | Test |
|---|---|
| A version 0 transaction nobody signed changes the class | `test_v8_6_meta_transaction_cannot_propose_an_upgrade`, with the real syscall |
| An old signature runs again | `test_v8_6_execution_of_the_older_classes_cannot_be_repeated` |
| A check that failed is read as valid | `test_v8_6_verifier_that_reverts_is_not_a_valid_signature` |
| An approval outlives its use | `fork_v8_6_allowance_cleared_on_*`, on seven mainnet tokens |

### Falcon-512

The account needs no change to add a post-quantum key: it is one more verifier class, registered with the 48-hour timelock. Tried locally with OpenZeppelin's `cairo-pq-verifiers` (experimental, unaudited; not part of this repo): a wallet with a STARK key and a Falcon-512 key at threshold 2 made a transfer, and either key alone was refused. The key is 29 felts and the envelope with both signatures 70, against a limit of 1,024. The transfer took about 54 million L2 gas. Sessions still sign on the STARK curve.

## 4. What changes for integrators

- **A session's `approve` no longer outlives its transaction.** Approve and use in the same batch.
- A limited session must list its functions, and needs a limit on every token it transfers or approves.
- Executing one owner removal or rotation voids the other pending operations: propose them again. Removing two owners takes two timelocks, one after the other. Anyone can execute an operation that is ready, so don't queue a removal next to a threshold change: run the threshold change first.
- `get_pending_recovery` returns one more field, `expires_at`, at the end. Clients that read by position keep working.
- Rotating or removing a key also restarts a genuine recovery: the guardian has to begin again.
- A pending operation that was voided reads as cancelled. Executing it reverts with `OP: voided by owner change`.

## 5. Exposure on mainnet

Read-only scan on 2026-12-28, up to block 20,243,101.

| | |
|---|---|
| V8 wallets | 266. None uses BLS |
| Wallets with a session, ours | 25. No session is valid today; the last one expired on 2026-10-24 |
| Allowances still open on those wallets, over ETH, STRK, USDC, USDC.e and USDT | 7, on test wallets with a balance of 0 |
| Recoveries | 2, both closed |

No wallet had funds exposed.

### Moving a V8.4 or V8.5 wallet

Those classes have no upgrade function, but they run verifier classes inside the wallet. `InPlaceMover` is a verifier class that never verifies: checking its "key" changes the class.

1. The owner signs one outside execution with two calls: `propose_add_verifier_class('MOVE_V8_6', InPlaceMover)` and `propose_add_owner('MOVE_V8_6', [V8.6 class hash], 'RECOVERY_ONLY', 1, label)`.
2. After 48 hours anyone executes both, in that order.

The mover only accepts the V8.6 class. Otherwise a guardian with a recovery already seven days old could choose the class between the two calls of step 2.

Address, keys, guardians, threshold and funds stay. Used nonces stay used. Sessions, limits, pending operations and a pending recovery end. One entry with no power stays in the owner list until the owners remove it. Proved with the real V8.4 and V8.5 classes on a local copy of mainnet (`fork_v8_6_mainnet_*`). On mainnet it is part of the `48h` stage below.

After the move, set each session's limit again in the same transaction that renews the session: old limits don't carry over. Look up open token allowances before the move and set them to 0: the contract can't list them.

Until a wallet moves: allow only `transfer` in sessions, set a limit on every token the wallet holds, and after rotating a key revoke its sessions and cancel its pending operations by hand.

### Testing it on mainnet

At commit `afc97c8`, `scripts/ts/mainnet-declare-v8-6.ts` declares both classes and `scripts/ts/mainnet-suite-v8-6.ts` runs 121 checks in three stages: `now`, `48h` and `9d`. It uses nine new wallets: V8.6 with a STARK, Ed25519, EIP-191 and passkey owner, one for recovery, a multisig of three owners of different kinds with two signatures, one of each older class to move, and a V8.4 multisig that moves. What must be refused is simulated, so it costs nothing.

| What | Date | Result |
|---|---|---|
| `ShhhAccount` declared | 2026-12-29 | `0x5e28d16a86274a34f95337085912114bd6360db0daaccf28d918f554cc8ec77`, 40.13 STRK |
| `InPlaceMover` declared | 2026-12-29 | `0x1d2480cc96100365376718e7177988e1aa6f9ebe7e2c5c74723b498fe5eff03`, 1.04 STRK |
| Stage `now` | 2026-12-29 | 51 of 51, 7.38 STRK |
| Stage `48h` | 2026-12-31 | 67 of 67, 4.43 STRK |
| Stage `9d` | from 2027-01-07 05:17 UTC | pending |

What the `48h` stage showed on mainnet:

- V8.5 and V8.4 wallets moved to V8.6 with the mover: same address and balance, and their old sessions, proposals and used nonces are refused.
- A multisig of a STARK key, a passkey and MetaMask with two signatures: each pair pays and signs for the wallet. One owner alone, the same owner twice, or an owner with the guardian is refused.
- A V8.4 multisig, where one owner alone got through, needs two signatures after moving.
- An allowance granted by a session of the multisig is 0 when the transaction ends.
- A recovery can't be finalized before its 7 days.

All three stages pass on a local devnet forked from mainnet with the clock moved forward, the last two with the real wallets of the first.

## 6. Why earlier reviews missed it

- The two outside reviews of this repo, in April 2026, came before V8 added sessions and limits.
- The spending limits came from `sessions-smart-contract`, where they were added in February 2026, after its last scan.
- Later reviews were AI self-reviews that compared the code with SNIP-41. The code matched; the SNIP has the gap.
- Tests checked that a limit blocks a call. None asked what is left after revoking, rotating or migrating, and the test token had no allowances.
- Finding 9 had been fixed and came back in a rewrite without its test.

## 7. Known and not fixed here

- `accept_upgrade` doesn't look at the keys already registered. A wallet that had a key of zeros would keep it. None has one.
- `is_valid_signature` answers for the hash it is given. A contract that calls it must build the hash itself.
- A limit's window is fixed, so up to twice the limit can move around a boundary.
- `max_calls` counts outside executions, not the calls inside.
- A session without any limit is unrestricted, as SNIP-41 says.
- A limit only sees transfers and allowances. If the whitelist includes a function that moves funds in another way (a burn, a bridge, an allowance the owner had already given), the limit doesn't count it.
- NFT approvals and operators granted by a session stay. [V8.7](./v8-7-audit-entry.md) refuses them. Allowances that a stolen owner key granted stay too: the contract can't list them.
- Clearing a session's allowance also clears one the owner had given to the same spender on that token.
- After setting an allowance to 0 the account doesn't read it again. A token that answered `false` instead of failing, and kept the allowance, would leave it open. The seven mainnet tokens we tested clear it. Reported by CodeRabbit. [V8.7](./v8-7-audit-entry.md) reads it back.
- Nonces from legacy versions before v29 that used another storage name don't carry over.
- A hostile guardian can keep starting recoveries. It can delay an honest guardian by up to 21 days each time, and any owner can cancel.
- `WebAuthnP256Verifier` doesn't check the site (`rpIdHash`) or that the user was verified. Browsers check the site; the contract doesn't. It needs a new verifier class.
- `JwtES256AppleVerifier` and `JwtES256AppleSubVerifier` accept ES256. Apple signs its identity tokens with RS256, so no real Apple token can pass.

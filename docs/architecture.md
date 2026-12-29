# Architecture

One account contract holds the owners, the rules and the funds. It doesn't know any curve: for each signature it runs a verifier class inside itself with `library_call`. A new kind of key is one more verifier, registered with a 48-hour wait.

```mermaid
flowchart TD
  R[Any account or paymaster] -->|execute_from_outside_v2| A
  subgraph A[ShhhAccount]
    O[Owners, weights, threshold]
    G[Changes with a 48-hour wait]
    C[Recovery, 7 days]
    S[Sessions and spending limits]
  end
  A -->|library_call| V1[Ed25519]
  A -->|library_call| V2[EIP-191 and EIP-712]
  A -->|library_call| V3[WebAuthn and P-256]
  A -->|library_call| V4[STARK and STARK SNIP-12]
  A -->|library_call| V5[secp256k1, JWT ES256]
```

## What the account does

- **One class hash, any curve.** Owner key can be of any supported kind. Adding a new curve declares one new verifier class and registers it through governance: no account redeployment, no fresh address derivation.
- **Stateless verifier classes.** Pubkey material passed in on every `verify` call; verifier classes hold no storage of their own and are independently auditable.
- **`ISigner` V1 trait, three methods**: `verify(message_hash, pubkey, signature)`, `kind()`, `validate_pubkey(pubkey)`. The last is called at every owner-registration site (`execute_add_owner`, `execute_rotate_owner`, `finalize_recovery`, `bootstrap_from_sessions`) before the owner record commits, so an off-curve pubkey cannot poison the multi-owner / threshold flows (audit M-1, full closure in V8.2 + V8.3 wiring).
- **Multi-owner with weighted threshold.** Each owner has a kind, weight, role (`ROLE_OWNER` / `ROLE_GUARDIAN` / `ROLE_RECOVERY_ONLY`), and label. Lifecycle ops (`add_owner` / `remove_owner` / `rotate_owner_pubkey` / `set_threshold`) go through a timelocked propose → wait → execute / cancel flow.
- **Threshold-signature envelopes.** N-of-M owners with mixed kinds across owners can sign a single OE; the account verifies each inner envelope, rejects duplicate `owner_id`, and requires `sum(weights) >= threshold`. From V8.5 the single-owner envelope also requires the signer's `weight >= threshold` (except an owner cancelling a recovery and a guardian starting one); V8.0 to V8.4 don't check it there, so on those classes keep the threshold at 1.
- **Guardian recovery.** 7-day timelocked initiate / cancel / finalize flow. Single-owner cancel during the window. Additive: `finalize_recovery` does not remove existing owners. Guardians can be any kind; cross-ecosystem guardians (laptop MetaMask, watch passkey, family member's Phantom) are supported by design.
- **Sessions-wallet migration.** Existing `chipi-pay/sessions-smart-contract` users upgrade with one atomic OE multicall: `[upgrade(class_hash), bootstrap_from_sessions(pubkey, stark_verifier_class, label)]`. From V8.6 the sessions and limits of the old class end there; used nonces stay used.
- **Session keys + spending policies** from [SNIP #163](https://github.com/starknet-io/SNIPs/pull/163), and a session can never call the wallet itself, so it can't reach governance, recovery or upgrades.
- **SNIP-9 V2 compliance via SNIP-12 typed data.** Closes audit H-2 from the 2026-04-20 review.
- **Verifier-class governance rotation.** `add_verifier_class` / `remove_verifier_class` go through a 48h timelock and need the owners' threshold. A vulnerability in a single curve's verifier is fixed by declaring a patched class and proposing the rotation: existing accounts pick up the fix on their next signature without redeploying.
- **Reentrancy-safe library_call dispatch.** Every `library_call → verify` and `library_call → validate_pubkey` is wrapped with the `inside_verifier` flag (symmetric closure in V8.3); the flag rejects any self-call mutator attempted from inside a verifier-class execution context (audit M-1 / M-2, 2026-05-07 + 2026-05-10 reviews).

## The signer standard

SNIP-108 ([draft](./snip-draft-pluggable-signer.md), [how it gets published](./snip-publish-process.md)) defines:

- The 3-method `ISigner` Cairo trait
- A canonical kind-tag registry (Tier 1 primitives + Tier 2 envelope variants + Tier 3 reserved ZK kinds)
- Three signature envelope shapes (single-owner V2, threshold V2, session V1)
- A `library_call_syscall` dispatch architecture and verifier-class governance rotation

## Where the code is

| Path | What is there |
|---|---|
| `src/account.cairo` | The account |
| `src/signer/` | The `ISigner` trait and one folder per verifier |
| `src/owner_set/` | Owners, weights, threshold |
| `src/governance/` | Propose, wait, execute, cancel |
| `src/recovery/` | Guardians and recovery |
| `src/session_key/`, `src/spending_policy/` | Sessions and limits |
| `src/migration.cairo` | `InPlaceMover`: V8.4 and V8.5 wallets to V8.6 |
| `src/outside_execution.cairo` | SNIP-9 encoding and the SNIP-12 hash |
| `src/wallet.cairo`, `src/ed25519/` | V7, kept for reference |
| `src/test_helpers/` | Hostile verifiers and test tokens |
| `tests/` | One file per area. `*_v8_6` covers what V8.6 changed, `fork_*` runs on a copy of mainnet |
| `scripts/ts/` | Address, hash, quick start, and the mainnet tests |

## Records of past work

- V8.4 and V8.5: [`v8-4-audit-entry.md`](./v8-4-audit-entry.md), [`v8-5-audit-entry.md`](./v8-5-audit-entry.md).
- Mainnet tests of V8.3 and V8.4: [`v8-3-smoke-tests.md`](./v8-3-smoke-tests.md).
- Why the signer interface has `validate_pubkey`: [`v8-3-m1-history.md`](./v8-3-m1-history.md).
- BLS signing in the browser, sent to Garaga: [`upstream-garaga-bls-pr.md`](./upstream-garaga-bls-pr.md). BLS keys aren't usable in the account: the signature is over the network's limit.

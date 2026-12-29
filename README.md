# Shhh Wallet — Cairo

> **Status (2026-12-29):** **V8.6 is declared on Starknet mainnet** and in testing. Its first stage passed 51 of 51 checks; the stages that wait 48 hours and 7 days are running ([record](./docs/v8-6-audit-entry.md)). **V8.5 stays the class for new wallets until they pass.** No outside firm has audited V8.6. This repo is a reference implementation for the **SNIP-108 Pluggable Signer Interface** ([draft](./docs/snip-draft-pluggable-signer.md)), companion to the Session Keys SNIP.

Pluggable-signer Starknet smart account: one account class authenticates owners signing with STARK, Ed25519 (Phantom / Solana), secp256k1 raw, EIP-191 `personal_sign`, EIP-712 typed data, raw P-256, WebAuthn P-256 (Face ID / Touch ID) or JWT-ES256, via `library_call_syscall` dispatch to separately declared verifier classes. Multi-owner weighted threshold, timelocked governance, 7-day guardian recovery, and SNIP-163 session keys with spending caps stack on top.

## Versions

| Version | Status | Class hash | Notes |
|---|---|---|---|
| V7 | ✅ Mainnet (legacy, in-place patched) | `0x2e599a0939f268c70acab242411225ddeefd7f3978e40dcb7c397ca39a9a13` | Ed25519-only, single-owner. Audit-closed at the V7 commit. Existing users may stay. |
| V8.0 | ⚠️ Deprecated (2026-05-07) | `0x01d6e475…ae3` | Pre-2026-05-07 self-review. Vulnerable to C-1 (guardian role bypass) + H-1 (bootstrap front-run). |
| V8.1 | ⚠️ Deprecated (2026-05-10) | `0x01e7f69e…f363b5` | Pre-V8.2; `ISigner` trait missing `validate_pubkey` (M-1 partial only). |
| V8.2 | ⚠️ Deprecated (2026-05-11) | `0x02a0b719…1a062` | Pre-2026-05-10 audit closeout; missing `finalize_recovery` validate, asymmetric `inside_verifier`, `bootstrap_from_sessions` validate. |
| V8.3 | ⚠️ Deprecated (2026-05-15) | `0x03bc5392…6a87d9` | Audit-closed against the 2026-05-10 V8.2 review (H-1, M-1 symmetric, M-2, M-3 executable); superseded by V8.4. |
| V8.4 | ⚠️ Deprecated (2026-10-14) | `0x075dfb39…fa58a` | V8.3 + stranded-bootstrap recovery (`bootstrap_from_sessions_signed`) + guardian-OE `initiate_recovery` + 2026-05-12 audit C-1 closeout. Single-owner envelope ignores the threshold: safe only at threshold 1. |
| **V8.5** | ✅ **Mainnet (use for new wallets)** | **`0x067828c8b82ac723b4adb141f9aa8975e296d8c11179d22bb8d7203b32abd96a`** | V8.4 + an owner signing alone needs `weight >= threshold` ([record](./docs/v8-5-audit-entry.md)). Storage, ABI and constructor identical to V8.4. **Use this for new deploys.** |
| **V8.6** | 🧪 **Mainnet, in testing** | **`0x048bf44a11a18aaa32f9d0ea54af1004215b35063d03964f4856dce7c0302606`** | Sessions, keys and recoveries leave nothing behind; the wallet signs (SNIP-6); owners can change the class with 48 hours of notice ([record](./docs/v8-6-audit-entry.md)). |

V8.0 to V8.5 have no `upgrade` function. V8.4 and V8.5 wallets can move to V8.6 and keep their address, keys and funds, with 48 hours of notice ([how](./docs/v8-6-audit-entry.md#moving-a-v84-or-v85-wallet)); the mainnet test of that move is in the 48-hour stage. V8.0 to V8.3 wallets need a new account at a new address. On V8.4 and older, keep the threshold at 1: one owner could act alone on a wallet that asked for more.

## Mainnet classes

The account, the class that moves older wallets, and the verifiers. The verifiers are the same for V8.5 and V8.6. Transactions, fees and declare cycles: [`docs/class-hashes.md`](./docs/class-hashes.md). Costs: [`docs/mainnet-deployment.md`](./docs/mainnet-deployment.md).

| Contract | Class hash | Wallets / use case |
|---|---|---|
| `ShhhAccount` (V8.5) | `0x067828c8b82ac723b4adb141f9aa8975e296d8c11179d22bb8d7203b32abd96a` | The account, for new wallets today |
| `ShhhAccount` (V8.6) | `0x048bf44a11a18aaa32f9d0ea54af1004215b35063d03964f4856dce7c0302606` | The account, in testing |
| `InPlaceMover` | `0x0534f7aaa3c979aedbe611cb9e37d4c745bcd6cd110035e3ba44ea187b61b3af` | Moves a V8.4 or V8.5 wallet to V8.6 |
| `StarkVerifier` (V8.2) | `0x00d09209b2da9d49fc805ba26380ba4ce25aa641116c10eb178e1051a71dbf68` | Raw-hash STARK signers: Ledger Starknet app, relayers, server keys |
| `StarkSnip12Verifier` | `0x017884125977631bee198b34cd3e3fcf975a543e453c8b996a818910a964b5e` | Starknet browser wallets via `wallet_signTypedData`: Bramble, Braavos, Ready/Argent, OpenZeppelin accounts |
| `Ed25519Verifier` (V8.2) | `0x030a7dfc03e59cef6e41699e734abd2df53ce393a052221c02c6e07665949f74` | Phantom, Solflare, every Solana wallet |
| `Secp256k1Verifier` (V8.2) | `0x03e81667a46bd5287e09a9600fa98d28fdc477735f2689f5f4e8e95f37b67b74` | Raw secp256k1 (programmatic / hardware) |
| `EIP191Secp256k1Verifier` (V8.2) | `0x03a75997862059c36cb8e204fb3027eb6d1fdf933488d42c2db4528118d084e6` | MetaMask `personal_sign`, Rabby, every EVM wallet |
| `EIP712Secp256k1Verifier` (V8.2) | `0x072a3f77e8c28bfea2ade91ec3fb83b6290169d1ed8c1b2396704231841c6474` | MetaMask `eth_signTypedData_v4` structured popup |
| `P256Verifier` (V8.2) | `0x01b600709af54c8838e5f18ddad3a26feeb47cb124c239f55a0f1b7a780e2d8a` | PIV smart cards, eIDAS, Apple DeviceCheck |
| `WebAuthnP256Verifier` (V8.2) | `0x074f6efd2af9025cd8cab41a4565bc73b6ef097214c31352838fcdbac0a44657` | Apple passkeys, Touch ID, Face ID, YubiKey FIDO2 |
| `JwtES256AppleVerifier` (V8.2) | `0x002efce875fa3e73e04d825d8ebade53e188cc995dfe0c55a6a2f7fa6c59f497` | ES256 identity tokens, one key per user. Not real Sign in with Apple: Apple signs with RS256 |
| `JwtES256AppleSubVerifier` (V8.2) | `0x06b67762218a25fdd28e25b063480893a5cef9cdeecbc663e32d444d5734c471` | ES256 identity tokens bound to `sub`. Same limit |
| `Bls12_381MinSigVerifier` (V8.2) | `0x02623721e74a9ad3e0ba639065f5631a09bf900913de6ab21ea6984973cd2cd1` | Not usable: its signature is over the network's limit, and V8.6 refuses BLS keys |

## What V8.6 adds

- **Nothing left behind.** Allowances a session grants go back to 0 in the same transaction. Rotating or removing a key ends every session, pending operation and recovery. Reported by an outside researcher, who we thank.
- **Tighter limits.** A session with a limit needs a function list, and a limit on each token it moves.
- **The wallet signs.** `is_valid_signature` (SNIP-6) asks for the same threshold as a transaction. Sessions and guardians can't sign for the wallet.
- **Owners can change the class**, with 48 hours of notice and the wallet's threshold.
- **Weak keys are refused.** A key of zeros, which anyone can sign for ([cairo#10571](https://github.com/starkware-libs/cairo/issues/10571)).

## What the account does

- **One class hash, any curve.** Owner key can be of any supported kind. Adding a new curve declares one new verifier class and registers it through governance — no account redeployment, no fresh address derivation.
- **Stateless verifier classes.** Pubkey material passed in on every `verify` call; verifier classes hold no storage of their own and are independently auditable.
- **`ISigner` V1 trait, three methods**: `verify(message_hash, pubkey, signature)`, `kind()`, `validate_pubkey(pubkey)`. The last is called at every owner-registration site (`execute_add_owner`, `execute_rotate_owner`, `finalize_recovery`, `bootstrap_from_sessions`) before the owner record commits, so an off-curve pubkey cannot poison the multi-owner / threshold flows (audit M-1, full closure in V8.2 + V8.3 wiring).
- **Multi-owner with weighted threshold.** Each owner has a kind, weight, role (`ROLE_OWNER` / `ROLE_GUARDIAN` / `ROLE_RECOVERY_ONLY`), and label. Lifecycle ops (`add_owner` / `remove_owner` / `rotate_owner_pubkey` / `set_threshold`) go through a timelocked propose → wait → execute / cancel flow.
- **Threshold-signature envelopes.** N-of-M owners with mixed kinds across owners can sign a single OE; the account verifies each inner envelope, rejects duplicate `owner_id`, and requires `sum(weights) >= threshold`. From V8.5 the single-owner envelope also requires the signer's `weight >= threshold` (except an owner cancelling a recovery and a guardian starting one); V8.0–V8.4 don't check it there, so on those classes keep the threshold at 1.
- **Guardian recovery.** 7-day timelocked initiate / cancel / finalize flow. Single-owner cancel during the window. Additive — `finalize_recovery` does not remove existing owners. Guardians can be any kind; cross-ecosystem guardians (laptop MetaMask, watch passkey, family member's Phantom) are supported by design.
- **Sessions-wallet migration.** Existing `chipi-pay/sessions-smart-contract` users upgrade with one atomic OE multicall: `[upgrade(class_hash), bootstrap_from_sessions(pubkey, stark_verifier_class, label)]`. From V8.6 the sessions and limits of the old class end there; used nonces stay used.
- **Session keys + spending policies** from [SNIP #163](https://github.com/starknet-io/SNIPs/pull/163), and a session can never call the wallet itself, so it can't reach governance, recovery or upgrades.
- **SNIP-9 V2 compliance via SNIP-12 typed data.** Closes audit H-2 from the 2026-04-20 review.
- **Verifier-class governance rotation.** `add_verifier_class` / `remove_verifier_class` go through a 48h timelock and need the owners' threshold. A vulnerability in a single curve's verifier is fixed by declaring a patched class and proposing the rotation — existing accounts pick up the fix on their next signature without redeploying.
- **Reentrancy-safe library_call dispatch.** Every `library_call → verify` and `library_call → validate_pubkey` is wrapped with the `inside_verifier` flag (symmetric closure in V8.3); the flag rejects any self-call mutator attempted from inside a verifier-class execution context (audit M-1 / M-2, 2026-05-07 + 2026-05-10 reviews).

## Audience-by-audience: what this unlocks

See [`docs/ecosystem-impact.md`](./docs/ecosystem-impact.md) for concrete UX flows, dev-integration shortcuts, and ecosystem benefits. Headline:

- Phantom, MetaMask and passkey users sign Starknet transactions in their existing wallet popup with **no install, no chain switch, no seed phrase**.
- One paymaster integration sponsors every wallet kind because the curve check happens on chain. Per-kind gas overhead documented in [`docs/v8-3-sdk-integration.md`](./docs/v8-3-sdk-integration.md) §4 (from about 12M L2 gas for STARK).
- Free CCTP USDC migration from Solana / Ethereum into a V8 wallet (combined with a relayer on the source chain).
- AI-agent UX via session keys + per-token spending caps + auto-expiry.
- MPC-grade multi-device security without MPC infrastructure: multi-owner threshold across passkey + MetaMask + Phantom + email-recovery guardian survives any single device loss.

## Audit history

Two outside reviews of V7, in April 2026, and internal self-reviews since. Each one led to the fixes of the next class. Full trail in [`audits/`](./audits/) and [`audits/README.md`](./audits/README.md).

| Date | Reviewer | Scope | Findings | Closure |
|---|---|---|---|---|
| 2026-04-13 | Henri Lieutaud (Nethermind AuditAgent scan) | Shhh V7 | 3 structural (High / Medium / Info) | All closed in V8.0; [response letter](./docs/audit-response-henri.md) |
| 2026-04-20 | Omar Espejel (Codex/Cairo audit) | Shhh V7 | 12 findings (Critical / High×2 / Medium×4 / Low / Info×3); 3 traced to absence of the SNIP-108 standard | All closed in V8.0; [response letter](./docs/audit-response-omar.md) |
| 2026-05-07 | Internal self-review | V8.0 → V8.1 | 1 Critical + 3 High + 3 Medium + 1 Low + 6 Info | All closed in V8.1; [audit doc](./audits/2026-05-07-claude-opus-pre-phase13-review.md) |
| 2026-05-10 | Internal self-review | V8.1 → V8.2 | M-1 full (per-kind `validate_pubkey` on `ISigner` trait) | Closed in V8.2 (all 11 classes redeclared); [audit doc](./audits/2026-05-10-claude-opus-v8-2-review.md) |
| 2026-05-11 | Internal self-review | V8.2 → V8.3 | H-1 `finalize_recovery` validate, M-1 symmetric `inside_verifier`, M-2 `bootstrap_from_sessions` validate, M-3 executable negative tests via `EvilVerifier` helpers | Closed in V8.3 (account-class redeclare only; verifier hashes unchanged); [response letter](./docs/audit-response-2026-05-10.md) |
| 2026-10-14 | Internal self-review | V8.4 → V8.5 | One owner alone could act on a wallet that asked for more signatures | Closed in V8.5; [record](./docs/v8-5-audit-entry.md) |
| 2026-12-28 | Outside researcher (session allowances), then internal self-reviews with AI | V8.5 → V8.6 | 3 High, 5 Medium, 5 Low | Closed in V8.6; [record](./docs/v8-6-audit-entry.md) |

**No outside audit covers V8 yet.** What is known and not fixed is in [section 7 of the V8.6 record](./docs/v8-6-audit-entry.md#7-known-and-not-fixed-here).

## SNIP-108 (Pluggable Signer Interface)

This codebase is the reference implementation for **SNIP-108: Pluggable Signer Interface for Smart Accounts** ([draft](./docs/snip-draft-pluggable-signer.md)), the authentication-layer companion to the merged [Session Keys SNIP #163](https://github.com/starknet-io/SNIPs/pull/163). SNIP-108 defines:

- The 3-method `ISigner` Cairo trait
- A canonical kind-tag registry (Tier 1 primitives + Tier 2 envelope variants + Tier 3 reserved ZK kinds)
- Three signature envelope shapes (single-owner V2, threshold V2, session V1)
- A `library_call_syscall` dispatch architecture and verifier-class governance rotation

Submission process + lifecycle map: [`docs/snip-publish-process.md`](./docs/snip-publish-process.md). The forum thread will be the canonical `discussions-to` anchor for the entire SNIP lifecycle.

## Architecture

```
                          ┌──────────────────────────────────┐
                          │       ShhhAccount (1 class)      │
                          │                                  │
                          │   owners, verifier_classes,      │
                          │   governance, recovery,          │
                          │   sessions + spending_policy     │
                          │   inside_verifier (M-2 flag)     │
                          └─────────────────┬────────────────┘
                                            │  library_call_syscall
   ┌──────┬─────────┬──────────┬──────────┬─┴──────┬──────┬──────────┬─────────┬──────────┬──────┐
   ▼      ▼         ▼          ▼          ▼        ▼      ▼          ▼         ▼          ▼      ▼
┌──────┐┌────────┐┌──────────┐┌────────┐┌────────┐┌────┐┌──────────┐┌────────┐┌──────────┐┌──────┐
│STARK ││Ed25519 ││Secp256k1 ││EIP-191 ││EIP-712 ││P256││WebAuthn  ││ JWT    ││ JWT      ││ BLS  │
│ ver. ││ ver.   ││ ver.     ││ ver.   ││ ver.   ││ver.││ P256 ver.││ ES256  ││ ES256    ││12-381│
│      ││        ││          ││        ││        ││    ││          ││ Apple  ││ Apple-sub││ ver. │
└──────┘└────────┘└──────────┘└────────┘└────────┘└────┘└──────────┘└────────┘└──────────┘└──────┘
   ^         ^                                                                                  ^
   │         │                                                                                  │
   │         └── client-side signing via @noble/ed25519 + garaga npm           server-side until │
   │                                                                              Garaga PR #519 │
   └── all 10 verifier classes V8.2 — declared 2026-05-10; trait-shape change forced fresh hashes
```

## Source layout

```
src/
├── lib.cairo                       # module tree
├── account.cairo                   # main account contract
├── signer/
│   ├── interface.cairo             # ISigner trait + kind-tag registry + ISIGNER_ID
│   ├── stark/verifier.cairo
│   ├── ed25519/verifier.cairo
│   ├── secp256k1/verifier.cairo
│   ├── eip191_secp256k1/verifier.cairo
│   ├── eip712_secp256k1/verifier.cairo
│   ├── p256/verifier.cairo
│   ├── webauthn_p256/verifier.cairo
│   ├── jwt_es256/verifier.cairo
│   ├── jwt_es256_apple_sub/verifier.cairo
│   └── bls12_381/verifier.cairo
├── owner_set/                      # multi-owner storage + invariants
├── governance/                     # timelocked propose/execute/cancel
├── recovery/                       # guardian + 7d recovery
├── session_key/                    # ported from SNIP #163
├── spending_policy/                # ported from SNIP #163
├── test_helpers/
│   └── evil_verifier.cairo         # EvilReentrant/ReturnTrue/Panic test classes for M-1/M-2/M-3 negatives
├── wallet.cairo                    # V7 retained for reference
├── outside_execution.cairo         # OE encoding + SNIP-12 hash
└── ed25519/                        # V7 Ed25519 retained for reference

tests/
├── audit_2026_04_20.cairo          # regressions for Omar's 12 findings
├── audit_v8.cairo                  # V8 structural regressions (C-1, H-1..H-3, M-2, etc.)
├── audit_v8_3.cairo                # 2026-05-11 closeout (M-1 symmetric, M-2 bootstrap, M-3 evil verifiers)
├── account_*.cairo                 # phase-by-phase account tests
├── signer_*.cairo                  # per-verifier-class tests
├── interface_ids.cairo             # SRC-5 + Cairo↔TS parity
├── edge_cases.cairo                # boundary conditions
└── fuzz_*.cairo                    # 1,792 random sweeps across authorization, timelock, M-3 bounds
```

## Build & test

```bash
scarb --version          # 2.22.0
snforge --version        # 0.65.0

scarb build              # compiles V7 and V8.6
scarb fmt --check        # format gate
snforge test             # 378 passed; 15 ignored, they need a node:
snforge test fork_v8_6 --include-ignored
python3 scripts/py/gen_bls_fixture.py        # regenerate the BLS fixture (browser path waits on Garaga PR #519)

bash scripts/mutation-test.sh                # every mutant must be killed
node scripts/ts/check-interface-ids.mjs      # Cairo ↔ TS ↔ starknet_keccak parity
```

CI runs the same toolchain on every push and PR. See `.github/workflows/ci.yml`.

## Docs

- [`docs/ecosystem-impact.md`](./docs/ecosystem-impact.md) — what V8 unlocks for users / devs / Starknet ecosystem.
- [`docs/v8-6-audit-entry.md`](./docs/v8-6-audit-entry.md): V8.6, its findings, the move for older wallets, and the mainnet tests.
- [`docs/class-hashes.md`](./docs/class-hashes.md): every declared V8 class, how to reproduce it, and what it cost.
- [`docs/mainnet-deployment.md`](./docs/mainnet-deployment.md) — per-tx fees, per-user-operation cost map.
- [`docs/v8-3-sdk-integration.md`](./docs/v8-3-sdk-integration.md) — 1200+ line SDK integration spec (TypeScript constants, envelope builders per kind, OE construction, paymaster routing, error mapping).
- [`docs/v8-3-smoke-tests.md`](./docs/v8-3-smoke-tests.md) — mainnet smoke-test status. Passed on mainnet: STARK / EIP-191 / ED25519 / WebAuthn / **raw P-256** / **raw secp256k1** / **EIP-712 typed-data** OEs, V8.4 deploy, governance propose, **session-key spending caps** (Test 14 — over-cap reverts on-chain, in-cap succeeds), and the **guardian-recovery carve-out** (Test 13 — guardian initiates, guardian's non-recovery OE reverts `'SHHH: signer not an owner'`, owner cancels). Remaining (threshold, recovery finalize, and signer kinds JWT-ES256 / BLS) are snforge-only.
- [`docs/v8-3-m1-history.md`](./docs/v8-3-m1-history.md) — design rationale for the M-1 closure (V8.1 partial → V8.2 full → V8.3 wiring).
- [`docs/snip-draft-pluggable-signer.md`](./docs/snip-draft-pluggable-signer.md) — SNIP-108 draft, this repo as reference implementation.
- [`docs/snip-publish-process.md`](./docs/snip-publish-process.md) — submission process + lifecycle map for SNIP-108.
- [`docs/upstream-garaga-bls-pr.md`](./docs/upstream-garaga-bls-pr.md) — upstream contribution back ([Garaga PR #519](https://github.com/keep-starknet-strange/garaga/pull/519)): `bls_calldata_builder` for in-browser BLS12-381 signing.
- [`docs/audit-response-omar.md`](./docs/audit-response-omar.md), [`docs/audit-response-henri.md`](./docs/audit-response-henri.md), [`docs/audit-response-2026-05-10.md`](./docs/audit-response-2026-05-10.md) — per-review response letters.

## License

MIT

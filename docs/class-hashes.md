# V8 class hashes (live on Starknet mainnet)

V8 launched 2026-04-28 with six classes. As of 2026-10-14 there are
**17 V8.x classes** declared on mainnet:

- **12 active classes** for new deploys: V8.5 `ShhhAccount`, the 10 V8.2 verifier classes, and `StarkSnip12Verifier`.
- **5 deprecated `ShhhAccount` classes** (V8.0 / V8.1 / V8.2 / V8.3 / V8.4) retained for legacy recognition; they have unfixed audit findings or known limitations from earlier review cycles and must not be used for new deploys. V8.4 was deprecated on 2026-10-14 because its single-owner path does not enforce the threshold ([`v8-5-audit-entry.md`](./v8-5-audit-entry.md)).

**V8.6 (2026-12-29), in testing.** Two more classes, built with Scarb 2.22.0:

| Class | Hash | Declare tx | Fee |
|---|---|---|---|
| `ShhhAccount` V8.6 | `0x048bf44a11a18aaa32f9d0ea54af1004215b35063d03964f4856dce7c0302606` | `0x5e28d16a86274a34f95337085912114bd6360db0daaccf28d918f554cc8ec77` | 40.13 STRK |
| `InPlaceMover` | `0x0534f7aaa3c979aedbe611cb9e37d4c745bcd6cd110035e3ba44ea187b61b3af` | `0x1d2480cc96100365376718e7177988e1aa6f9ebe7e2c5c74723b498fe5eff03` | 1.04 STRK |

**V8.7 (2026-12-31), in testing.** Same toolchain:

| Class | Hash | Declare tx | Fee |
|---|---|---|---|
| `ShhhAccount` V8.7 | `0x079d20029c70e7d44e7a382528c4e8cf006b529631a0fa40140425860f7a8154` | `0x78211c74c406f528b89c92289576350dac98229e7c4a5e23ffdc7f765b53fe0` | 26.69 STRK |
| `InPlaceMover` | `0x050155310abb739b8197a6be3ca21f230a8e3a223cd0fe016afd9496c7b2af5f` | `0x53e1e8ddc3b3103dd6c8bef66fe33e54b8a042ad1f539762ad519845008c8b2` | 0.69 STRK |

V8.5 stays the class for new wallets until these mainnet suites end. The rest of this page is about V8.5 and older.

Hashes are deterministic functions of the compiled Sierra, so the
values in the tables below were known and published before declare
and verified byte-for-byte post-declare.

Build environment of V8.5 and older: Scarb 2.14.0 / Cairo 2.14 / Sierra
1.7, at commit `ab9a9e9` or earlier. Since V8.6 the repo builds with Scarb
2.22.0 (Sierra 1.10.0, the only version mainnet accepts since 2026-12-10), so
the current branch gives other hashes. To reproduce these, check out `ab9a9e9`.

For declare-tx hashes, fees, and per-user cost estimates see
[`mainnet-deployment.md`](./mainnet-deployment.md). Audit-trail
docs: `audits/2026-05-07-claude-opus-pre-phase13-review.md`,
`audits/2026-05-10-claude-opus-v8-2-review.md`,
`audits/2026-05-12-claude-opus-v8-4-review.md`,
`audits/2026-05-14-claude-opus-v8-4-pre-declare-audit.md`,
`docs/audit-response-2026-05-10.md`,
[`docs/v8-5-audit-entry.md`](./v8-5-audit-entry.md).

## Production classes (V8.5 — current; declared 2026-10-14)

V8.5 makes the single-owner `V2_SNIP12` envelope enforce the
threshold: an owner signing alone needs `weight >= threshold`. Through
V8.4 that path never read the threshold, so on an N-of-M wallet any
one owner could execute alone. No mainnet wallet ever had a threshold
above 1, so none was affected. Full record:
[`v8-5-audit-entry.md`](./v8-5-audit-entry.md). Only the account
contract changed; storage layout, ABI and constructor are identical to
V8.4, and verifier class hashes stay at their V8.2 values.

`StarkSnip12Verifier` was declared the same day. It is a new signer
kind (`STARK_SNIP12`), not a replacement: any V8.2+ `ShhhAccount` adds
it through `propose_add_verifier_class` (48h), with no account
upgrade.

| Contract                  | Class hash                                                                  | Role                                                     |
|---------------------------|-----------------------------------------------------------------------------|----------------------------------------------------------|
| `ShhhAccount` V8.5        | `0x067828c8b82ac723b4adb141f9aa8975e296d8c11179d22bb8d7203b32abd96a`        | V8 account — V8.4 + single-owner envelopes must carry the threshold. **Use this for new deploys.** |
| `ShhhAccount` V8.4        | `0x075dfb396145926bffa6beb659897f46cc082a50b211d80871cff7f1038fa58a`        | V8.3 + stranded-bootstrap recovery + guardian-OE `initiate_recovery` + 2026-05-12 audit C-1 closeout. Deprecated 2026-10-14: its single-owner path doesn't enforce the threshold. Safe only at threshold 1. |
| `ShhhAccount` V8.3        | `0x03bc539295abd3e59bd9ea799d12fe3331748d484bc77bff45b302b1636a87d9`        | V8.3 (no stranded-bootstrap recovery primitive; no guardian-OE `initiate_recovery`). Deprecated 2026-05-15. |
| `ShhhAccount` V8.2        | `0x02a0b719d79b063cafd45a32d34c98b28f220baa678611db63790150a361a062`        | V8.2 (audit M-1 partial in OE paths only). Deprecated 2026-05-11. |
| `StarkVerifier`           | `0x00d09209b2da9d49fc805ba26380ba4ce25aa641116c10eb178e1051a71dbf68`        | STARK-curve owner signer (V8.2)                          |
| `Ed25519Verifier`         | `0x030a7dfc03e59cef6e41699e734abd2df53ce393a052221c02c6e07665949f74`        | Ed25519 owner signer (Phantom / Solana) (V8.2)           |
| `Secp256k1Verifier`       | `0x03e81667a46bd5287e09a9600fa98d28fdc477735f2689f5f4e8e95f37b67b74`        | Raw secp256k1 owner signer (V8.2)                        |
| `EIP191Secp256k1Verifier` | `0x03a75997862059c36cb8e204fb3027eb6d1fdf933488d42c2db4528118d084e6`        | EIP-191 `personal_sign` — MetaMask, Rabby (V8.2)         |
| `EIP712Secp256k1Verifier` | `0x072a3f77e8c28bfea2ade91ec3fb83b6290169d1ed8c1b2396704231841c6474`        | EIP-712 typed-data (V8.2)                                |
| `P256Verifier`            | `0x01b600709af54c8838e5f18ddad3a26feeb47cb124c239f55a0f1b7a780e2d8a`        | Raw P-256 owner signer (V8.2)                            |
| `WebAuthnP256Verifier`    | `0x074f6efd2af9025cd8cab41a4565bc73b6ef097214c31352838fcdbac0a44657`        | WebAuthn envelope (passkeys / Face ID) (V8.2)            |
| `JwtES256AppleVerifier`   | `0x002efce875fa3e73e04d825d8ebade53e188cc995dfe0c55a6a2f7fa6c59f497`        | ES256 identity tokens, one key per user (V8.2). Not real Sign in with Apple, which uses RS256 |
| `JwtES256AppleSubVerifier`| `0x06b67762218a25fdd28e25b063480893a5cef9cdeecbc663e32d444d5734c471`        | ES256 identity tokens bound to `sub` (V8.2). Same limit |
| `Bls12_381MinSigVerifier` | `0x02623721e74a9ad3e0ba639065f5631a09bf900913de6ab21ea6984973cd2cd1`        | BLS12-381 min-sig-size (drand DST) (V8.2). Not usable: the signature is over the network's limit |
| `StarkSnip12Verifier`     | `0x017884125977631bee198b34cd3e3fcf975a543e453c8b996a818910a964b5e`        | STARK ECDSA over a SNIP-12 `Approval{Wallet, Hash}` wrapper: what Starknet browser wallets (Bramble, Braavos, Ready/Argent, OpenZeppelin accounts) sign with `wallet_signTypedData`. The Starknet twin of `EIP712Secp256k1Verifier`. Declared 2026-10-14. |

## Deprecated V8.0 / V8.1 classes (kept declared for legacy recognition)

V8.1 verifier classes lack `validate_pubkey` and are incompatible with
V8.2 ShhhAccount. The V8.0 / V8.1 ShhhAccount stay declared so legacy
instances remain readable; **new deploys MUST use V8.5.**

| Contract                  | V8.1 class hash (deprecated)                                                 |
|---------------------------|------------------------------------------------------------------------------|
| `ShhhAccount` V8.1        | `0x01e7f69e3c22c5a209c24fcd4c31683f7cf2f1850cd0037635bd582c93f363b5`         |
| `ShhhAccount` V8.0        | `0x01d6e475526c1f0dddafe47f944efa52cd1d8af273771c4bf171aeb65919eae3`         |
| `StarkVerifier` V8.1      | `0x06e671d2c70cf6d28ad18de864b82ffcbc60251b4dbcdb630ec17d4e1e43729b`         |
| `Ed25519Verifier` V8.1    | `0x004f075cb1dbbafde78faaa037824cc327e3a038ecd4ff7b8e2aa4ef039b1774`         |
| `Secp256k1Verifier` V8.1  | `0x0473d8215659c5e91a8431557618f6664f698d16ba300d8d626027011391d8c6`         |
| `EIP191Secp256k1Verifier` V8.1 | `0x025c6a15e84aae7a999b449b08dc37da5071319eb09eec935161090148821c7f`    |
| `EIP712Secp256k1Verifier` V8.1 | `0x0729a2303c20fb3ba8994809b9ae923301c7489a069ae7401fb13a55c9184b2b`    |
| `P256Verifier` V8.1       | `0x029693329bb6f061e15c470ce2b169120cacfab47af024897b5588026c857810`         |
| `WebAuthnP256Verifier` V8.1 | `0x078fd4ce33370699f44c221191ce0d8b7ccfccff77297f798dc7948b4201b9f4`       |
| `JwtES256AppleVerifier` V8.1 | `0x06da4abb7fec87a9844d4a128b40621f282f694f56b108de76137b5174266ef8`      |
| `JwtES256AppleSubVerifier` V8.1 | `0x034bfab90a072ea8717379ad50185692378a5048a2105c2928da3777ee09a316`   |
| `Bls12_381MinSigVerifier` V8.1 | `0x052a0625cffd197b6aeb0de4806e16605d95d6bf0229efbc45b96a38e41b513d`    |

## Legacy (V7, pre-patch — already on mainnet)

| Contract         | Class hash (mainnet, declared 2026-02)                                    | Notes                              |
|------------------|---------------------------------------------------------------------------|------------------------------------|
| `ShhhWallet` V7  | `0x2e599a0939f268c70acab242411225ddeefd7f3978e40dcb7c397ca39a9a13`         | Single-owner Ed25519-only. Retained on mainnet for existing users; superseded by V8 for new deploys. |
| `ShhhWallet` V7-patched | `0x0283ae3cf126c1423674298680ca3669949da935504ba78992fc6b32f000233c` | Audit-fix-in-place build in this branch. **Not declared on mainnet** — kept in-repo for regression tests and for audit cross-reference. |

## Deploy status

**17 V8.x classes declared on Starknet mainnet**. The first 15 by
deployer `0x64b1cf9c492b9ea333db7d4a2836feeee31cd1e2720f43b22732873122d433e`,
the two 2026-10-14 declares by
`0x2937e79f543da6a3a6594bf3c94f63a3f1ccb9edcec7de71cd9f98aafcfea86`:

- 2026-04-28 — initial 6: V8.0 `ShhhAccount` + StarkVerifier +
  Ed25519Verifier + Secp256k1Verifier + P256Verifier +
  WebAuthnP256Verifier.
- 2026-05-05 — +4: `EIP191Secp256k1Verifier`,
  `EIP712Secp256k1Verifier`, `JwtES256AppleVerifier`,
  `JwtES256AppleSubVerifier`.
- 2026-05-06 — +1: `Bls12_381MinSigVerifier`.
- 2026-05-07 — V8.1 `ShhhAccount` redeclare (audit-closed against
  2026-05-07 self-review: C-1, H-1, H-2, H-3, M-1 partial, M-2,
  M-3, L-1).
- 2026-05-10 — V8.2 redeclare of ShhhAccount + all 10 verifier
  classes (full M-1 closure via `validate_pubkey` on the `ISigner`
  trait; trait shape changed → fresh hashes for every class).
- 2026-05-11 — V8.3 `ShhhAccount` redeclare (audit-closed against
  2026-05-10 V8.2 self-review: H-1 finalize_recovery, M-1
  inside_verifier symmetry, M-2 bootstrap_from_sessions, M-3 evil
  verifier negative tests). Verifier class hashes unchanged from
  V8.2.
- 2026-05-15 — V8.4 `ShhhAccount` redeclare (audit-closed against
  2026-05-12 V8.4 pre-merge review + 2026-05-14 pre-declare
  re-review). Adds `bootstrap_from_sessions_signed` for stranded-
  state recovery (audit C-1) + guardian-OE carve-out for
  `initiate_recovery` (V8.3 architectural gap) + L-1 calldata-
  length floor + `LEGACY_OZ_ACCOUNT_PUBKEY_SLOT` const. Verifier
  class hashes unchanged from V8.2. Declare tx
  `0x0737570e0430bed8e21c05bcb88a6f649f99d8a5f3d36dd0350a0dd172ea0dfd`
  in block 9787252, actual cost 43.67 STRK.
- 2026-10-14 — V8.5 `ShhhAccount` redeclare: single-owner envelopes
  must carry the threshold ([`v8-5-audit-entry.md`](./v8-5-audit-entry.md)).
  Verifier class hashes unchanged. Declare tx
  `0x06c6a955a10e6970849305b5eb84bf015358078d50814944388e52842451f788`
  in block 16375744, actual cost 24.26 STRK.
- 2026-10-14 — +1: `StarkSnip12Verifier` (new `STARK_SNIP12` kind for
  Starknet browser wallets). Declare tx
  `0x00ba33298b0c6b833cf5325c0f8880339279718e644c86bac68cb383829059e6`
  in block 16377651, actual cost 1.30 STRK.

Total declare cost: ~353 STRK across the 17 classes (283 through V8.3 + 43.67 V8.4 + 24.26 V8.5 + 1.30 `StarkSnip12Verifier`).

V8.0 / V8.1 / V8.2 / V8.3 / V8.4 `ShhhAccount` classes stay declared
for legacy recognition but are deprecated for new deploys. V8.1
verifier class hashes are incompatible with V8.2+ ShhhAccount because
they lack `validate_pubkey`. V8.0 to V8.5 have
no upgrade function. V8.4 and V8.5 wallets can move to V8.6
and keep their address: see
[`v8-6-audit-entry.md`](./v8-6-audit-entry.md). V8.0 to V8.3 wallets need a
new account. A V8.4 wallet that stays at threshold 1 is not affected by the
V8.5 finding.

## How to reproduce

```bash
cd shhh-wallet-cairo
git checkout v8-robust
scarb build
for c in ShhhAccount StarkVerifier Ed25519Verifier Secp256k1Verifier \
         EIP191Secp256k1Verifier EIP712Secp256k1Verifier P256Verifier \
         WebAuthnP256Verifier JwtES256AppleVerifier \
         JwtES256AppleSubVerifier Bls12_381MinSigVerifier \
         StarkSnip12Verifier; do
  sncast utils class-hash --contract-name "$c"
done
```

The output MUST match the table above byte-for-byte; if it doesn't,
the local Scarb / Cairo / Sierra versions drifted from the pinned
values of commit `ab9a9e9` (`scarb 2.14.0` / `snforge_std v0.59.0`).

## Re-declare (only if a future V8.x is published)

The recipe used 2026-04-28:

```bash
sncast --account deployer_oz \
       declare --contract-name ShhhAccount \
       --url https://starknet-rpc.publicnode.com
```

(Run once per class. Each declare is a one-time tx per class hash —
subsequent accounts deploy *instances* via `deploy_syscall`, which does
not require re-declaring.)

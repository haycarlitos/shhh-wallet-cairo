# Shhh Wallet: Cairo contracts

[![ci](https://github.com/haycarlitos/shhh-wallet-cairo/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/haycarlitos/shhh-wallet-cairo/actions/workflows/ci.yml) [![license: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](./LICENSE)

A Starknet smart wallet that its owner controls with the key they already have: Phantom, MetaMask, a passkey (Face ID, Touch ID) or a Starknet wallet. One account contract, one small verifier contract per kind of key.

- **Several owners.** Each key has a weight, and the wallet asks for a threshold. Keys of different kinds can sign together.
- **Recovery.** A guardian can add a new key after 7 days. Any owner can cancel it.
- **Sessions.** A temporary key, with a list of allowed functions and a spending limit per token.
- **Someone else can pay the gas.** The owner signs a message (SNIP-9) and any account delivers it.

## Which class to use

| Class | Use it for | Class hash |
|---|---|---|
| **V8.5** | New wallets, today | `0x067828c8b82ac723b4adb141f9aa8975e296d8c11179d22bb8d7203b32abd96a` |
| **V8.6** | In testing on mainnet | `0x048bf44a11a18aaa32f9d0ea54af1004215b35063d03964f4856dce7c0302606` |
| **V8.7** | In testing on mainnet. V8.6 with stricter session approvals | `0x079d20029c70e7d44e7a382528c4e8cf006b529631a0fa40140425860f7a8154` |

V8.6 passed the first two stages of its mainnet tests, 118 of 118; the last one ends on 2027-01-07. V8.7 passed its first stage, 62 of 62. V8.6 fixes problems with sessions and recovery that V8.5 has: if you use V8.5, read [what to do until a wallet moves](./docs/v8-6-audit-entry.md#moving-a-v84-or-v85-wallet). V8.4 and V8.5 wallets can move to V8.6 and keep their address.

Every class, with its verifiers, transactions and how to rebuild it: [`docs/class-hashes.md`](./docs/class-hashes.md). What changed in each version: [`CHANGELOG.md`](./CHANGELOG.md).

## Who can sign

| Key | Kind | Used on mainnet |
|---|---|---|
| Phantom, Solflare | `ED25519` | Yes |
| MetaMask, Rabby | `EIP191_SECP256K1`, `EIP712_SECP256K1` | Yes |
| Passkeys, security keys | `WEBAUTHN_P256` | Yes |
| Server keys, relayers | `STARK` | Yes |
| Ready, Braavos, OpenZeppelin accounts | `STARK_SNIP12` | Declared |
| Raw P-256 and secp256k1 keys | `P256`, `SECP256K1` | Yes |
| ES256 identity tokens | `JWT_ES256`, `JWT_ES256_APPLE_SUB` | Declared |

Sign in with Apple doesn't work: Apple signs with RS256, which has no verifier here yet.

## Quick start

Create a wallet and move funds with its owner's signature. The core of it:

```ts
// The owner's key decides the address, so it is known before deploying.
const wallet = computeShhhAddress({ classHash, primaryKind: 'STARK', pubkey, verifierClassHash });

// The owner signs what the wallet will do.
const digest = computeSnip12Hash(order, wallet, chainId);
const { r, s } = ec.starkCurve.sign(digest, ownerKey);
const signature = [text('V2_SNIP12'), 0, text('STARK'), r, s]; // owner 0

// Any account delivers it and pays the gas: execute_from_outside_v2(order, signature)
```

The whole program is [`scripts/ts/quickstart.ts`](./scripts/ts/quickstart.ts), about 80 lines. It sends real transactions, so try it with a small balance:

```bash
cd scripts/ts && npm install
STARKNET_RPC=... FUNDER_ADDRESS=0x... FUNDER_PK=0x... npx tsx quickstart.ts
```

Other keys, thresholds, recovery and sessions: [`docs/v8-3-sdk-integration.md`](./docs/v8-3-sdk-integration.md).

## Security

**No outside firm has audited V8.** Two outside reviews covered V7, in April 2026. Since then there have been internal reviews made with AI, and reports from outside.

- Found something? Report it in private: [`SECURITY.md`](./SECURITY.md).
- Reviews and answers: [`audits/`](./audits/README.md).
- What we know and haven't fixed: [section 7 of the V8.6 record](./docs/v8-6-audit-entry.md#7-known-and-not-fixed-here).

## Build and test

Scarb 2.22.0 and Starknet Foundry 0.65.0.

```bash
scarb build
snforge test                                   # 387 pass; 17 need a node:
snforge test fork_ --include-ignored
bash scripts/mutation-test.sh                  # removes each guard: a test must fail
```

Older classes were built with Scarb 2.14.0. To rebuild V8.4 or V8.5, check out the tag `v8.4` or `v8.5`.

## More

- [`docs/architecture.md`](./docs/architecture.md): how the parts fit, and where the code is.
- [`docs/ecosystem-impact.md`](./docs/ecosystem-impact.md): what this makes possible, and for whom.
- [`docs/mainnet-deployment.md`](./docs/mainnet-deployment.md): what each operation costs.
- [SNIP-108 draft](./docs/snip-draft-pluggable-signer.md): the signer interface as a standard. This repo is its reference implementation.

## License

[MIT](./LICENSE)

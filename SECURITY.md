# Security

## Report a problem

Please don't open a public issue. Use [**Report a vulnerability**](https://github.com/haycarlitos/shhh-wallet-cairo/security/advisories/new) on GitHub: only the maintainers see it.

It helps to include:

- The class hash, or the commit.
- What an attacker needs, and what they get.
- A test or a transaction that shows it, if you have one. Please test on a local copy of mainnet, not on other people's wallets.

We reproduce it, fix it, tell the people affected and then publish it. We'll credit you by name, or keep you anonymous if you prefer.

## Which versions get fixes

Declared classes can't be changed. A fix is always a new class, and wallets have to move to it.

| Version | State |
|---|---|
| V8.7 | In testing on mainnet. Gets fixes |
| V8.6 | In testing on mainnet. Gets fixes |
| V8.5 | For new wallets until V8.6 finishes its tests. [What to do until a wallet moves](./docs/v8-6-audit-entry.md#moving-a-v84-or-v85-wallet) |
| V8.4 | Deprecated. Keep the threshold at 1. Can move to V8.6 and keep the address |
| V8.0 to V8.3 | Deprecated. Need a new wallet at a new address |
| V7 | No new wallets |

## Before you report

- No outside firm has audited V8.
- What we know and haven't fixed is in [section 7 of the V8.6 record](./docs/v8-6-audit-entry.md#7-known-and-not-fixed-here).
- Past reviews are in [`audits/`](./audits/README.md).

## Thanks

- The anonymous researcher who reported in December 2026 that a session's spending limit doesn't bound the allowance it leaves behind. It led to V8.6.
- Omar Espejel and Henri Lieutaud, for the reviews of V7 in April 2026.

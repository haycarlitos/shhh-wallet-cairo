/**
 * Suite of the current class (V8.7) on a real network, or on a local devnet forked from mainnet.
 *
 *   STATE=/path/outside/the/repo.json STARKNET_RPC=... \
 *   RELAYER_ADDRESS=0x... RELAYER_PK=0x... \
 *   npx tsx mainnet-suite.ts <now|48h|9d|report> --submit
 *
 *   now   deploy the wallets, use them, and start everything that waits
 *   48h   finish the upgrades, both in-place moves, the threshold and the guardian
 *   9d    finalize the recovery: 48h for the guardian and 7 days of its own
 *
 * What must be refused is simulated with a read: it costs nothing.
 * What must work is a real transaction, and the result is read back from the
 * chain. The first check that fails stops the run.
 *
 * STATE holds the keys of the test wallets. Keep it out of git.
 */

import { existsSync, readFileSync, writeFileSync, chmodSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import {
  Account, CairoBytes31, RpcProvider, ec, hash, type Call,
} from 'starknet';
import { p256 } from '@noble/curves/nist.js';
import { sha256 } from '@noble/hashes/sha2.js';
import * as ed from '@noble/ed25519';
import * as garaga from 'garaga';
import { Wallet, getBytes } from 'ethers';
import { computeSnip12Hash, snip12HashToHexAsciiBytes, type OutsideExecution } from './snip12-hash';

const env = (k: string): string => {
  const v = process.env[k];
  if (!v) throw new Error(`${k} is missing`);
  return v;
};
const STAGE = process.argv[2];
if (!process.argv.includes('--submit')) throw new Error('this sends transactions: add --submit');

const V8_7 = '0x079d20029c70e7d44e7a382528c4e8cf006b529631a0fa40140425860f7a8154';
/** Has its own upgrade function: it doesn't need the mover. */
const V8_6 = '0x048bf44a11a18aaa32f9d0ea54af1004215b35063d03964f4856dce7c0302606';
const MOVER = '0x050155310abb739b8197a6be3ca21f230a8e3a223cd0fe016afd9496c7b2af5f';
const V8_5 = '0x067828c8b82ac723b4adb141f9aa8975e296d8c11179d22bb8d7203b32abd96a';
const V8_4 = '0x075dfb396145926bffa6beb659897f46cc082a50b211d80871cff7f1038fa58a';
const VERIFIER: Record<string, string> = {
  STARK: '0x00d09209b2da9d49fc805ba26380ba4ce25aa641116c10eb178e1051a71dbf68',
  ED25519: '0x030a7dfc03e59cef6e41699e734abd2df53ce393a052221c02c6e07665949f74',
  EIP191_SECP256K1: '0x03a75997862059c36cb8e204fb3027eb6d1fdf933488d42c2db4528118d084e6',
  WEBAUTHN_P256: '0x074f6efd2af9025cd8cab41a4565bc73b6ef097214c31352838fcdbac0a44657',
};
const STRK = '0x04718f5a0fc34cc1af16a1cdee98ffb20c31f5cd61d6ab07201858f4287c938d';
const USDC = '0x033068f6539f8e6e6b131e6b2b814e6c34a5224bc66947c47dab9dfee93b35fb';
/** `.stark` names: an ERC-721 on mainnet that anyone can mint. */
const NAMES = '0x05dbdedc203e92749e2e746e2d40a768d966bd243df04a6b712e222bc040a9af';
const UDC = '0x041a78e741e5af2fec34b695679bc6891742439f7afb8484ecd7766661ad02bf';
const UNIT = 10n ** 15n; // 0.001 STRK

const hex = (x: bigint | number | string) => '0x' + BigInt(x).toString(16);
const text = (s: string) => CairoBytes31.fromText(s).toHexString();
const sel = (s: string) => hash.getSelectorFromName(s);
const u256 = (x: bigint) => [hex(x & ((1n << 128n) - 1n)), hex(x >> 128n)];
const halves = (b: Uint8Array) => {
  const x = BigInt('0x' + Buffer.from(b).toString('hex'));
  return u256(x);
};
const newKey = () => '0x' + Buffer.from(ec.starkCurve.utils.randomPrivateKey()).toString('hex');
const pub = (pk: string) => ec.starkCurve.getStarkKey(pk);

type W = { address: string; kind: string; pk: string };
type State = {
  w: Record<string, W>; keys: Record<string, string>; ops: Record<string, string>;
  done: Record<string, string>; pending?: Record<string, string>; fees: string; log: string[]; before: Record<string, string>;
};
const FILE = env('STATE');
const st: State = existsSync(FILE)
  ? JSON.parse(readFileSync(FILE, 'utf8'))
  : { w: {}, keys: {}, ops: {}, done: {}, before: {}, fees: '0', log: [] };
const save = () => { writeFileSync(FILE, JSON.stringify(st, null, 1)); chmodSync(FILE, 0o600); };

const provider = new RpcProvider({ nodeUrl: env('STARKNET_RPC') });
const relayer = new Account({
  provider, address: env('RELAYER_ADDRESS'), signer: env('RELAYER_PK'),
});
const CHAIN = await provider.getChainId();
if (BigInt(CHAIN) !== BigInt(text('SN_MAIN'))) throw new Error(`unexpected chain ${CHAIN}`);

/** The name of a check in the log, without the reason in parentheses. */
const nameOf = (line: string) => line.slice(5).replace(/ \([^()]*\)$/, '');
const passed = new Set(st.log.filter((l) => l.startsWith('ok')).map(nameOf));
const seen = new Set<string>();

/**
 * A check that passed in an earlier run is not asked again: later steps change
 * balances and end sessions, so it could no longer hold.
 */
function check(ok: boolean, what: string) {
  const line = `${ok ? 'ok  ' : 'FAIL'} ${STAGE} ${what}`;
  const name = nameOf(line);
  if (seen.has(name)) throw new Error(`two checks are called "${name}"`);
  seen.add(name);
  if (passed.has(name)) return;
  console.log(line);
  st.log.push(line);
  save();
  if (!ok) process.exit(1);
}
const now = async () => (await provider.getBlock('latest')).timestamp;
const call = (contractAddress: string, entrypoint: string, calldata: string[] = []) =>
  provider.callContract({ contractAddress, entrypoint, calldata }, 'latest');
const num = async (...a: Parameters<typeof call>) => BigInt((await call(...a))[0]);
const allowance = (token: string, owner: string, spender: string) =>
  num(token, 'allowance', [owner, spender]);

/**
 * Sends once. A step is done when its transaction succeeded. If the run stops
 * while it waits, the next run waits for the same transaction. If it reverted,
 * the next run sends it again.
 */
async function send(name: string, calls: Call[]): Promise<string> {
  if (st.done[name]) return st.done[name];
  st.pending ??= {};
  if (!st.pending[name]) {
    // Without `tip`, starknet.js copies the going rate: once it paid 13 times the fee.
    st.pending[name] = (await relayer.execute(calls, { tip: 0 })).transaction_hash;
    save();
  }
  const transaction_hash = st.pending[name];
  const r: any = await provider.waitForTransaction(transaction_hash, {
    retryInterval: 1000, successStates: ['ACCEPTED_ON_L2', 'ACCEPTED_ON_L1'],
  });
  const ok = r.execution_status === 'SUCCEEDED';
  st.fees = String(BigInt(st.fees) + BigInt(r.actual_fee?.amount ?? 0));
  delete st.pending[name];
  if (ok) st.done[name] = transaction_hash;
  save();
  console.log(`     ${name} ${transaction_hash} fee ${Number(BigInt(r.actual_fee.amount)) / 1e18}`);
  check(ok, `${name} succeeded`);
  return transaction_hash;
}

/** STRK of a wallet before a step. Kept, so a resumed run compares the same. */
async function before(step: string, address: string): Promise<bigint> {
  st.before[step] ??= String(await num(STRK, 'balance_of', [address]));
  save();
  return BigInt(st.before[step]);
}

/**
 * Must revert, and for this reason. Asked with `starknet_call`, straight to the
 * contract: some relayer accounts hide the reason of an inner failure.
 */
async function refused(what: string, [one]: [Call], reason: string) {
  if (passed.has(`${STAGE} refused: ${what}`)) return;
  let said = '';
  try { await provider.callContract(one, 'latest'); } catch (e: any) { said = String(e?.message ?? e); }
  const inHex = Buffer.from(reason).toString('hex');
  const ok = said.includes(reason) || said.toLowerCase().includes(inHex);
  if (!ok) console.log(said.slice(-700) || '     it did not revert');
  const exact = [...said.matchAll(/\('([^']+)'\)/g)].at(-1)?.[1]
    ?? [...said.matchAll(/0x([0-9a-f]{8,62})/gi)].map((m) => Buffer.from(m[1], 'hex').toString())
      .filter((t) => t.includes(reason)).at(-1) ?? reason;
  check(ok, `refused: ${what} (${exact})`);
}

// ---- signatures ----

async function payload(kind: string, pk: string, h: bigint): Promise<string[]> {
  if (kind === 'STARK') {
    const s = ec.starkCurve.sign(hex(h), pk);
    return [hex(s.r), hex(s.s)];
  }
  if (kind === 'EIP191_SECP256K1') {
    const b = getBytes(await new Wallet(pk).signMessage(getBytes('0x' + h.toString(16).padStart(64, '0'))));
    return [...halves(b.slice(0, 32)), ...halves(b.slice(32, 64)), b[64] === 28 ? '0x1' : '0x0'];
  }
  if (kind === 'ED25519') {
    await garaga.init();
    const le = (b: Uint8Array) => BigInt('0x' + Buffer.from(b).reverse().toString('hex'));
    const priv = getBytes(pk);
    const msg = snip12HashToHexAsciiBytes(h);
    const sig = await ed.signAsync(msg, priv);
    return garaga.eddsaCalldataBuilder(
      le(Uint8Array.from(sig.slice(0, 32))), le(Uint8Array.from(sig.slice(32, 64))),
      le(Uint8Array.from(await ed.getPublicKeyAsync(priv))), msg, false,
    ).map(hex);
  }
  const challenge = Buffer.from(h.toString(16).padStart(64, '0'), 'hex').toString('base64url');
  const client = `{"type":"webauthn.get","challenge":"${challenge}","origin":"https://smoke.shhh.test","crossOrigin":false}`;
  const auth = Buffer.concat([
    sha256(new TextEncoder().encode('smoke.shhh.test')), Uint8Array.from([5, 0, 0, 0, 1]),
  ]);
  const clientBytes = new TextEncoder().encode(client);
  const sig = p256.sign(sha256(Buffer.concat([auth, sha256(clientBytes)])), getBytes(pk), { prehash: false });
  const bytes = (b: Uint8Array) => {
    const full = Math.floor(b.length / 31);
    const word = (x: Uint8Array) => (x.length ? '0x' + Buffer.from(x).toString('hex') : '0x0');
    const out = [hex(full)];
    for (let i = 0; i < full; i++) out.push(word(b.slice(i * 31, i * 31 + 31)));
    return [...out, word(b.slice(full * 31)), hex(b.length - full * 31)];
  };
  return [
    ...bytes(auth), ...bytes(clientBytes), hex(client.indexOf(challenge)),
    ...halves(sig.slice(0, 32)), ...halves(sig.slice(32, 64)), '0x0',
  ];
}

async function pubkey(kind: string, pk: string): Promise<string[]> {
  if (kind === 'STARK') return [pub(pk)];
  if (kind === 'ED25519') {
    const b = Buffer.from(await ed.getPublicKeyAsync(getBytes(pk))).reverse();
    return halves(b);
  }
  const b = kind === 'WEBAUTHN_P256'
    ? p256.getPublicKey(getBytes(pk), false)
    : getBytes(new Wallet(pk).signingKey.publicKey);
  return [...halves(b.slice(1, 33)), ...halves(b.slice(33, 65))];
}

const envelope = async (id: number, kind: string, pk: string, h: bigint) =>
  [text('V2_SNIP12'), hex(id), text(kind), ...(await payload(kind, pk, h))];

type Signer = (h: bigint) => Promise<string[]>;
const owner = (w: W, id = 0): Signer => (h) => envelope(id, w.kind, w.pk, h);
const stark = (id: number, pk: string): Signer => (h) => envelope(id, 'STARK', pk, h);
const session = (pk: string, until: number): Signer => async (h) => {
  const s = ec.starkCurve.sign(hex(h), pk);
  return [pub(pk), hex(s.r), hex(s.s), hex(until)];
};
const both = (a: Signer, b: Signer): Signer => async (h) => {
  // Without the version tag that a single envelope carries.
  const [x, y] = [(await a(h)).slice(1), (await b(h)).slice(1)];
  return [text('V2_THRESHOLD'), '0x2', hex(x.length), ...x, hex(y.length), ...y];
};

/** `execute_from_outside_v2`, relayed by whoever sends it. */
async function outside(address: string, sign: Signer, calls: Call[], nonce?: string): Promise<Call> {
  const t = await now();
  const oe: OutsideExecution = {
    caller: text('ANY_CALLER'), nonce: nonce ?? hex('0x' + randomBytes(30).toString('hex')),
    execute_after: BigInt(t - 600), execute_before: BigInt(t + 3600), calls,
  };
  const sig = await sign(computeSnip12Hash(oe, address, CHAIN));
  const flat = calls.flatMap((c) => {
    const d = c.calldata as string[];
    return [c.contractAddress, sel(c.entrypoint), hex(d.length), ...d];
  });
  return {
    contractAddress: address, entrypoint: 'execute_from_outside_v2',
    calldata: [
      hex(oe.caller), hex(oe.nonce), hex(oe.execute_after), hex(oe.execute_before),
      hex(calls.length), ...flat, hex(sig.length), ...sig,
    ],
  };
}
const c = (contractAddress: string, entrypoint: string, ...calldata: string[]): Call =>
  ({ contractAddress, entrypoint, calldata });

/** Op ids proposed by `wallet` in a transaction, in order. */
async function proposed(tx: string, wallet: string): Promise<string[]> {
  const r: any = await provider.getTransactionReceipt(tx);
  return r.events
    .filter((e: any) => BigInt(e.from_address) === BigInt(wallet)
      && e.keys.some((k: string) => BigInt(k) === BigInt(sel('OpProposed'))))
    .map((e: any) => e.keys[e.keys.findIndex((k: string) => BigInt(k) === BigInt(sel('OpProposed'))) + 1]);
}
const signs = async (w: string, h: bigint, sig: string[]) =>
  num(w, 'is_valid_signature', [hex(h), hex(sig.length), ...sig]);
const VALID = BigInt(text('VALID'));
const H = 0x5bcd634ce46c7234bd7a4b0959c3c5edeed7f569dcfb7b33e23d7e2197a2a2fn;
const SPENDER = '0xbad';
const FOREVER = 4102444800; // 2100
const DAY = 86400;

/** Session limited to `cap` STRK units a day on `approve` and `transfer`. */
const addSession = (w: string, pk: string, cap: bigint, ...more: string[]): Call[] => [
  c(w, 'add_or_update_session_key', pub(pk), hex(FOREVER), hex(100), hex(2 + more.length),
    sel('approve'), sel('transfer'), ...more.map(sel)),
  c(w, 'set_spending_policy', pub(pk), STRK, ...u256(cap), ...u256(cap), hex(DAY)),
];

const { w, keys, ops } = st;

/** Arguments of an owner, as propose and execute take them. */
const plain = (pk: string, label = 'second') =>
  [text('STARK'), '0x1', pub(pk), text('OWNER'), '0x1', text(label)];
const MOVE = [text('MOVE_V8_7'), '0x1', V8_7, text('RECOVERY_ONLY'), '0x1', text('move')];
const members = async (): Promise<string[][]> => [
  [text('WEBAUTHN_P256'), '0x4', ...(await pubkey('WEBAUTHN_P256', keys.mpasskey)), text('OWNER'), '0x1', text('passkey')],
  [text('EIP191_SECP256K1'), '0x4', ...(await pubkey('EIP191_SECP256K1', keys.mmetamask)), text('OWNER'), '0x1', text('metamask')],
  [text('STARK'), '0x1', pub(keys.mguardian), text('GUARDIAN'), '0x1', text('guardian')],
];

async function stageNow() {
  const plan: Array<[string, string, string]> = [
    ['daily', V8_7, 'STARK'], ['recovery', V8_7, 'STARK'], ['phantom', V8_7, 'ED25519'],
    ['metamask', V8_7, 'EIP191_SECP256K1'], ['passkey', V8_7, 'WEBAUTHN_P256'],
    ['old85', V8_5, 'STARK'], ['old84', V8_4, 'STARK'],
    ['multi', V8_7, 'STARK'], ['old84multi', V8_4, 'STARK'], ['old86', V8_6, 'STARK'],
  ];
  const calls: Call[] = [];
  for (const [name, cls, kind] of plan) {
    const pk = w[name]?.pk ?? newKey();
    const ctor = [text(kind), VERIFIER[kind]];
    const key = await pubkey(kind, pk);
    ctor.push(hex(key.length), ...key, text('suite'));
    const salt = hex(BigInt(hash.computePoseidonHashOnElements(key)));
    const address = hash.calculateContractAddressFromHash(salt, cls, ctor, 0);
    w[name] = { address, kind, pk };
    calls.push(c(UDC, 'deployContract', cls, salt, '0x0', hex(ctor.length), ...ctor));
    calls.push(c(STRK, 'transfer', address, ...u256(10n * UNIT)));
  }
  for (const k of ['s1', 's2', 'second', 'guardian', 'rescued', 'old85s', 'old84s', 'old85g', 'old84g',
    'mpasskey', 'mmetamask', 'mguardian', 'msession', 'old84second', 'nfts', 'old86s']) {
    keys[k] ??= newKey();
  }
  save();
  await send('deploy', calls);
  for (const [name, cls] of plan) {
    check(BigInt(await provider.getClassHashAt(w[name].address)) === BigInt(cls), `${name} has its class`);
  }
  const zero = [text('EIP191_SECP256K1'), VERIFIER.EIP191_SECP256K1, '0x4', '0x0', '0x0', '0x0', '0x0', '0x0'];
  await refused('a wallet with a key of zeros',
    [c(UDC, 'deployContract', V8_7, '0x1', '0x0', hex(zero.length), ...zero)], 'M1: key is zero');

  // Every kind of owner moves money and signs for the wallet.
  const pay = c(STRK, 'transfer', relayer.address, ...u256(UNIT));
  const kinds = ['phantom', 'metamask', 'passkey'];
  await send('each kind of owner pays', await Promise.all(
    kinds.map((k) => outside(w[k].address, owner(w[k]), [pay]))));
  for (const k of kinds) {
    check(await num(STRK, 'balance_of', [w[k].address]) === 9n * UNIT, `${k} paid`);
  }
  for (const k of ['daily', ...kinds]) {
    const sig = await owner(w[k])(H);
    check(await signs(w[k].address, H, sig) === VALID, `${k} signs for the wallet`);
    check(await signs(w[k].address, H + 1n, sig).catch(() => 0n) !== VALID, `${k} not for another hash`);
  }

  // Sessions.
  const A = w.daily.address;
  const own = owner(w.daily);
  const s1 = session(keys.s1, FOREVER);
  await send('session with a limit', [await outside(A, own, addSession(A, keys.s1, 5n * UNIT))]);
  const approve = (n: bigint, token = STRK) => c(token, 'approve', SPENDER, ...u256(n));
  const nonce = keys.nonce ??= hex('0x' + randomBytes(30).toString('hex'));
  save();
  await send('session approves', [await outside(A, s1, [approve(2n * UNIT)], nonce)]);
  check(await allowance(STRK, A, SPENDER) === 0n, 'the allowance of the session is 0 afterwards');
  await send('session pays', [await outside(A, s1, [c(STRK, 'transfer', relayer.address, ...u256(UNIT))])]);
  check(await num(STRK, 'balance_of', [A]) === 9n * UNIT, 'the session paid');
  await refused('the same execution again', [await outside(A, s1, [approve(2n * UNIT)], nonce)], 'SRC9: duplicate nonce');
  await refused('more than the limit', [await outside(A, s1, [approve(3n * UNIT)])], 'Spending: exceeds');
  await refused('a token without a limit', [await outside(A, s1, [approve(1n, USDC)])], 'Spending: ');
  await refused('a function out of the list', [await outside(A, s1,
    [c(STRK, 'increase_allowance', SPENDER, ...u256(1n))])], 'SESSION: call not allowed');
  const sig = await s1(H);
  check(await signs(A, H, sig).catch(() => 0n) !== VALID, 'a session does not sign for the wallet');
  const pk = pub(w.daily.pk);
  check(await signs(A, 0n, [text('V2_SNIP12'), '0x0', text('STARK'), pk, pk]) === 0n, 'nobody signs the hash 0');
  await send('owner revokes the session', [await outside(A, own, [c(A, 'revoke_session_key', pub(keys.s1))])]);
  await refused('a revoked session', [await outside(A, s1, [approve(1n)])], 'SESSION: ');

  // A session without limits, allowed to approve, on an NFT the wallet owns.
  keys.name ??= String(BigInt('0x' + randomBytes(5).toString('hex')) + 1n);
  save();
  const operators = ['set_approval_for_all', 'setApprovalForAll', 'set_operator', 'setOperator'];
  await send('owner mints an NFT and adds a session', [await outside(A, own, [
    c(NAMES, 'mint', hex(keys.name)),
    c(A, 'add_or_update_session_key', pub(keys.nfts), hex(FOREVER), hex(100), '0x5',
      ...['approve', ...operators].map(sel)),
  ])]);
  const nfts = session(keys.nfts, FOREVER);
  const give = c(NAMES, 'approve', SPENDER, ...u256(BigInt(keys.name)));
  await refused('a session approving an NFT', [await outside(A, nfts, [give])], 'Spending: allowance unreadable');
  for (const f of operators) {
    await refused(`a session calling ${f}`, [await outside(A, nfts, [c(NAMES, f, SPENDER, '0x1')])],
      'Spending: operator refused');
  }
  await send('owner approves the NFT', [await outside(A, own, [give])]);
  check(await num(NAMES, 'get_approved', u256(BigInt(keys.name))) === BigInt(SPENDER), 'the owner can approve an NFT');

  // What waits. A second session stays open to see it end with the upgrade.
  const up = c(A, 'propose_upgrade', '0x0', V8_7, '0x0');
  await refused('a stranger proposing an upgrade', [up], 'SHHH: caller != self');
  let tx = await send('daily: propose', [await outside(A, own, [
    ...addSession(A, keys.s2, 5n * UNIT, 'propose_upgrade'),
    c(A, 'propose_add_owner', '0x0', text('STARK'), '0x1', pub(keys.second), text('OWNER'), '0x1', text('second')),
    c(A, 'propose_set_threshold', '0x0', '0x2'),
    up,
  ])]);
  [ops.second, ops.threshold, ops.upgrade] = await proposed(tx, A);
  await refused('a session calling the wallet, even with the function in its list',
    [await outside(A, session(keys.s2, FOREVER), [c(A, 'propose_upgrade', '0x0', V8_5, '0x0')])],
    'SESSION: V8-blocked selector');
  await refused('upgrading before 48 hours', [c(A, 'execute_upgrade', ops.upgrade, V8_7, '0x0')], 'OP: ');

  // A V8.6 wallet moves with its own upgrade function.
  const V = w.old86.address;
  tx = await send('old86: propose the upgrade', [await outside(V, owner(w.old86), [
    ...addSession(V, keys.old86s, 5n * UNIT), c(V, 'propose_upgrade', '0x0', V8_7, '0x0'),
  ])]);
  [ops.old86] = await proposed(tx, V);
  await refused('old86 moving before 48 hours', [c(V, 'execute_upgrade', ops.old86, V8_7, '0x0')], 'OP: ');

  const R = w.recovery.address;
  tx = await send('recovery: propose a guardian', [await outside(R, owner(w.recovery), [
    c(R, 'propose_add_owner', '0x0', text('STARK'), '0x1', pub(keys.guardian), text('GUARDIAN'), '0x1', text('guardian')),
  ])]);
  [ops.guardian] = await proposed(tx, R);

  // Two signatures out of three owners of different kinds, plus a guardian.
  const M = w.multi.address;
  tx = await send('multisig: propose', [await outside(M, owner(w.multi), [
    c(M, 'propose_add_verifier_class', '0x0', text('WEBAUTHN_P256'), VERIFIER.WEBAUTHN_P256),
    c(M, 'propose_add_verifier_class', '0x0', text('EIP191_SECP256K1'), VERIFIER.EIP191_SECP256K1),
    ...(await members()).map((m) => c(M, 'propose_add_owner', '0x0', ...m)),
    c(M, 'propose_set_threshold', '0x0', '0x2'),
  ])]);
  [ops.mv1, ops.mv2, ops.m1, ops.m2, ops.m3, ops.mt] = await proposed(tx, M);

  // A V8.4 wallet with two signatures, the case V8.5 fixed, that moves to this class.
  const Q = w.old84multi.address;
  tx = await send('old multisig: propose', [await outside(Q, owner(w.old84multi), [
    c(Q, 'propose_add_owner', '0x0', ...plain(keys.old84second)),
    c(Q, 'propose_set_threshold', '0x0', '0x2'),
    c(Q, 'propose_add_verifier_class', '0x0', text('MOVE_V8_7'), MOVER),
    c(Q, 'propose_add_owner', '0x0', ...MOVE),
  ])]);
  [ops.q1, ops.qt, ops.qv, ops.qm] = await proposed(tx, Q);

  // Wallets of the older classes, with everything the move has to end.
  for (const o of ['old85', 'old84']) {
    const a = w[o].address;
    keys[`${o}nonce`] ??= hex('0x' + randomBytes(30).toString('hex'));
    save();
    tx = await send(`${o}: propose the move`, [await outside(a, owner(w[o]), [
      ...addSession(a, keys[`${o}s`], 5n * UNIT),
      c(a, 'propose_add_owner', '0x0', text('STARK'), '0x1', pub(keys[`${o}g`]), text('GUARDIAN'), '0x1', text('guardian')),
      c(a, 'propose_add_verifier_class', '0x0', text('MOVE_V8_7'), MOVER),
      c(a, 'propose_add_owner', '0x0', text('MOVE_V8_7'), '0x1', V8_7, text('RECOVERY_ONLY'), '0x1', text('move')),
      c(a, 'propose_set_threshold', '0x0', '0x1'),
    ], keys[`${o}nonce`])]);
    [ops[`${o}g`], ops[`${o}v`], ops[`${o}m`], ops[`${o}t`]] = await proposed(tx, a);
    await send(`${o}: session approves`, [await outside(a, session(keys[`${o}s`], FOREVER), [approve(2n * UNIT)])]);
    check(await allowance(STRK, a, SPENDER) === 2n * UNIT, `${o} leaves the allowance open, as reported`);
    await refused(`${o} moving before 48 hours`,
      [c(a, 'execute_add_verifier_class', ops[`${o}v`], text('MOVE_V8_7'), MOVER)], 'OP: ');
  }
  save();
}

async function multisig(pay: Call) {
  const M = w.multi.address;
  const [m1, m2, m3] = await members();
  await send('multisig: three owners, a guardian and two signatures', [
    c(M, 'execute_add_verifier_class', ops.mv1, text('WEBAUTHN_P256'), VERIFIER.WEBAUTHN_P256),
    c(M, 'execute_add_verifier_class', ops.mv2, text('EIP191_SECP256K1'), VERIFIER.EIP191_SECP256K1),
    c(M, 'execute_add_owner', ops.m1, ...m1), c(M, 'execute_add_owner', ops.m2, ...m2),
    c(M, 'execute_add_owner', ops.m3, ...m3), c(M, 'execute_set_threshold', ops.mt, '0x2'),
  ]);
  const by = (id: number, kind: string, pk: string): Signer => (h) => envelope(id, kind, pk, h);
  const S = owner(w.multi);
  const P = by(1, 'WEBAUTHN_P256', keys.mpasskey);
  const E = by(2, 'EIP191_SECP256K1', keys.mmetamask);
  const G = stark(3, keys.mguardian);
  for (const [who, one] of [['Starknet', S], ['passkey', P], ['MetaMask', E]] as const) {
    await refused(`multisig: ${who} alone`, [await outside(M, one, [pay])], 'SHHH: below threshold');
    check(await signs(M, H, await one(H)).catch(() => 0n) !== VALID, `multisig: ${who} alone does not sign for the wallet`);
  }
  await refused('multisig: one owner lowering the threshold',
    [await outside(M, S, [c(M, 'propose_set_threshold', '0x0', '0x1')])], 'SHHH: below threshold');
  await refused('multisig: the same owner twice', [await outside(M, both(S, S), [pay])], 'THRESH: duplicate owner_id');
  await refused('multisig: an owner and the guardian', [await outside(M, both(S, G), [pay])], 'THRESH: ');
  await refused('multisig: an owner and a key that is not one',
    [await outside(M, both(S, by(2, 'EIP191_SECP256K1', keys.mpasskey)), [pay])], 'THRESH: ');
  const pairs: Array<[string, Signer]> = [
    ['Starknet and passkey', both(S, P)], ['passkey and MetaMask', both(P, E)], ['Starknet and MetaMask', both(S, E)],
  ];
  for (const [who, two] of pairs) {
    const bal = await before(`multisig: ${who} pay`, M);
    await send(`multisig: ${who} pay`, [await outside(M, two, [pay])]);
    check(await num(STRK, 'balance_of', [M]) === bal - UNIT, `multisig: ${who} paid`);
    check(await signs(M, H, await two(H)) === VALID, `multisig: ${who} sign for the wallet`);
  }
  await send('multisig: two owners add a session', [
    await outside(M, both(S, E), addSession(M, keys.msession, 5n * UNIT))]);
  const spend = c(STRK, 'approve', SPENDER, ...u256(UNIT));
  await send('multisig: the session approves', [await outside(M, session(keys.msession, FOREVER), [spend])]);
  check(await allowance(STRK, M, SPENDER) === 0n, 'multisig: the allowance is 0 afterwards');
  // The owners' veto over a recovery stays with any single owner.
  await send('multisig: the guardian starts a recovery', [await outside(M, G, [
    c(M, 'initiate_recovery', '0x3', ...plain(keys.rescued, 'rescued'))])]);
  await send('multisig: one owner cancels it', [await outside(M, S, [c(M, 'cancel_recovery', '0x0')])]);
  check(BigInt((await call(M, 'get_pending_recovery'))[3]) === 0n, 'multisig: no recovery is left'); // is_active
}

async function oldMultisig(pay: Call) {
  const Q = w.old84multi.address;
  await send('old multisig: second owner and two signatures', [
    c(Q, 'execute_add_owner', ops.q1, ...plain(keys.old84second)),
    c(Q, 'execute_set_threshold', ops.qt, '0x2'),
  ]);
  const [one, two] = [owner(w.old84multi), stark(1, keys.old84second)];
  if (!st.done['old multisig: move']) {
    const passes = await provider.callContract(await outside(Q, one, [pay]), 'latest').then(() => true, () => false);
    check(passes, 'old multisig: on V8.4 one owner alone gets through, the bug V8.5 fixed');
  }
  const bal = await before('old multisig: move', Q);
  await send('old multisig: move', [
    c(Q, 'execute_add_verifier_class', ops.qv, text('MOVE_V8_7'), MOVER),
    c(Q, 'execute_add_owner', ops.qm, ...MOVE),
  ]);
  check(BigInt(await provider.getClassHashAt(Q)) === BigInt(V8_7), 'old multisig: is V8.7 at the same address');
  await refused('old multisig: one owner alone after the move', [await outside(Q, one, [pay])], 'SHHH: below threshold');
  await send('old multisig: two owners pay', [await outside(Q, both(one, two), [pay])]);
  check(await num(STRK, 'balance_of', [Q]) === bal - UNIT, 'old multisig: two owners paid');
}

async function stage48h() {
  const A = w.daily.address;
  await send('daily: second owner, threshold, upgrade', [
    c(A, 'execute_add_owner', ops.second, text('STARK'), '0x1', pub(keys.second), text('OWNER'), '0x1', text('second')),
    c(A, 'execute_set_threshold', ops.threshold, '0x2'),
    c(A, 'execute_upgrade', ops.upgrade, V8_7, '0x0'),
  ]);
  const pay = c(STRK, 'transfer', relayer.address, ...u256(UNIT));
  const [one, two] = [owner(w.daily), stark(1, keys.second)];
  await refused('the session from before the upgrade', [await outside(A, session(keys.s2, FOREVER), [pay])], 'SESSION: ');
  await refused('one owner of two', [await outside(A, one, [pay])], 'SHHH: below threshold');
  const bal = await before('daily: two owners pay', A);
  await send('daily: two owners pay', [await outside(A, both(one, two), [pay])]);
  check(await num(STRK, 'balance_of', [A]) === bal - UNIT, 'two owners paid');
  check(await signs(A, H, await both(one, two)(H)) === VALID, 'two owners sign for the wallet');
  check(await signs(A, H, await one(H)).catch(() => 0n) !== VALID, 'one of two does not');

  for (const o of ['old85', 'old84']) {
    const a = w[o].address;
    const bal = await before(`${o}: move`, a);
    await send(`${o}: move`, [
      c(a, 'execute_add_owner', ops[`${o}g`], text('STARK'), '0x1', pub(keys[`${o}g`]), text('GUARDIAN'), '0x1', text('guardian')),
      c(a, 'execute_add_verifier_class', ops[`${o}v`], text('MOVE_V8_7'), MOVER),
      c(a, 'execute_add_owner', ops[`${o}m`], text('MOVE_V8_7'), '0x1', V8_7, text('RECOVERY_ONLY'), '0x1', text('move')),
    ]);
    check(BigInt(await provider.getClassHashAt(a)) === BigInt(V8_7), `${o} is V8.7 at the same address`);
    if (!st.done[`${o}: owner pays and closes the allowance`]) {
      check(await num(STRK, 'balance_of', [a]) === bal, `${o} keeps its balance`);
    }
    check(await num(a, 'get_verifier_class', [text('MOVE_V8_7')]) === 0n, `${o} no longer has the mover`);
    await refused(`${o} old session`, [await outside(a, session(keys[`${o}s`], FOREVER), [pay])], 'SESSION: ');
    await refused(`${o} old proposal`, [c(a, 'execute_set_threshold', ops[`${o}t`], '0x1')], 'OP: voided by owner change');
    await refused(`${o} used nonce`, [await outside(a, owner(w[o]), [pay], keys[`${o}nonce`])], 'SRC9: duplicate nonce');
    await refused(`${o} guardian paying`, [await outside(a, stark(1, keys[`${o}g`]), [pay])], 'SHHH: ');
    await send(`${o}: owner pays and closes the allowance`, [await outside(a, owner(w[o]), [
      pay, c(STRK, 'approve', SPENDER, '0x0', '0x0'),
    ])]);
    check(await num(STRK, 'balance_of', [a]) === bal - UNIT, `${o} pays after the move`);
    check(await allowance(STRK, a, SPENDER) === 0n, `${o} closes the old allowance`);
    check(await signs(a, H, await owner(w[o])(H)) === VALID, `${o} signs for the wallet`);
  }

  const V = w.old86.address;
  const had = await before('old86: owner pays', V);
  await send('old86: upgrade', [c(V, 'execute_upgrade', ops.old86, V8_7, '0x0')]);
  check(BigInt(await provider.getClassHashAt(V)) === BigInt(V8_7), 'old86 is V8.7 at the same address');
  await refused('old86 old session', [await outside(V, session(keys.old86s, FOREVER), [pay])], 'SESSION: ');
  await send('old86: owner pays', [await outside(V, owner(w.old86), [pay])]);
  check(await num(STRK, 'balance_of', [V]) === had - UNIT, 'old86 pays after the upgrade');

  await multisig(pay);
  await oldMultisig(pay);

  const R = w.recovery.address;
  await send('recovery: guardian added', [
    c(R, 'execute_add_owner', ops.guardian, text('STARK'), '0x1', pub(keys.guardian), text('GUARDIAN'), '0x1', text('guardian')),
  ]);
  await send('recovery: guardian starts it', [await outside(R, stark(1, keys.guardian), [
    c(R, 'initiate_recovery', '0x1', text('STARK'), '0x1', pub(keys.rescued), text('OWNER'), '0x1', text('rescued')),
  ])]);
  await refused('finalizing the recovery at once', [finalize(R)], 'RECOVERY: ');
}
const finalize = (R: string) =>
  c(R, 'finalize_recovery', text('STARK'), '0x1', pub(keys.rescued), text('OWNER'), '0x1', text('rescued'));

async function stage9d() {
  const R = w.recovery.address;
  await send('recovery: finalize', [finalize(R)]);
  const bal = await before('recovery: the new key pays', R);
  await send('recovery: the new key pays', [await outside(R, stark(2, keys.rescued),
    [c(STRK, 'transfer', relayer.address, ...u256(UNIT))])]);
  check(await num(STRK, 'balance_of', [R]) === bal - UNIT, 'the recovered wallet paid');
}

const stages: Record<string, () => Promise<void>> = {
  now: stageNow, '48h': stage48h, '9d': stage9d, report: async () => {},
};
if (!stages[STAGE]) throw new Error('stage: now, 48h, 9d or report');
await stages[STAGE]().catch((e: any) => {
  const said = String(e?.message ?? e);
  check(false, `stopped by an error: ${said.match(/\('[^']+'\)/)?.[0] ?? said.slice(0, 300)}`);
});
// The last result of each check counts.
const last = new Map(st.log.map((l) => [nameOf(l), l.startsWith('ok')]));
const failed = [...last.values()].filter((ok) => !ok).length;
console.log(`${last.size} checks, ${failed} failed, ${Number(BigInt(st.fees)) / 1e18} STRK in fees`);

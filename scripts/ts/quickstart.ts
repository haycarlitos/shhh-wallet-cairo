/**
 * Create a V8.5 wallet, then move funds with a signature from its owner.
 * Another account sends both transactions and pays the gas, as a paymaster would.
 *
 *   STARKNET_RPC=... FUNDER_ADDRESS=0x... FUNDER_PK=0x... npx tsx quickstart.ts
 *
 * It sends real transactions on the network of STARKNET_RPC. The owner key is
 * new on every run and is not saved: use it to learn, not to hold funds.
 */
import { Account, CairoBytes31, RpcProvider, ec, hash } from 'starknet';
import { computeAddressSalt, computeShhhAddress } from './compute-wallet-address';
import { computeSnip12Hash, type OutsideExecution } from './snip12-hash';

const ACCOUNT_CLASS = '0x067828c8b82ac723b4adb141f9aa8975e296d8c11179d22bb8d7203b32abd96a'; // V8.5
const STARK_VERIFIER = '0x00d09209b2da9d49fc805ba26380ba4ce25aa641116c10eb178e1051a71dbf68';
const UDC = '0x041a78e741e5af2fec34b695679bc6891742439f7afb8484ecd7766661ad02bf';
const STRK = '0x04718f5a0fc34cc1af16a1cdee98ffb20c31f5cd61d6ab07201858f4287c938d';
const AMOUNT = 10n ** 15n; // 0.001 STRK

const env = (k: string) => process.env[k] ?? (() => { throw new Error(`${k} is missing`); })();
const text = (s: string) => CairoBytes31.fromText(s).toHexString();
const hex = (x: bigint | number) => '0x' + x.toString(16);

const provider = new RpcProvider({ nodeUrl: env('STARKNET_RPC') });
const funder = new Account({ provider, address: env('FUNDER_ADDRESS'), signer: env('FUNDER_PK') });
const send = async (calls: Parameters<typeof funder.execute>[0]) => {
  const { transaction_hash } = await funder.execute(calls, { tip: 0 });
  const receipt = await provider.waitForTransaction(transaction_hash);
  if (!receipt.isSuccess()) throw new Error(`${transaction_hash} failed`);
  return transaction_hash;
};

// 1. The owner's key decides the address, so it is known before deploying.
const ownerKey = hex(BigInt('0x' + Buffer.from(ec.starkCurve.utils.randomPrivateKey()).toString('hex')));
const pubkey = [BigInt(ec.starkCurve.getStarkKey(ownerKey))];
const wallet = hex(computeShhhAddress({
  classHash: BigInt(ACCOUNT_CLASS), primaryKind: 'STARK', pubkey, verifierClassHash: BigInt(STARK_VERIFIER),
}));

// 2. Deploy it, and put in the STRK it will send.
const constructor = [text('STARK'), STARK_VERIFIER, '1', hex(pubkey[0]), text('primary')];
const deployed = await send([
  {
    contractAddress: UDC, entrypoint: 'deployContract',
    calldata: [ACCOUNT_CLASS, hex(computeAddressSalt('STARK', pubkey)), '0', String(constructor.length), ...constructor],
  },
  { contractAddress: STRK, entrypoint: 'transfer', calldata: [wallet, hex(AMOUNT), '0'] },
]);
console.log('wallet  ', wallet, '\ndeployed', deployed);

// 3. The owner signs what the wallet will do. Nothing is sent yet.
const { timestamp } = await provider.getBlock('latest');
const order: OutsideExecution = {
  caller: BigInt(text('ANY_CALLER')),
  nonce: BigInt(ec.starkCurve.getStarkKey(ec.starkCurve.utils.randomPrivateKey())),
  execute_after: BigInt(timestamp - 60),
  execute_before: BigInt(timestamp + 1800),
  calls: [{ contractAddress: STRK, entrypoint: 'transfer', calldata: [funder.address, hex(AMOUNT), '0x0'] }],
};
const digest = computeSnip12Hash(order, wallet, await provider.getChainId());
const { r, s } = ec.starkCurve.sign(hex(digest), ownerKey);
const signature = [text('V2_SNIP12'), '0', text('STARK'), hex(r), hex(s)]; // owner 0

// 4. Anyone can deliver it.
const moved = await send({
  contractAddress: wallet, entrypoint: 'execute_from_outside_v2',
  calldata: [
    order.caller, order.nonce, order.execute_after, order.execute_before,
    1, STRK, hash.getSelectorFromName('transfer'), 3, funder.address, AMOUNT, 0, // one call, three values
    signature.length, ...signature,
  ].map((x) => hex(BigInt(x))),
});
const [left] = await provider.callContract({ contractAddress: STRK, entrypoint: 'balance_of', calldata: [wallet] });
console.log('moved   ', moved, '\nleft    ', BigInt(left).toString());

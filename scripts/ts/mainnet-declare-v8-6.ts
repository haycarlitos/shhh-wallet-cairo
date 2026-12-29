/**
 * Declares ShhhAccount V8.6 and InPlaceMover, in that order.
 *
 *   STARKNET_RPC=... RELAYER_ADDRESS=0x... RELAYER_PK=0x... MAX_STRK=50 \
 *   npx tsx mainnet-declare-v8-6.ts [--submit]
 *
 * Run `scarb build` first. Without --submit it only checks the hashes and
 * prints the estimate. It stops if a hash isn't the published one or if the
 * most the fee could reach goes over MAX_STRK.
 */
import { readFileSync } from 'node:fs';
import { Account, RpcProvider, hash, json } from 'starknet';

const CLASSES: Array<[string, string]> = [
  ['ShhhAccount', '0x048bf44a11a18aaa32f9d0ea54af1004215b35063d03964f4856dce7c0302606'],
  ['InPlaceMover', '0x0534f7aaa3c979aedbe611cb9e37d4c745bcd6cd110035e3ba44ea187b61b3af'],
];
const SUBMIT = process.argv.includes('--submit');
const dir = process.env.TARGET ?? new URL('../../target/dev/', import.meta.url).pathname;
const provider = new RpcProvider({ nodeUrl: process.env.STARKNET_RPC! });
const account = new Account({
  provider, address: process.env.RELAYER_ADDRESS!, signer: process.env.RELAYER_PK!,
});
let left = BigInt(Math.round(Number(process.env.MAX_STRK ?? '50') * 1e6)) * 10n ** 12n;

for (const [name, expected] of CLASSES) {
  const read = (ext: string) =>
    json.parse(readFileSync(`${dir}/shhh_wallet_${name}.${ext}.json`, 'utf8'));
  const [contract, casm] = [read('contract_class'), read('compiled_contract_class')];
  const got = hash.computeContractClassHash(contract);
  if (BigInt(got) !== BigInt(expected)) throw new Error(`${name}: built ${got}, expected ${expected}`);
  const there = await provider.getClass(expected).then(() => true, () => false);
  if (there) { console.log(`${name} is already declared`); continue; }
  // starknet.js returns limits, not a price: 50% over the amount and over the
  // price. Taken off here: 3% over the amount and 15% over today's price.
  const fee: any = await account.estimateDeclareFee({ contract, casm });
  const { l2_gas, l1_data_gas } = fee.resourceBounds;
  const amount = (BigInt(l2_gas.max_amount) * 2n) / 3n;
  const block: any = await provider.getBlockWithTxHashes('latest');
  const price = BigInt(block.l2_gas_price.price_in_fri);
  const est = amount * price;
  const bounds: any = {
    l1_gas: { max_amount: 0n, max_price_per_unit: BigInt(fee.resourceBounds.l1_gas.max_price_per_unit) },
    l1_data_gas: {
      max_amount: BigInt(l1_data_gas.max_amount), max_price_per_unit: BigInt(l1_data_gas.max_price_per_unit),
    },
    l2_gas: { max_amount: (amount * 103n) / 100n, max_price_per_unit: (price * 115n) / 100n },
  };
  let top = 0n;
  for (const x of Object.values<any>(bounds)) top += BigInt(x.max_amount * x.max_price_per_unit);
  console.log(`${name} ${expected}\n  estimate ${Number(est) / 1e18} STRK, at most ${Number(top) / 1e18}`);
  if (top > left) throw new Error(`over the limit: ${Number(left) / 1e18} STRK left`);
  if (!SUBMIT) continue;
  const { transaction_hash } = await account.declare({ contract, casm }, { resourceBounds: bounds, tip: 0 });
  console.log(`  tx ${transaction_hash}`);
  const r: any = await provider.waitForTransaction(transaction_hash, { retryInterval: 1000 });
  if (r.execution_status !== 'SUCCEEDED') throw new Error(`reverted: ${r.revert_reason}`);
  console.log(`  declared, fee ${Number(BigInt(r.actual_fee.amount)) / 1e18} STRK`);
  left -= BigInt(r.actual_fee.amount);
}

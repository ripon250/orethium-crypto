// Exercise real Node-generated signatures through the RustCrypto verifier.
// No key files, network connection or account balances are required.
import {execFileSync} from 'node:child_process';
import {generateKeyPairSync, randomBytes, sign} from 'node:crypto';
import {resolve} from 'node:path';
import assert from 'node:assert/strict';
import {
  addressFromPublicKey, applyBlock, createDevGenesis, generateFastWallet, generateWallet,
  makeTx, signingBytes, signTx, validAddress,
} from '../ledger/index.mjs';

if (!process.argv[2]) throw Error('Pass the compiled wallet_verify example executable');
const check = txs => JSON.parse(execFileSync(resolve(process.argv[2]),[],{
  input:JSON.stringify(txs), windowsHide:true, encoding:'utf8', timeout:30_000,
}));
const ml = generateKeyPairSync('ml-dsa-65');
const slh = generateKeyPairSync('slh-dsa-sha2-128s');
const fast = generateKeyPairSync('slh-dsa-sha2-192f');
const legacy = generateWallet();
const action = {type:'transfer',to:generateWallet().address,amount:1234567,
  network:randomBytes(32).toString('hex'),memo:'Local compatibility check'};
const cases = [signTx(legacy,1,action)];
const expected = [legacy.address];
for (const [version,keys] of /** @type {const} */ ([[1,[ml]],[2,[slh]],[3,[ml,slh]],[4,[ml,fast]]])) {
  const prefix = Buffer.from([version]);
  const publicKey = Buffer.concat([prefix,...keys.map(k=>k.publicKey.export({format:'raw-public'}))]).toString('base64');
  const sender = addressFromPublicKey(publicKey);
  const bytes = signingBytes(sender,1,action,publicKey);
  const sig = Buffer.concat([prefix,...keys.map(k=>sign(null,bytes,k.privateKey))]);
  if(version===4){
    assert.equal(Buffer.from(publicKey,'base64').length,2001);
    assert.equal(sig.length,38974);
  }
  const tx = makeTx(sender,1,action,publicKey,sig.toString('base64'));
  cases.push(tx);
  expected.push(sender);
  assert(validAddress(sender));
  for (const index of new Set([0,1,sig.length-1])) {
    const altered = Buffer.from(sig);
    altered[index] ^= 1;
    cases.push({...tx,signature:altered.toString('base64')});
    expected.push(null);
  }
  cases.push({...tx,signature:sig.subarray(0,-1).toString('base64')});
  expected.push(null);
  if(version>=3){
    const retagged=Buffer.from(sig);
    retagged[0]=version===3?4:3;
    cases.push({...tx,signature:retagged.toString('base64')});
    expected.push(null);
  }
}
assert.deepEqual(check(cases),expected);
console.log('PASS • DER, ML, SLH, hybrid 128s and hybrid 192f verified. Prefix, component and length changes rejected.');

const wallet = generateFastWallet();
const state = createDevGenesis(wallet.address);
const transfers = ['Café • π', '🎁'.repeat(60), '🎁'.repeat(61), 'a\u200bb', 'a\u2028b', 'a\u2029b']
  .map(memo => signTx(wallet, 1, {...action, network:state.network, memo}));
const accepted = transfers.map(tx => {
  try { applyBlock(state, [tx], 1, 1); return tx.from; }
  catch { return null; }
});
assert.deepEqual(accepted,[wallet.address,wallet.address,null,null,null,null]);
assert.deepEqual(check(transfers),accepted);
console.log('PASS • Rust and Node agree on hybrid memo lengths, formatting marks and line separators.');

import type * as Records from '../records.mjs';
import { HybridVerifier, signatureSize, generateBundle, envelopeSigner } from './envelope.mjs';
import {
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  sign,
  verify,
} from 'node:crypto';
import { promisify } from 'node:util';

import type { KeyObject } from 'node:crypto';

type Wallet = { address:string, publicKey:string, privateKey:string };
type Action = Records.Action;
type Tx = {chainId:string,from:string,nonce:number,action:Action,publicKey:string,id?:string,signature?:string};
type SigningRequest = {wallet:Wallet,nonce:number,action:Action};
type VerifiedKey = {key:HybridVerifier | KeyObject,address:string};

export const CHAIN_ID = 'orethium-local-1';
const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const SCHEME = 'ml-dsa-65';
const FIELDS = ['chainId', 'from', 'nonce', 'action', 'publicKey', 'id', 'signature'];
const signNative = promisify(sign);
const verifyNative = promisify(verify);

// Only public, successfully decoded data is reusable. Key on the complete
// immutable string, including exact case and padding. Never cache verification
// results or account authority, which must be checked for every transaction.
const addresses = new Set<string>();
const publicKeys = new Map<string,VerifiedKey>();

function digest(domain:string, data:string|Uint8Array) {
  return createHash('sha3-256')
    .update('OTH/v1/' + domain + '\0')
    .update(data)
    .digest();
}

function base32(bytes:Uint8Array) {
  let buffer = 0,
    n = 0,
    out = '';
  for (const b of bytes) {
    buffer = (buffer << 8) | b;
    n += 8;
    while (n >= 5) {
      n -= 5;
      out += BASE32[(buffer >>> n) & 31];
    }
  }
  if (n) out += BASE32[(buffer << (5 - n)) & 31];
  return out;
}

function alternate(uppercase:string) {
  let letters = 0;
  return uppercase.replace(/[A-Z]/g, (c) => (letters++ % 2 ? c.toLowerCase() : c));
}

function check(body:string) {
  return base32(digest('checksum', body)).slice(0, 6);
}

function encodeAddress(raw:string, legacy = false) {
  if (legacy) return 'OTH' + raw + check('OTH' + raw);
  const body = 'OTH' + alternate(raw);
  const address = body + alternate(check(body));
  if (!/[a-z]/.test(address.slice(3))) throw new Error('Address needs both letter cases');
  return address;
}

export function validAddress(value:unknown):value is `OTH${string}` {
  if (typeof value==='string' && addresses.has(value)) return true;
  if (
    typeof value !== 'string' ||
    !/^OTH[A-Za-z2-7]{51}[AQaq][A-Za-z2-7]{6}$/.test(value) ||
    !/[a-z]/.test(value.slice(3))
  )
    return false;
  try {
    if (encodeAddress(value.slice(3, -6).toUpperCase()) !== value) return false;
  } catch {
    return false;
  }
  if (addresses.size >= 4096) addresses.delete(addresses.values().next().value!);
  addresses.add(value);
  return true;
}

// Explicit backup migration only. Normal transfers never accept old spellings.
export function upgradeAddress(value:unknown) {
  if (validAddress(value)) return value;
  if (
    typeof value !== 'string' ||
    !/^OTH[A-Z2-7]{51}[AQ][A-Z2-7]{6}$/.test(value) ||
    check(value.slice(0, -6)) !== value.slice(-6)
  )
    throw new Error('Invalid OTH address or checksum');
  return encodeAddress(value.slice(3, -6));
}

function binary(value:unknown, max:number, label:string) {
  if (typeof value !== 'string' || value.length > max * 2) throw new Error('Invalid ' + label);
  const bytes = Buffer.from(value, 'base64');
  if (!bytes.length || bytes.length > max || bytes.toString('base64') !== value) {
    throw new Error('Invalid ' + label);
  }
  return bytes;
}

function parseKey(publicKey:string, legacy = false) {
  if (!legacy) {
    const cached = publicKeys.get(publicKey);
    if (cached) return cached;
  }
  const der = binary(publicKey, 2048, 'public key');
  let key;
  if (der[0] !== 0x30) {
    if (legacy) throw new Error('Legacy labels require an SPKI key');
    key = new HybridVerifier(der);
  } else {
    key = createPublicKey({ key: der, type: 'spki', format: 'der' });
    if (key.asymmetricKeyType !== SCHEME || !der.equals(key.export({ type: 'spki', format: 'der' }))) {
      throw new Error('Expected a canonical ML-DSA-65 public key');
    }
  }
  const parsed = { key, address: encodeAddress(base32(digest('address', der)), legacy) };
  if (!legacy) {
    if (publicKeys.size >= 256) publicKeys.delete(publicKeys.keys().next().value!);
    publicKeys.set(publicKey, parsed);
  }
  return parsed;
}

export function legacyAddress(publicKey:string) {
  return parseKey(publicKey, true).address;
}

/** @returns {`OTH${string}`} */
export function addressFromPublicKey(publicKey:string) {
  return parseKey(publicKey).address;
}

export function keyVersion(publicKey:string) {
  const {key}=parseKey(publicKey);
  return key instanceof HybridVerifier ? key.tag : 0;
}
export function generateFastWallet() {
  return generateEnvelopeWallet(4);
}
export function generateEnvelopeWallet(tag:number) {
  const keys = generateBundle(tag);
  return { address: addressFromPublicKey(keys.publicKey), ...keys };
}

export function generateWallet() {
  const keys = generateKeyPairSync(SCHEME);
  const publicKey = keys.publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
  const privateKey = keys.privateKey.export({ type: 'pkcs8', format: 'der' }).toString('base64');
  return { address: addressFromPublicKey(publicKey), publicKey, privateKey };
}

export const EVIDENCE_BYTES = 384 * 1024;
// Canonical encoding for the deliberately narrow wire types of protocol v1.
// No implicit conversion, unpaired surrogates, fractional numbers or hidden fields.
function encode(value:unknown, depth = 0, scope = ''):string {
  // The only fifth-level values are address and bps scalars inside
  // createToken.feePolicy.shares[]. All other nesting limits stay unchanged.
  if (
    depth > 4 &&
    !(depth === 5 && scope === 'shareField' && (typeof value === 'string' || typeof value === 'number'))
  )
    throw new Error('Signing payload nested too deeply');
  const limit =
    scope === 'publication' ? 2097152 : scope === 'safeProof'
      ? 15712
      : scope === 'evidence'
        ? EVIDENCE_BYTES
        : scope === 'logo'
          ? 32791
          : scope === 'banner'
            ? 98327
            : 6000;
  if (typeof value === 'string' && value.length <= limit && value.isWellFormed())
    return JSON.stringify(value);
  if (typeof value === 'boolean' || value === null) return JSON.stringify(value);
  if (Number.isSafeInteger(value) && !Object.is(value, -0)) return String(value);
  if (Array.isArray(value) && value.length <= (scope==='payments'?2048:12) && Object.keys(value).length === value.length) {
    return (
      '[' +
      Array.from(value, (x) => encode(x, depth + 1, scope === 'shares' ? 'share' : '')).join(',') +
      ']'
    );
  }
  if (value && typeof value === "object" && Object.getPrototypeOf(value) === Object.prototype) {
    const record=value as Record<string,unknown>;
    const keys = Object.keys(value).sort();
    if (keys.length > 16 || keys.some((k) => !/^[a-zA-Z][a-zA-Z0-9]{0,31}$/.test(k))) {
      throw new Error('Invalid signing fields');
    }
    return (
      '{' +
      keys
        .map((k) => {
          // Only explicitly scoped fields get larger limits. Ordinary transactions,
          // memos, nested objects and contract calls retain their bounds.
          let field = '';
          if (
            depth === 1 &&
            (record.type === 'createSafe' || record.type === 'withdrawSafe') &&
            k === 'proof'
          )
            field = 'safeProof';
          if (depth === 1 && record.type === 'publish' && k === 'data') field='publication';
          if (depth === 1 && (record.type === 'multiTransfer'||record.type==='atomicPayout') && k === 'payments') field='payments';
          if (depth === 1 && record.type === 'reportDoubleVote' && (k === 'first' || k === 'second'))
            field = 'evidence';
          if (depth === 1 && record.type === 'createToken' && k === 'profile') field = 'profile';
          if (depth === 1 && record.type === 'createToken' && k === 'feePolicy') field = 'policy';
          if (depth === 2 && scope === 'policy' && k === 'shares') field = 'shares';
          if (depth === 4 && scope === 'share' && (k === 'address' || k === 'bps')) field = 'shareField';
          if (depth === 2 && scope === 'profile' && (k === 'logo' || k === 'banner')) field = k;
          return JSON.stringify(k) + ':' + encode(record[k], depth + 1, field);
        })
        .join(',') +
      '}'
    );
  }
  throw new Error('Unsupported signing value');
}

export function signingBytes(from:string, nonce:number, action:Action, publicKey:string) {
  if (!validAddress(from)) throw new Error('Invalid sender address');
  if (!Number.isSafeInteger(nonce) || nonce < 1) throw new Error('Invalid nonce');
  if (!action || Object.getPrototypeOf(action) !== Object.prototype || typeof action.type !== 'string') {
    throw new Error('Invalid action');
  }
  const encoded = Buffer.from(
    'OTH/v1/transaction\0' + encode({ chainId: CHAIN_ID, from, nonce, action, publicKey }),
  );
  const maxBytes =
    action.type === 'publish' ? 2064 * 1024 : (action.type === 'multiTransfer'||action.type==='atomicPayout') ? 256 * 1024 : action.type === 'reportDoubleVote'
      ? 786432
      : action.type === 'createToken'
        ? 140 * 1024
        : action.type === 'createSafe' || action.type === 'withdrawSafe'
          ? 20 * 1024
          : 8192;
  if (encoded.length > maxBytes) throw new Error('Signing payload too large');
  return encoded;
}

function txId(bytes:Buffer) {
  // Signing is randomized. The same intent must retain the same identifier.
  return digest('id', bytes).toString('hex').toUpperCase();
}

export function makeTx(from:string, nonce:number, action:Action, publicKey:string, signature:string) {
  const tx:Tx = { chainId: CHAIN_ID, from, nonce, action: structuredClone(action), publicKey };
  const bytes = signingBytes(from, nonce, tx.action, publicKey);
  return { ...tx, id: txId(bytes), signature };
}

function signingKey(privateKey:string) {
  const key = binary(privateKey, 4608, 'private key');
  try {
    return createPrivateKey({ key, type: 'pkcs8', format: 'der' });
  } finally {
    key.fill(0);
  }
}

function unsigned({ address: from, publicKey }:Wallet, nonce:number, action:Action) {
  if (!action || Object.getPrototypeOf(action) !== Object.prototype) throw new Error('Invalid action');
  const tx:Tx = { chainId: CHAIN_ID, from, nonce, action: structuredClone(action), publicKey };
  const bytes = signingBytes(from, nonce, tx.action, publicKey);
  tx.id = txId(bytes);
  return { tx, bytes };
}

export function signTx(wallet:Wallet, nonce:number, action:Action): Records.Transaction {
  const { tx, bytes } = unsigned(wallet, nonce, action);
  const tag = keyVersion(wallet.publicKey);
  tx.signature = tag
    ? envelopeSigner(tag, wallet.publicKey, wallet.privateKey).sign(bytes)
    : sign(null, bytes, signingKey(wallet.privateKey)).toString('base64');
  return tx as Records.Transaction;
}

// Bound outstanding native jobs, preserve input order and wait for all jobs
// in a submitted group to finish before returning an error to the caller.
async function grouped<T,R>(items:readonly T[], operation:(item:T)=>Promise<R>) {
  const results = [];
  for (let i = 0; i < items.length; i += 128) {
    const chunk = await Promise.allSettled(items.slice(i, i + 128).map(operation));
    for (const entry of chunk) {
      if (entry.status === 'rejected') throw entry.reason;
      results.push(entry.value);
    }
  }
  return results;
}

// A private key handle lives only in the signing request. Capture the exact
// message, key and action before yielding to prevent edits during signing.
export async function signBatch(requests:SigningRequest[]) {
  if (!Array.isArray(requests) || requests.length > 4096) throw new Error('Invalid signing batch size');
  const keys = new Map();
  const jobs = Array.from(requests, ({ wallet, nonce, action }) => {
    const message = unsigned(wallet, nonce, action);
    const raw = wallet.privateKey;
    const tag = keyVersion(wallet.publicKey);
    if (tag) {
      if (!keys.has(wallet)) keys.set(wallet, envelopeSigner(tag, wallet.publicKey, raw));
      return { ...message, key: keys.get(wallet) };
    }
    if (!keys.has(raw)) keys.set(raw, signingKey(raw));
    return { ...message, key: keys.get(raw) };
  });
  keys.clear();
  return grouped(jobs, async ({ tx, bytes, key }) => {
    tx.signature = key.signAsync
      ? await key.signAsync(bytes)
      : (await signNative(null, bytes, key)).toString('base64');
    return tx as Records.Transaction;
  });
}

// Returns the public key's address. Account authority is checked against ledger
// state separately, since the account's controlling key can rotate.
function signatureParts(tx:Tx) {
  if (
    !tx ||
    Object.getPrototypeOf(tx) !== Object.prototype ||
    Object.keys(tx).length !== FIELDS.length ||
    !FIELDS.every((k) => Object.hasOwn(tx, k))
  )
    throw new Error('Invalid transaction fields');
  if (tx.chainId !== CHAIN_ID) throw new Error('Wrong network');
  const bytes = signingBytes(tx.from, tx.nonce, tx.action, tx.publicKey);
  if (tx.id !== txId(bytes)) throw new Error('Transaction ID mismatch');
  const { address, key } = parseKey(tx.publicKey);
  const signature = binary(tx.signature, key instanceof HybridVerifier ? signatureSize(key.tag) : 3309, 'signature');
  if (!(key instanceof HybridVerifier) && signature.length !== 3309)
    throw new Error('Invalid ML-DSA-65 signature');
  return { address, bytes, key, signature };
}

export function authenticatedSigner(tx:Tx) {
  const { address, bytes, key, signature } = signatureParts(tx);
  if (key instanceof HybridVerifier) {
    if (!key.verify(bytes, signature)) throw new Error('Invalid versioned signature');
  } else if (!verify(null, bytes, key, signature)) throw new Error('Invalid ML-DSA-65 signature');
  return address;
}

// Input is the ledger's private transaction snapshot. Native verification
// runs concurrently even if two signers spend from the same account.
export function authenticatedSigners(txs:Tx[]) {
  return grouped(txs, async (tx) => {
    const { address, bytes, key, signature } = signatureParts(tx);
    if (key instanceof HybridVerifier) {
      if (!(await key.verifyAsync(bytes, signature))) throw new Error('Invalid versioned signature');
    } else if (!(await verifyNative(null, bytes, key, signature)))
      throw new Error('Invalid ML-DSA-65 signature');
    return address;
  });
}

export function verifyTx(tx:Tx) {
  try {
    authenticatedSigner(tx);
    return true;
  } catch {
    return false;
  }
}

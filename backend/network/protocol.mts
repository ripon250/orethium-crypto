// Only deterministic, JSON-serializable values enter the ledger or journal.
import { HybridVerifier, FAST, isHybrid, signatureSize, parseEnvelope } from '../ledger/envelope.mjs';
import { createHash, createPublicKey, sign, verify } from 'node:crypto';

// Legacy callers use the four-seat local committee. Other callers derive the
// threshold from the entire pinned roster, never from peers currently online.
export const ids = Object.freeze([1, 2, 3, 4]);
const testnetIds = Object.freeze([1, 2, 3, 4, 5, 6, 7]);
export function committeeIds(count:number) {
  check(count === ids.length || count === testnetIds.length, 'Expected four or seven validators');
  return count === ids.length ? ids : testnetIds;
}
export function quorumFor(count:number) {
  return Math.floor(2 * committeeIds(count).length / 3) + 1;
}
export const threshold = quorumFor(ids.length);
const hex = /^[a-f0-9]{64}$/;
export function check(ok:unknown, message:string) {
  if (!ok) throw new Error(message);
}

export function canonical(value:unknown):string {
  if (value === null || typeof value === 'string' || typeof value === 'boolean')
    return JSON.stringify(value);
  if (typeof value === 'number' && Number.isFinite(value)) return JSON.stringify(value);
  if (Array.isArray(value)) {
    const parts = [];
    for (const item of value) parts.push(canonical(item));
    return '[' + parts.join(',') + ']';
  }
  if (
    value &&
    typeof value === 'object' &&
    [Object.prototype, null].includes(Object.getPrototypeOf(value))
  ) {
    return (
      '{' +
      Object.keys(value)
        .sort()
        .map((key) => JSON.stringify(key) + ':' + canonical(value[key]))
        .join(',') +
      '}'
    );
  }
  throw new Error('Ledger value is not plain JSON');
}

const digest = (domain, value) =>
  createHash('sha3-256')
    .update('ORETHIUM/LOCAL-QUORUM/1/' + domain + '\0')
    .update(canonical(value))
    .digest('hex');
export const stateRoot = (state) => digest('STATE', state);
export const identity = (publicKey) =>
  createHash('sha3-256').update(Buffer.from(publicKey, 'base64')).digest('hex');
export const voteBytes = (id, hash) => Buffer.from('ORETHIUM/LOCAL-QUORUM/1/VOTE\0' + id + '\0' + hash);

// Enrollment happens once at genesis. The first block commits to the membership
// through prevHash. Every regular block commits to the full ordered transactions.
export function committee(keys) {
  check(
    Array.isArray(keys) && new Set(keys).size === keys.length,
    'Expected distinct validator keys',
  );
  const members = committeeIds(keys.length);
  check(
    members.every((id) => Object.hasOwn(keys,id-1) && typeof keys[id-1] === 'string' && keys[id-1].length <= 2700),
    'Invalid validator public key',
  );
  const suite = Buffer.from(keys[0], 'base64')[0];
  check(members.length === ids.length || suite === FAST, 'Seven validators require suite 04');
  const hybrid = isHybrid(suite);
  const distinct = [new Set(), new Set()];
  return keys.map((key) => {
    const raw = Buffer.from(key, 'base64');
    check(raw.toString('base64') === key, 'Invalid validator public key');
    if (hybrid) {
      const { parts } = parseEnvelope(raw, 'publicKey', suite);
      for (const [i, part] of parts.entries()) {
        const id = Buffer.from(part).toString('base64');
        check(!distinct[i].has(id), 'Validator key component reused');
        distinct[i].add(id);
      }
      return new HybridVerifier(raw);
    }
    check(raw[0] === 0x30, 'Invalid validator public key');
    const parsed = createPublicKey({ key: raw, format: 'der', type: 'spki' });
    check(
      parsed.asymmetricKeyType === 'ml-dsa-65' &&
        parsed.export({ format: 'der', type: 'spki' }).toString('base64') === key,
      'Invalid validator public key',
    );
    return parsed;
  });
}

export function validatorSignature(key, bytes) {
  if (key.asymmetricKeyType === 'ml-dsa-65') return sign(null, bytes, key).toString('base64');
  return key.sign(bytes);
}
export function verifyValidator(key, message, encoded) {
  if (typeof encoded !== 'string' || encoded.length > 4 * Math.ceil(signatureSize(FAST) / 3)) return false;
  const bytes = Buffer.from(encoded, 'base64');
  if (bytes.toString('base64') !== encoded) return false;
  if (key instanceof HybridVerifier) {
    return (
      isHybrid(key.tag) && bytes.length === signatureSize(key.tag) && bytes[0] === key.tag && key.verify(message, bytes)
    );
  }
  return bytes.length === 3309 && verify(null, message, key, bytes);
}

export function genesisBlock(state, keys) {
  const block = {
    height: 0,
    prevHash: '0'.repeat(64),
    timestamp: Number.isSafeInteger(state?.timestamp) ? state.timestamp : 0,
    stateRoot: stateRoot(state),
    txs: [],
  };
  return { ...block, hash: digest('GENESIS', { block, keys }), votes: [] };
}

export function buildBlock(parent, state, txs, timestamp, applyBlock) {
  check(Array.isArray(txs), 'Expected a transaction array');
  check(Number.isSafeInteger(timestamp) && timestamp > parent.timestamp, 'Invalid proposal timestamp');
  const height = parent.height + 1;
  // Even if the supplied transition mutates its arguments, failure cannot
  // change the prior state, the block body, or the sender's transaction.
  const after = applyBlock(structuredClone(state), structuredClone(txs), height, timestamp);
  const body = { height, prevHash: parent.hash, timestamp, stateRoot: stateRoot(after), txs };
  return { block: { ...body, hash: digest('BLOCK', body) }, state: after };
}

export function execute(parent, state, candidate, applyBlock) {
  const { votes, ...proposal } = candidate;
  const result = buildBlock(parent, state, proposal.txs, proposal.timestamp, applyBlock);
  // buildBlock used this exact txs array to execute and calculate the digest.
  const fields = Object.keys(result.block);
  check(
    fields.length === Object.keys(proposal).length &&
      fields.every((field) => result.block[field] === proposal[field]),
    'Invalid proposal or state commitment at height ' + result.block.height,
  );
  return result.state;
}

export function verifyBlockBody(block){
  const {height,prevHash,timestamp,stateRoot,txs}=block;
  check(height>0 && digest('BLOCK',{height,prevHash,timestamp,stateRoot,txs})===block.hash,
    'Block body does not match its certificate');
}
export function verifyCertificate(keys, block) {
  check(typeof block?.hash === 'string' && hex.test(block.hash), 'Malformed block hash');
  const members = committeeIds(keys.length);
  check(
    Array.isArray(block.votes) && block.votes.length >= quorumFor(keys.length) && block.votes.length <= members.length,
    'Insufficient quorum certificate',
  );
  const seen = new Set();
  for (const vote of block.votes) {
    check(vote && members.includes(vote.id) && !seen.has(vote.id), 'Invalid or duplicate vote');
    seen.add(vote.id);
    const key = keys[vote.id - 1];
    check(
      verifyValidator(key, voteBytes(vote.id, block.hash), vote.signature),
      'Invalid ' +
        (key instanceof HybridVerifier ? 'hybrid' : 'ML-DSA-65') +
        ' vote at height ' +
        block.height,
    );
  }
}

/** Same commitments as buildBlock. A caller must keep the inputs isolated
 * until the transition settles. Used only by a trusted immutable transition. */
export async function buildChecked(parent, state, txs, timestamp, transition) {
  check(Array.isArray(txs), 'Expected a transaction array');
  check(Number.isSafeInteger(timestamp) && timestamp > parent.timestamp, 'Invalid proposal timestamp');
  const height = parent.height + 1;
  const after = await transition(state, txs, height, timestamp);
  const body = { height, prevHash: parent.hash, timestamp, stateRoot: stateRoot(after), txs };
  return { block: { ...body, hash: digest('BLOCK', body) }, state: after };
}
export async function executeChecked(parent, state, candidate, transition) {
  const { votes, ...body } = candidate;
  const result = await buildChecked(parent, state, body.txs, body.timestamp, transition);
  const fields = Object.keys(result.block);
  check(
    fields.length === Object.keys(body).length && fields.every((k) => result.block[k] === body[k]),
    'Invalid proposal or state commitment at height ' + result.block.height,
  );
  return result.state;
}

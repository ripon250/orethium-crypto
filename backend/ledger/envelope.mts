import { createPublicKey, createPrivateKey, generateKeyPairSync, sign, verify } from 'node:crypto';
import { promisify } from 'node:util';
import { suite, HYBRID, packEnvelope, parseEnvelope } from '../web/envelope.js';
export { ML, SLH, HYBRID, FAST, isHybrid, signatureSize, RESERVED, packEnvelope, parseEnvelope } from '../web/envelope.js';

const signNative = promisify(sign),
  verifyNative = promisify(verify);
const encode = (bytes:Uint8Array) => Buffer.from(bytes).toString('base64');
export class HybridVerifier {
  #keys;
  #tag;
  constructor(bundle:Uint8Array) {
    const { tag, parts } = parseEnvelope(bundle, 'publicKey');
    this.#tag = tag;
    this.#keys = suite(tag)!.map(({ name }, i) =>
      createPublicKey({ format: 'raw-public', asymmetricKeyType: name, key: Buffer.from(parts[i]) }),
    );
  }
  get tag() {
    return this.#tag;
  }
  verify(message:Uint8Array, signature:Uint8Array) {
    const { parts } = parseEnvelope(signature, 'signature', this.#tag);
    return this.#keys.every((key, i) => verify(null, message, key, parts[i]));
  }
  async verifyAsync(message:Uint8Array, signature:Uint8Array) {
    const { parts } = parseEnvelope(signature, 'signature', this.#tag);
    const checks = await Promise.all(
      this.#keys.map((key, i) => verifyNative(null, message, key, parts[i])),
    );
    return checks.every(Boolean);
  }
}

function publicBundle(tag:number, keys:import('node:crypto').KeyObject[]) {
  return encode(
    packEnvelope(
      tag,
      'publicKey',
      keys.map((key) => key.export({ format: 'raw-public' })),
    ),
  );
}

// Private bundles exist only in the local SDK. Use provider handles during signing.
// Wrap each key in PKCS#8 to retain the provider's explicit algorithm identifier.
export function generateBundle(tag = HYBRID) {
  const pairs = suite(tag)!.map(({ name }) => name === 'ml-dsa-65' ? generateKeyPairSync('ml-dsa-65') : generateKeyPairSync(name));
  const publicKey = publicBundle(
    tag,
    pairs.map((pair) => pair.publicKey),
  );
  const secrets = pairs.map((pair) => pair.privateKey.export({ type: 'pkcs8', format: 'der' }));
  try {
    return { algorithm: tag, publicKey, privateKey: JSON.stringify(secrets.map(encode)) };
  } finally {
    for (const bytes of secrets) bytes.fill(0);
  }
}
export function envelopeSigner(tag:number, publicKey:string, privateKey:string) {
  const members = suite(tag)!;
  if (typeof privateKey !== 'string' || privateKey.length > 6400)
    throw new Error('Invalid private bundle');
  const values = JSON.parse(privateKey);
  if (!Array.isArray(values) || values.length !== members.length)
    throw new Error('Incomplete private bundle');
  const keys = members.map(({ name }, i) => {
    if (typeof values[i] !== 'string') throw new Error('Invalid private component');
    const key = Buffer.from(values[i], 'base64');
    try {
      if (key.toString('base64') !== values[i]) throw new Error('Invalid private encoding');
      const obj = createPrivateKey({ key, type: 'pkcs8', format: 'der' });
      if (obj.asymmetricKeyType !== name) throw new Error('Private suite mismatch');
      return obj;
    } finally {
      key.fill(0);
    }
  });
  if (
    publicBundle(
      tag,
      keys.map((key) => createPublicKey(key)),
    ) !== publicKey
  )
    throw new Error('Mismatched wallet keys');
  const pack = (parts:Uint8Array[]) => encode(packEnvelope(tag, 'signature', parts));
  return {
    sign: (message:Uint8Array) => pack(keys.map((key) => sign(null, message, key))),
    signAsync: async (message:Uint8Array) =>
      pack(await Promise.all(keys.map((key) => signNative(null, message, key)))),
  };
}

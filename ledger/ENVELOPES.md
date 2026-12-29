# Hybrid wallets and validator certificates

Orethium 0.7.0 is a local experiment with algorithm agility. Its security objective is to require valid authorization under two different digital signature schemes for the same operation. Under the usual signature, hash, key isolation and implementation assumptions, a forgery in just one family would still lack the other required signature. No result here demonstrates safety after a simultaneous failure, a future computing breakthrough or a common implementation fault.

## What is running

`node server.mjs` starts a fresh **hybrid committee and hybrid test treasury** on loopback. Each of four validator processes keeps its own encrypted identity and journal. Genesis binds the entire ordered public roster. All four identities must have different ML public keys and different SLH public keys. A hybrid vote counts once and needs both signatures. A quorum needs at least three different identities, hence at least six valid component signatures. Peer identity proofs also cover the TLS channel binding, network genesis and ordered peers. Double-vote evidence uses the same suite checks as certificates.

`start({hybridValidators:4})` selects the same committee as the CLI and the separate four-server ceremony. For compatibility tests `start({hybridValidators:true})` uses suite 03 and the bare `start()` library call uses the legacy suite. Keep the journals separate. The CLI refuses to reinterpret an existing committee or treasury as a new suite. Validators publish their identities at genesis. Only ordinary wallets have first-use key concealment.

Go to **Wallet → Create wallet**. Suite 04 is selected initially. Suite 03 is available for compatibility. A suite 04 committee accepts only dual-signed transactions, including during replay. A suite 04 account requires 04 for subsequent authorizations. Confirm the intended receiver can use a hybrid wallet before paying. A checksum alone cannot tell you its suite. The separate savings file holds its own additional approval key. Account recovery cannot recover that file.

## Wire format

All values use canonical padded Base64 on the wire. The first decoded octet of both fields selects the suite. Public key and signature tags must match.

| Tag | Parts in mandatory order | Public key bytes including tag | Signature bytes including tag |
| --- | --- | ---: | ---: |
| `01` | ML-DSA-65 | 1,953 | 3,310 |
| `02` | SLH-DSA-SHA2-128s | 33 | 7,857 |
| `03` | ML-DSA-65 + SLH-DSA-SHA2-128s | 1,985 | 11,166 |
| `04` | ML-DSA-65 + SLH-DSA-SHA2-192f | 2,001 | 38,974 |
| `FF` | Reserved | Reject | Reject |

Suite 04 changes the SLH-DSA parameter set from SHA2-128s to SHA2-192f. The latter prioritizes faster signing. Its 48-byte public key and 35,664-byte signature combine with 1,952 public bytes and 3,309 signature bytes for ML-DSA-65. Each field adds its own one-byte tag. The suite 04 public bundle therefore occupies 2,668 Base64 characters and the signature occupies 51,968. The component lengths come from [FIPS 205, Table 2](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf) and [FIPS 204, Table 2](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf).

In the [24-transfer run](../evidence/sustained.json) and [40-transfer run](../evidence/sustained-40.json), four dual-signed validator votes accompanied every block. The serialized block data averaged 62.23 and 58.84 KiB per signed transfer respectively, including the share of votes. The [measurement report](../PERFORMANCE.md) separates these application payload sizes from network traffic, storage requirements and per-recipient payout rates.

Components use raw keys and raw signatures. Unknown tags, incomplete pairs, extra bytes, mismatched tags and noncanonical Base64 are errors. The only previous representation accepted is an exact canonical ML-DSA-65 SPKI DER key and a 3,309-byte signature. A legacy public key starts with its DER sequence octet `30`. Decoding a malformed tagged key never falls back to a different parser. The codec is [shared](../web/envelope.js). The [native verifier](envelope.mjs) uses Node crypto and the [browser client](../client/browser.js) uses the pinned noble packages.

The 61-character address derives from `SHA3-256(UTF8("OTH/v1/address\0") || full_public_bundle)`, including its version octet. Here `\0` is one zero byte. The digest uses the mixed-case Base32 spelling and separate checksum in [the ledger guide](README.md). An inbound payment names only this address. The first signed action publishes the complete signing bundle. Any party who receives a signed message can also see its public keys. Address reuse remains linkable.

Both components sign the same byte string. It begins with `OTH/v1/transaction` and a zero byte followed by canonical UTF-8 JSON containing the chain ID, sender, nonce, complete network-bound action and public bundle. The transaction ID commits to these bytes independently of signature randomness. A block commits to every complete signed transaction. A vote signs a separate domain, validator ID and that block digest. Signatures must be verified together with membership, state and authority checks. `verifyTx` alone says nothing about authorization to spend from a specific account.

## Local example

Run from the project root in Node.js 24.21 with `node --input-type=module`. The example generates disposable keys in memory. Never log the wallet object, private bundle, passwords or seed bytes.

```js
import { generateEnvelopeWallet, signTx, verifyTx, createDevGenesis, applyBlock } from './ledger/index.mjs'
const wallet = generateEnvelopeWallet(4)
const receiver = generateEnvelopeWallet(4)
const keys = Array.from({ length: 4 }, () => generateEnvelopeWallet(4).publicKey)
const genesis = createDevGenesis(wallet.address, keys)
const tx = signTx(wallet, 1, {
  type: 'transfer', network: genesis.network, to: receiver.address, amount: 1_000_000
})
if (!verifyTx(tx)) throw new Error('Invalid signature')
const result = applyBlock(genesis, [tx], 1, 1)
console.log(receiver.address, result.accounts[receiver.address].balance)
```

The SDK keeps private material in process memory. The browser generates distinct random seed segments and encrypts them together using AES-256-GCM and a password-derived key. Its format and suite are authenticated. Signing runs in a short-lived worker for hash-based keys. A shared browser, password and backup remain common points of failure. JavaScript cannot guarantee complete erasure of every copy. The [separate savings approval](PROTECTED.md) adds another encrypted file and another SLH signature. It cannot protect a compromised device that sees both credentials.

## Rotation and incident response

1. Record the genesis hash and periodic certified tips on independent storage. The browser remembers the first observed network at that origin. The Security page rechecks the current committee against the stored genesis, recomputes one block digest and checks every vote. Signing also performs this check. The initial trust decision still depends on the local origin and the delivered browser code.
2. Use `node tools/verify.mjs http://127.0.0.1:19748 TRUSTED_GENESIS_HASH` with an independently obtained pin for full ledger replay. The [Rust verifier](../rust/README.md) is a second implementation of signature and commitment checks. It does not execute the state machine.
3. When changing controllers, initiate a rotation and approve it from the replacement within 24 hours. Hybrid protection is sticky. Once enabled on an account, its controller and any recovery replacement must be hybrid. Guardian approvals for it, spending through its agent allowances and sponsored relays charged to it must also be hybrid. Choose compatible addresses before granting permissions. A receiving address alone cannot reveal its suite. A shared multisig vault has its own membership policy. Select hybrid members separately.
4. If a component becomes suspect, stop proposing transactions, preserve a trusted pre-incident checkpoint, and compare independently replayed histories. Do not lower the threshold or accept just one signature. If both components still operate, rotate exposed keys and rehearse changes with the [offline checkpoint drill](../AGILITY.md).
5. Replacing an algorithm needs a reviewed new suite, explicit activation height, membership agreement, old and new authorization checks, and compatible wallet and verifier updates. This build only rotates keys within supported suites. It has no automatic algorithm substitution or universal recovery key. A lost or unavailable required signer can stop progress. If both schemes or the hash commitments fail, authentic ownership and history may be impossible to infer solely from the chain.

## Verification and limits

See the [timing and payload measurements](../PERFORMANCE.md). Run `node --test ledger/envelope.test.mjs ledger/fast.test.mjs`, `node tools/hybrid-ui.mjs` and the full `npm test` on a development installation with dependencies installed. For the browser suite set `OTH_QA_RUST` to the built local Rust verifier to require the extra cross-check. Inspect [recorded browser results](../evidence/hybrid.json) and [negative tests](envelope.test.mjs). Altering an example signature is a correctness check. It cannot predict future algorithm security. No formal proof, independent security assessment or FIPS module certification is claimed.

See [research notes](../RESEARCH.md), [standalone QKD](../transport/QKD.md) and [confidential interfaces](../runtime/CONFIDENTIAL.md). The latter two are separate workstreams. Neither replaces wallet authorization or consensus.

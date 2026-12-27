/**
 * X-Wing keys (src/crypto/PqKeys): derived from the identity seed,
 * so the same words always give the same key; encapsulation agrees; the parts handed to
 * the iPhone extension are what X-Wing itself expands the seed into.
 */
import nacl from 'tweetnacl';
import { shake256 } from '@noble/hashes/sha3';
import {
  pqSeedFrom, pqKeyPairFromSeed, encapsulate, decapsulate, extensionPartsFrom, recipientTag,
  PQ_PK_BYTES, PQ_PK_B64_LEN, PQ_CT_B64_LEN,
} from '../src/crypto/PqKeys';
import { toB64, fromB64 } from '../src/crypto/encoding';

const ed = nacl.sign.keyPair.fromSeed(new Uint8Array(32).fill(3)).secretKey;

test('the same identity always gives the same X-Wing key; another epoch or identity, another key', () => {
  const a = pqKeyPairFromSeed(pqSeedFrom(ed, 1));
  const b = pqKeyPairFromSeed(pqSeedFrom(new Uint8Array(ed), 1));
  expect(toB64(a.publicKey)).toBe(toB64(b.publicKey));
  expect(a.publicKey.length).toBe(PQ_PK_BYTES);
  expect(toB64(a.publicKey)).toHaveLength(PQ_PK_B64_LEN);
  expect(toB64(pqKeyPairFromSeed(pqSeedFrom(ed, 2)).publicKey)).not.toBe(toB64(a.publicKey));
  const other = nacl.sign.keyPair.fromSeed(new Uint8Array(32).fill(4)).secretKey;
  expect(toB64(pqKeyPairFromSeed(pqSeedFrom(other, 1)).publicKey)).not.toBe(toB64(a.publicKey));
});

test('encapsulate to the published key, decapsulate with the seed: same secret', () => {
  const seed = pqSeedFrom(ed);
  const { ct, ss } = encapsulate(toB64(pqKeyPairFromSeed(seed).publicKey));
  expect(ct).toHaveLength(PQ_CT_B64_LEN);
  expect(toB64(decapsulate(ct, seed))).toBe(toB64(ss));
  const otherSeed = pqSeedFrom(ed, 9);
  expect(toB64(decapsulate(ct, otherSeed))).not.toBe(toB64(ss));
});

test('rubbish keys and ciphertexts are refused before any work', () => {
  expect(() => encapsulate(toB64(new Uint8Array(10)))).toThrow('PQ_BAD_KEY');
  expect(() => decapsulate(toB64(new Uint8Array(10)), pqSeedFrom(ed))).toThrow('PQ_BAD_CT');
  expect(() => pqSeedFrom(null)).toThrow('PQ_NO_IDENTITY');
});

test('the extension parts are SHAKE256(seed, 96) split 64 / 32, as X-Wing expands it', () => {
  const seed = pqSeedFrom(ed);
  const parts = extensionPartsFrom(seed);
  const x = shake256(seed, { dkLen: 96 });
  expect(fromB64(parts.mlkem)).toEqual(x.subarray(0, 64));
  expect(fromB64(parts.x25519)).toEqual(x.subarray(64));
  // The X25519 half of the public key is the last 32 bytes, from that scalar.
  const pub = pqKeyPairFromSeed(seed).publicKey;
  expect(toB64(pub.subarray(1184))).toBe(toB64(nacl.scalarMult.base(x.subarray(64))));
});

test('a recipient tag names nobody and is the same for the same person', () => {
  const id = toB64(nacl.sign.keyPair().publicKey);
  expect(recipientTag(id)).toBe(recipientTag(id));
  expect(recipientTag(id)).toHaveLength(16);
  expect(recipientTag(id)).not.toContain(id.slice(0, 8));
});

test('the iPhone extension\'s path (ML-KEM from its 64-byte seed, X25519, SHA3 combiner) gives the same secret', () => {
   
  const { ml_kem768 } = require('@noble/post-quantum/ml-kem.js');
   
  const { sha3_256 } = require('@noble/hashes/sha3');
  const seed = pqSeedFrom(ed);
  const { ct, ss } = encapsulate(toB64(pqKeyPairFromSeed(seed).publicKey));
  const parts = extensionPartsFrom(seed);
  const ctBytes = fromB64(ct);
  const kem = ml_kem768.keygen(fromB64(parts.mlkem));
  const ssM = ml_kem768.decapsulate(ctBytes.subarray(0, 1088), kem.secretKey);
  const xs = fromB64(parts.x25519);
  const ssX = nacl.scalarMult(xs, ctBytes.subarray(1088));
  const label = new Uint8Array([0x5C, 0x2E, 0x2F, 0x2F, 0x5E, 0x5C]);
  const all = new Uint8Array([...ssM, ...ssX, ...ctBytes.subarray(1088), ...nacl.scalarMult.base(xs), ...label]);
  expect(toB64(sha3_256(all))).toBe(toB64(ss));
});

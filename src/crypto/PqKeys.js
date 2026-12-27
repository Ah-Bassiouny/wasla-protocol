/**
 * Post-quantum keys (Dec 2026): X-Wing (X25519 + ML-KEM-768,
 * draft-connolly-cfrg-xwing-kem) from @noble/post-quantum.
 *
 * Why X-Wing: a hybrid. A recording made today can be opened later only if BOTH
 * X25519 and ML-KEM-768 fall, so nothing is weaker than the X25519 we use now, and
 * a quantum computer that breaks X25519 still has ML-KEM in front of it.
 *
 * Durable by construction: our long-term X-Wing key is derived from the Ed25519
 * identity seed (itself from the 12 words), with HKDF under its own label and an
 * epoch. Restoring from the words, a backup or a transfer gives back the very same
 * key, so a file stored for us yesterday still opens on a phone restored today.
 * Nothing new has to be backed up, and a lost phone never strands a stored file.
 * The epoch exists so a key could be replaced one day; today it is 1.
 *
 * The honest limit: whoever steals the 12 words can open what was sealed to this
 * key, the same as for the identity key. The chat handshake doesn't use it: it makes
 * a fresh ML-KEM key per session (SecureSession), which a stolen phrase never opens.
 */
import { ml_kem768_x25519 as xwing } from '@noble/post-quantum/hybrid.js';
import { hkdf } from '@noble/hashes/hkdf';
import { sha256 } from '@noble/hashes/sha256';
import { shake256 } from '@noble/hashes/sha3';
import { utf8Encode, toB64, fromB64 } from './encoding';

export const PQ_EPOCH = 1;
export const PQ_PK_BYTES = 1216;
export const PQ_CT_BYTES = 1120;
export const PQ_PK_B64_LEN = 1624; // must match server/relay/pqKeys.js
export const PQ_CT_B64_LEN = 1496;

/**
 * The signed text of a published key (server/relay/pqKeys.js `pqKeyText`). `p` = 1: that phone also
 * opens post-quantum pushes (Android; an iPhone from iOS 26, whose extension needs CryptoKit's ML-KEM).
 * The record is how a phone knows a contact's Wasla does post-quantum at all (design of
 * 13 Dec 2026): signed by their identity, so the relay can withhold it but never fake or change it.
 */
export const pqKeyText = (id, epoch, pk, ts, p) => `wasla-pq-key-v2|${id}|${epoch}|${pk}|${ts}|${p ? 1 : 0}`;

/** The 32-byte X-Wing seed for an epoch, from the Ed25519 secret key (seed in its first 32 bytes). */
export function pqSeedFrom(edSecretKey, epoch = PQ_EPOCH) {
  if (!(edSecretKey instanceof Uint8Array) || edSecretKey.length < 32) throw new Error('PQ_NO_IDENTITY');
  return hkdf(sha256, edSecretKey.subarray(0, 32), utf8Encode('wasla-xwing-salt-v1'), utf8Encode(`wasla-xwing-v1|${epoch}`), 32);
}

const cache = new Map(); // seed hex → key pair; derivation costs a few ms in JavaScript

/** { publicKey, secretKey } (the secret key is the 32-byte seed, as X-Wing defines it). */
export function pqKeyPairFromSeed(seed) {
  const id = toB64(seed);
  let kp = cache.get(id);
  if (!kp) {
    kp = xwing.keygen(seed);
    cache.set(id, kp);
    if (cache.size > 8) cache.delete(cache.keys().next().value);
  }
  return kp;
}

export function forgetPqKeys() { cache.clear(); partsCache.clear(); }

/** Seal a fresh shared secret to a published key. Returns { ct, ss } (ct in base64). */
// ─── Native encapsulation (review, 13 Dec 2026) ─────────────────────────────
// modules/wasla-crypto `xwingEncap` (BouncyCastle on Android, CryptoKit on iOS 26): a group's stored
// file wraps its key once per member, tens of milliseconds each in JavaScript on Hermes. Encapsulation
// is random, so the check is a round trip: before the first use, a native encapsulation to a fixed
// key must open with JavaScript's decapsulation to the same secret. If not, this run uses JavaScript.
let native;
let nativeState = 'unknown'; // 'unknown' | 'native' | 'js'
let decapState = 'unknown'; // the same, for decapsulation

// A build has either, both or neither (xwingDecap came on 18 Dec 2026).
const usable = (m) => Boolean(m && (typeof m.xwingEncap === 'function' || typeof m.xwingDecap === 'function'));

function nativeModule() {
  if (native !== undefined) return native;
  try {
    native = require('expo-modules-core').requireOptionalNativeModule('WaslaCrypto');
  } catch {
    native = null;
  }
  if (!usable(native)) native = null;
  return native;
}

/** Test hook: a stand-in for the native module (null = JavaScript only). */
export function _setNativeForTests(module) {
  native = usable(module) ? module : null;
  nativeState = 'unknown';
  decapState = 'unknown';
}

function nativeEncap(publicKeyB64) {
  const out = native.xwingEncap(publicKeyB64);
  if (!out || typeof out.ct !== 'string' || typeof out.ss !== 'string') return null;
  const ct = fromB64(out.ct);
  const ss = fromB64(out.ss);
  return ct.length === PQ_CT_BYTES && ss.length === 32 ? { ct: out.ct, ss } : null;
}

/** Which way this phone encapsulates (diagnostics, tests). */
export function encapMode() {
  if (nativeState !== 'unknown') return nativeState;
  nativeState = 'js';
  if (!nativeModule() || typeof native.xwingEncap !== 'function') return nativeState;
  try {
    const seed = new Uint8Array(32).map((_, i) => (i * 13 + 7) & 255);
    const kp = xwing.keygen(seed);
    const made = nativeEncap(toB64(kp.publicKey));
    if (made) {
      const back = xwing.decapsulate(fromB64(made.ct), kp.secretKey);
      if (back.length === 32 && back.every((b, i) => b === made.ss[i])) nativeState = 'native';
    }
  } catch {
    nativeState = 'js';
  }
  return nativeState;
}

export function encapsulate(publicKeyB64) {
  const pk = fromB64(publicKeyB64);
  if (pk.length !== PQ_PK_BYTES) throw new Error('PQ_BAD_KEY');
  if (encapMode() === 'native') {
    try {
      const made = nativeEncap(publicKeyB64);
      if (made) return made;
    } catch { /* JavaScript below */ }
  }
  const { cipherText, sharedSecret } = xwing.encapsulate(pk);
  return { ct: toB64(cipherText), ss: sharedSecret };
}

// ─── Native decapsulation (18 Dec 2026) ─────────────────────────────────────
// Every v3 push is opened with one decapsulation: 120 to 170 ms in JavaScript on a Huawei Mate 20,
// more on a cold start, before a call to a closed Android phone rings (measured on 18 Dec 2026:
// v3 rang about 0.9 s after v1). modules/wasla-crypto `xwingDecap` (BouncyCastle on Android,
// CryptoKit on iOS 26) is given the seed's expanded parts and used only after it opened a fixed
// case to the right secret (made once with @noble/post-quantum, checked against BouncyCastle 1.80;
// hardcoded, since making one at start would cost what it saves).
const DECAP_CASE = {
  ct: 'CPUQgPVU52yRlPJGg2r1MJrKZr/bK/HtetmsJRbfXNpxtmj7krrk5dbAkBz98O3Hve9crNqpXwL68TFtgyHo3KEJhTla3d9S/muoVsgt+PiYLG2moVRWodEmoZ5EPDaTbBoWqeSMSI58e0KSfdfxHGDXfTa5JRE+C2Ncp6RmApUFa/csJPMO3MV1rw4//rI/a040Q+8M6JlsRHDNiw+gMNWh1PRCQBp1aHzm7QWcK8hoah9Irj3Jnh3RohC/O/p7Wyyrb6LtpaoUHN4PtE3aZYuJuyi9eQfhbSuGMlmdmnpaSmbSok0cqFJk/P8C+cCfWKvZM2baYF2+ullST/G/KZkuyaEKxYcWVTxAStuQRF7SczVyCB56hOCoi84tdBWgv56beXBKpP9uUhY5fVmx70gXTL9khsZh8tCYXXNKKoG77Js6dkCttll4EEFHg4LVH4YDAD5VG0DY9PLgxyokOK7cNJof3mvanAoiNOokHJ1WpO0SWTO0LEJOuY0kgHPBr9RsX8PYNIoAdDowhDh81+osJ95gCgRPVvL7OH2sjB/1uqJZm5tThfsRYdhaxvjF4yODy43ZRJCIreFk7kXL0YSBE+vpMfsJhuFIlSQrR77/wf5VPSLlEywE2JwGoR83YMQw9dkg/T9vYmg19fWYRU5GZIajQ7EUuFfHnh3dwny91iDBVp5UjG2BjH1Iexk6hJkoiw75fnZlVmpR07BjTt4481eP7Nl139gcrWOn9o7fDFb7xV6DEVqJpVL0Oto9Fp1BcApIDAVDcX9PF6cR3yfkZCcICbTzafjkRDYlQKl/NCz+mBiUKsjDvNFMlebBy8Kw1+WQwvlygEuG6FuR59P+FA0jHLL3+hXfFReJe4dPja3uNEShREIpUTs9/gcPbOKBVzGV2MlGrOT6ImiGAUI7jeuap2pSrrB4MEOhe8cjqhG8lY2VXlkNg/Oa40Itx1xsO7qISVsuHVmHwnitF41adjU9jWaRR41ckFUahhsHHZR7HdCOKX8om5nBQJkxeQhMu2nxGZrrXoJSMiVTylxP8XsGcjiRBNqP3H7H7oAVNdMpl1V3wJ1CKUzizHAtFobzXiYW2HxCEKR4BcIR2vPKkYkCNu87LIlI4vQcd9jGuL7jR8/MOS1csnLpeiFInU3L8EWNd/GJlRpRj73PzPNSm0i0IaWXQclml34EoJQtiOs6K14/uP1riL7V2m8jT+HUI/lEelL4VDn2WIedx1CZnT0dPxFqg/b8vdWYwdHfytWLr5XhwNJbDRDaK0/Dv0t5Uh+3tFWU7uOCl5EIGCsOvy5rBH4Y7BTIVOE0wXWNlQhonodXTuqStLXNC99HCK/bP/yrKDUGkjoj/O+n54MEYQ5dlxpJJrA9rkTWqGJh5HbtJNj7mhtxbvSfsai00p/It888LIpXuGZaQGrhBiOvKj5tEQfnfFHHBvYwMLc+GeV8uaZvwM54NHcYCJ9xf1J6d7P3MafbLRXOwZZ1fg==',
  mlkem: 'SpH1eYPn99DClS58lMVAOW7h40FFcUwqYTho2pchZTqVnJD76xzGyNOgYU9OKjCX6y7ekCKLCrTJGshEE9Lodg==',
  x25519: 'mEqSceBLCxN3pLW5thRUrX1wy4ILwS564eTTWrwEIp8=',
  ss: 'MyAwl0IB4qw45pmlYLgIy2DhQJcsRhEdAGcFRUA7rAw=',
};

/** Which way this phone decapsulates (diagnostics, tests). */
export function decapMode() {
  if (decapState !== 'unknown') return decapState;
  decapState = 'js';
  if (!nativeModule() || typeof native.xwingDecap !== 'function') return decapState;
  try {
    if (native.xwingDecap(DECAP_CASE.ct, DECAP_CASE.mlkem, DECAP_CASE.x25519) === DECAP_CASE.ss) decapState = 'native';
  } catch {
    decapState = 'js';
  }
  return decapState;
}

const partsCache = new Map(); // seed → its expanded parts (a SHAKE256 each, cheap but repeated)

function partsFor(seed) {
  const id = toB64(seed);
  let parts = partsCache.get(id);
  if (!parts) {
    parts = extensionPartsFrom(seed);
    partsCache.set(id, parts);
    if (partsCache.size > 8) partsCache.delete(partsCache.keys().next().value);
  }
  return parts;
}

/** Open a ciphertext with our seed. X-Wing never fails here: a wrong ct gives a wrong ss (the AEAD then refuses). */
export function decapsulate(ctB64, seed) {
  const ct = fromB64(ctB64);
  if (ct.length !== PQ_CT_BYTES) throw new Error('PQ_BAD_CT');
  if (decapMode() === 'native') {
    try {
      const { mlkem, x25519 } = partsFor(seed);
      const out = native.xwingDecap(ctB64, mlkem, x25519);
      const ss = typeof out === 'string' ? fromB64(out) : null;
      if (ss && ss.length === 32) return ss;
    } catch { /* JavaScript below */ }
  }
  return xwing.decapsulate(ct, pqKeyPairFromSeed(seed).secretKey);
}

/**
 * What the iPhone notification extension needs to decapsulate with CryptoKit
 * (iOS 26 `MLKEM768.PrivateKey(seedRepresentation:)` and Curve25519): X-Wing expands
 * the seed with SHAKE256 into 96 bytes, the ML-KEM d‖z (64) then the X25519 scalar (32).
 */
export function extensionPartsFrom(seed) {
  const x = shake256(seed, { dkLen: 96 });
  return { mlkem: toB64(x.subarray(0, 64)), x25519: toB64(x.subarray(64, 96)) };
}

/** A recipient's fingerprint inside a stored object (never the Wasla ID itself). */
export function recipientTag(peerId) {
  return toB64(sha256(utf8Encode(`wasla-vault-to-v1|${peerId}`))).slice(0, 16);
}

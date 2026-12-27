/**
 * Ed25519 signature checks, natively when the phone can (performance plan 3.1).
 *
 * tweetnacl's verify takes tens of milliseconds on a phone (Hermes has no JIT),
 * and one runs for every sealed push, handshake, contact request, published
 * delivery key and group message. modules/wasla-crypto `ed25519Verify` does it
 * natively (Android: the bundled net.i2p.crypto:eddsa, on every version; iPhone:
 * CryptoKit), synchronously, so every caller stays as it is.
 *
 * Before the first use the native side must agree with tweetnacl on a fixed
 * set of cases (a good signature, a changed message, a changed signature, a
 * wrong key); if it ever doesn't, this run uses tweetnacl only. A native answer
 * that isn't true / false (an older Android, a broken build) means tweetnacl.
 *
 * The platform check is strict RFC 8032: it refuses a signature whose S was
 * "malleated" (S + L), which tweetnacl takes. That only matters where every
 * phone must reach the same answer from the same data, so the group ledger
 * (GroupLedgerRules, GroupLedger cards) keeps tweetnacl and never calls this.
 * Elsewhere such a signature can only come from the signer itself, and makes
 * its own message fail on some phones: no forgery is possible either way.
 */
import nacl from 'tweetnacl';
import { fromB64, toB64 } from './encoding';

// Fixed cases made once with tweetnacl (seed bytes i*7+3, the other key i*11+5). The self-tests used
// to make them at the first check of every run: two key pairs and a signature in JavaScript, about
// half a second of frozen screen at start-up.
const CASE = {
  seed: 'AwoRGB8mLTQ7QklQV15lbHN6gYiPlp2kq7K5wMfO1dw=',
  pub: 'dVxMuSVsp83ErP3Gz+7ahJAX5bn5UU6ZGRvWfgsNQnY=',
  other: 'nKDahnJtgoLOTgcZ320fTbKQK9/nhjKsSJDQuajjjic=',
  msg: 'd2FzbGEtZWQyNTUxOS1zZWxmdGVzdA==',
  sig: 'iRRUDEgP6YG6bfYvfiC3nnM8p59Z64a5EJ3TnGaQgd4xUkOjbok/G/yu8WT0QsBplq3EDB2CTQRrNzWHXShEDQ==',
};

let native;
let state = 'unknown'; // 'unknown' | 'native' | 'js'
let signState = 'unknown'; // the same, for signing

function nativeModule() {
  if (native !== undefined) return native;
  try {
    native = require('expo-modules-core').requireOptionalNativeModule('WaslaCrypto');
  } catch {
    native = null;
  }
  if (!native || typeof native.ed25519Verify !== 'function') native = null;
  return native;
}

/** Test hook: a stand-in for the native module (null = tweetnacl only). */
export function _setNativeForTests(module) {
  native = module && typeof module.ed25519Verify === 'function' ? module : null;
  state = 'unknown';
  signState = 'unknown';
}

function nativeVerify(message, signature, publicKey) {
  const answer = native.ed25519Verify(toB64(message), toB64(signature), toB64(publicKey));
  return typeof answer === 'boolean' ? answer : null;
}

function selfTest() {
  try {
    const message = fromB64(CASE.msg);
    const sig = fromB64(CASE.sig);
    const pub = fromB64(CASE.pub);
    const changedMessage = Uint8Array.from(message); changedMessage[0] ^= 1;
    const changedSig = Uint8Array.from(sig); changedSig[10] ^= 1;
    return nativeVerify(message, sig, pub) === true
      && nativeVerify(changedMessage, sig, pub) === false
      && nativeVerify(message, changedSig, pub) === false
      && nativeVerify(message, sig, fromB64(CASE.other)) === false;
  } catch {
    return false;
  }
}

/** nacl.sign.detached.verify, natively when this phone can (same arguments, same answer). */
export function verifyDetached(message, signature, publicKey) {
  if (state === 'unknown') state = nativeModule() && selfTest() ? 'native' : 'js';
  if (state === 'native' && publicKey?.length === 32 && signature?.length === 64) {
    try {
      const answer = nativeVerify(message, signature, publicKey);
      if (answer !== null) return answer;
    } catch { /* tweetnacl below */ }
  }
  return nacl.sign.detached.verify(message, signature, publicKey);
}

function nativeSign(message, seed) {
  const answer = native.ed25519Sign(toB64(message), toB64(seed));
  if (typeof answer !== 'string') return null;
  const sig = fromB64(answer);
  return sig.length === 64 ? sig : null;
}

// Native signing is used only where native checking is (so its answers can be checked without a
// JavaScript verification, which costs more than the signature saved), and only if a signature it
// makes for the fixed case passes that check and a changed message doesn't. Android gives the very
// bytes tweetnacl gives; iPhone's are randomized, so the bytes are never compared.
function signSelfTest() {
  try {
    if (typeof native.ed25519Sign !== 'function') return false;
    const message = fromB64(CASE.msg);
    const pub = fromB64(CASE.pub);
    const sig = nativeSign(message, fromB64(CASE.seed));
    if (!sig) return false;
    const changedMessage = Uint8Array.from(message); changedMessage[0] ^= 1;
    return nativeVerify(message, sig, pub) === true && nativeVerify(changedMessage, sig, pub) === false;
  } catch {
    return false;
  }
}

/**
 * nacl.sign.detached, natively when this phone can: a 64-byte signature of message by secretKey
 * (tweetnacl's 64 bytes: the seed, then the public key). Never for the group ledger's own entries
 * and cards (GroupLedger, GroupState): those stay with tweetnacl, like their checks.
 */
export function signDetached(message, secretKey) {
  if (signState === 'unknown') signState = verifyMode() === 'native' && signSelfTest() ? 'native' : 'js';
  if (signState === 'native' && secretKey?.length === 64) {
    try {
      const sig = nativeSign(message, secretKey.subarray(0, 32));
      if (sig) return sig;
    } catch { /* tweetnacl below */ }
  }
  return nacl.sign.detached(message, secretKey);
}

/** Which way signatures are made on this phone (diagnostics, tests). */
export function signMode() {
  if (signState === 'unknown') signState = verifyMode() === 'native' && signSelfTest() ? 'native' : 'js';
  return signState;
}

/** Which way checks run on this phone (diagnostics, tests). */
export function verifyMode() {
  if (state === 'unknown') state = nativeModule() && selfTest() ? 'native' : 'js';
  return state;
}

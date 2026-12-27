/**
 * X25519 (key agreement), natively when the phone can.
 *
 * tweetnacl's scalar multiplication is the slow half of every handshake and sealed push on a phone
 * (Hermes has no JIT): one to make a key pair, one for the shared secret. modules/wasla-crypto
 * `x25519` / `x25519Public` do them in the platform's crypto (Android 13+, CryptoKit on iPhone),
 * synchronously, with the same bytes as tweetnacl: X25519 has one answer.
 *
 * Before the first use the native side must give the known answers for a fixed case; if it doesn't,
 * this run uses tweetnacl only. A native answer that isn't 32 bytes (an older Android, a key the
 * platform refuses, such as one that gives an all-zero secret) means tweetnacl for that call, so
 * callers see exactly what they saw before, the all-zero secret they refuse included.
 */
import nacl from 'tweetnacl';
import { fromB64, toB64 } from './encoding';

// Made once with tweetnacl: secret bytes i*7+3, the other side's secret i*11+5.
const CASE = {
  secret: 'AwoRGB8mLTQ7QklQV15lbHN6gYiPlp2kq7K5wMfO1dw=',
  pub: 'u1D/noKldM+/gg6X9g+5wUPsdBXPUU+M/Zjv9Z4FlhQ=',
  other: 'FO4OB/NOOhcDDG7s9m03BegNHhU/egyls0XoPOnWJkM=',
  shared: 'Mt+ndsFrN3RlZa/3AxtQTEII2aDksjB2oIhySar3tQ4=',
};

let native;
let state = 'unknown'; // 'unknown' | 'native' | 'js'

function nativeModule() {
  if (native !== undefined) return native;
  try {
    native = require('expo-modules-core').requireOptionalNativeModule('WaslaCrypto');
  } catch {
    native = null;
  }
  if (!native || typeof native.x25519 !== 'function' || typeof native.x25519Public !== 'function') native = null;
  return native;
}

/** Test hook: a stand-in for the native module (null = tweetnacl only). */
export function _setNativeForTests(module) {
  native = module && typeof module.x25519 === 'function' && typeof module.x25519Public === 'function' ? module : null;
  state = 'unknown';
}

const bytes32 = (answer) => {
  if (typeof answer !== 'string') return null;
  const out = fromB64(answer);
  return out.length === 32 ? out : null;
};

function selfTest() {
  try {
    const shared = bytes32(native.x25519(CASE.secret, CASE.other));
    const pub = bytes32(native.x25519Public(CASE.secret));
    return Boolean(shared && pub) && toB64(shared) === CASE.shared && toB64(pub) === CASE.pub;
  } catch {
    return false;
  }
}

/** Which way this phone computes (diagnostics, tests). */
export function mode() {
  if (state === 'unknown') state = nativeModule() && selfTest() ? 'native' : 'js';
  return state;
}

/** nacl.scalarMult(secretKey, publicKey): the 32-byte shared secret. */
export function sharedSecret(secretKey, publicKey) {
  if (mode() === 'native' && secretKey?.length === 32 && publicKey?.length === 32) {
    try {
      const out = bytes32(native.x25519(toB64(secretKey), toB64(publicKey)));
      if (out) return out;
    } catch { /* tweetnacl below */ }
  }
  return nacl.scalarMult(secretKey, publicKey);
}

/** nacl.box.keyPair(): a new random key pair { publicKey, secretKey }. */
export function keyPair() {
  if (mode() === 'native') {
    try {
      const secretKey = nacl.randomBytes(32);
      const publicKey = bytes32(native.x25519Public(toB64(secretKey)));
      if (publicKey) return { publicKey, secretKey };
    } catch { /* tweetnacl below */ }
  }
  return nacl.box.keyPair();
}

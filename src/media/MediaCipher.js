/**
 * The part of the app's database/MediaCipher that the protocol uses: AES-256-GCM under a
 * caller's key, base64(nonce(12) ‖ ciphertext ‖ tag). The app does the same natively when its
 * build can (the bytes are identical); this is the JavaScript path it falls back to.
 */
import { gcm } from '@noble/ciphers/aes';
import { toB64, fromB64 } from '../crypto/encoding';

export async function sealB64WithKey(key, body) {
  if (!(key instanceof Uint8Array) || key.length !== 32) throw new Error('Bad key');
  const nonce = new Uint8Array(12);
  globalThis.crypto.getRandomValues(nonce);
  const ct = gcm(key, nonce).encrypt(fromB64(body));
  const out = new Uint8Array(nonce.length + ct.length);
  out.set(nonce);
  out.set(ct, nonce.length);
  return toB64(out);
}

export async function openB64WithKey(key, sealed) {
  if (!(key instanceof Uint8Array) || key.length !== 32) throw new Error('Bad key');
  const raw = fromB64(sealed);
  if (raw.length < 12 + 16) throw new Error('Invalid data');
  return toB64(gcm(key, raw.subarray(0, 12)).decrypt(raw.subarray(12)));
}

/** The app hashes natively when it can; here always JavaScript (null = "hash it yourself"). */
export async function sha256TextNative() {
  return null;
}

/** The app's switch for its own tests (native off); nothing to switch here. */
export function _useJsForTests() {}

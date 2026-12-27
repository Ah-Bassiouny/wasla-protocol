/**
 * DeliveryKeyRecord — "this is my current delivery key", signed by its owner.
 *
 * The relay keeps one such record per user (see services/DeliveryKeyDirectory
 * and the relay's publish-delivery-key / get-delivery-key), so a contact can
 * seal a push to the right key without the two phones ever being online
 * together: after a restore from the 12 words the key is new, and the old way
 * (learning it in a handshake) left that phone unreachable by push.
 *
 * The record is public material: a public key, a time and a signature. The
 * relay can hand out an older record or none, never a key of its own, because
 * the signature is checked against the owner's Wasla ID (their identity key).
 *
 * The signed text has its own fixed label, like every other thing the
 * identity key signs. Must match deliveryKeyText in server/relay/createRelay.js.
 */
import { signDetached, verifyDetached } from './ed25519';
import { fromB64, toB64, utf8Encode as utf8 } from './encoding';

export const DELIVERY_KEY_SHAPE = /^[A-Za-z0-9+/]{43}=$/;

export function deliveryKeyText(id, key, ts) {
  return `wasla-delivery-key-v1|${id}|${key}|${ts}`;
}

/** { key, ts, sig } for our own key. */
export function signDeliveryKey({ id, key, ts, signingSecretKey }) {
  return { key, ts, sig: toB64(signDetached(utf8(deliveryKeyText(id, key, ts)), signingSecretKey)) };
}

/** True when `record` is a well-formed delivery key signed by `id`. */
export function verifyDeliveryKey(id, record) {
  try {
    if (!record || typeof record.key !== 'string' || !DELIVERY_KEY_SHAPE.test(record.key)) return false;
    if (!Number.isSafeInteger(record.ts) || record.ts <= 0 || typeof record.sig !== 'string' || record.sig.length > 120) return false;
    return verifyDetached(utf8(deliveryKeyText(id, record.key, record.ts)), fromB64(record.sig), fromB64(id));
  } catch {
    return false;
  }
}

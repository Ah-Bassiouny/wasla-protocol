/**
 * Safety numbers let two people confirm, in person or on a call, that nobody
 * sits between them. Both phones show the same 60 digits for the same pair of
 * identities, no matter which side computes it.
 */
import nacl from 'tweetnacl';
import { utf8Encode, fromB64, concatBytes } from './encoding';

const ITERATIONS = 2048;

function fingerprint(peerId) {
  const key = fromB64(peerId);
  let digest = concatBytes(utf8Encode('wasla-safety-v1'), key);
  for (let i = 0; i < ITERATIONS; i++) {
    digest = nacl.hash(concatBytes(digest, key));
  }
  const groups = [];
  for (let i = 0; i < 6; i++) {
    const chunk = digest.slice(i * 5, i * 5 + 5);
    const value = chunk.reduce((acc, b) => acc * 256 + b, 0) % 100000;
    groups.push(String(value).padStart(5, '0'));
  }
  return groups;
}

export function computeSafetyNumber(idA, idB) {
  const [first, second] = [idA, idB].sort();
  return [...fingerprint(first), ...fingerprint(second)];
}

export function formatSafetyNumber(groups) {
  const rows = [];
  for (let i = 0; i < groups.length; i += 4) rows.push(groups.slice(i, i + 4).join('  '));
  return rows.join('\n');
}

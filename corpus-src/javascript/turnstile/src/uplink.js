/**
 * Key agreement with the league office.
 *
 * Admission records name people and stay sensitive for years, so the link runs
 * a post-quantum KEM and a curve exchange side by side.
 */

import { webcrypto } from 'node:crypto';

const { subtle } = webcrypto;

/** Generate both private halves for one connection. */
export async function open() {
  const kem = await subtle.generateKey({ name: 'ML-KEM-768' }, false, ['encapsulateBits', 'decapsulateBits']); //@PS js2-l1-mlkem|ML-KEM-768|1|algorithm|post-quantum half of the league office link, through Web Crypto
  const curve = await subtle.generateKey({ name: 'X25519' }, false, ['deriveBits']); //@PS js2-l1-x25519|ECDH-X25519|1|algorithm|classical half of the league office link, through Web Crypto

  return {
    /** What the stand sends the league office: both public halves. */
    async offer() {
      const halves = await Promise.all([
        subtle.exportKey('raw-public', kem.publicKey),
        subtle.exportKey('raw-public', curve.publicKey),
      ]);
      return Buffer.concat(halves.map((half) => Buffer.from(half)));
    },
  };
}

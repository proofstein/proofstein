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
  const kem = await subtle.generateKey({ name: 'ML-KEM-768' }, false, ['encapsulateBits', 'decapsulateBits']);
  const curve = await subtle.generateKey({ name: 'X25519' }, false, ['deriveBits']);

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

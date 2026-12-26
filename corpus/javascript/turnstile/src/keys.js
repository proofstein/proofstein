/**
 * Long-lived keys of one stand.
 *
 * Tickets reissued at the gate are signed with Ed25519. The P-384 key
 * identifies the stand to the club office, and the RSA key signs settlement
 * files for the payment terminals.
 */

import { webcrypto } from 'node:crypto';

const { subtle } = webcrypto;
const USES = ['sign', 'verify'];

/** Build a fresh key ring. Production stands load theirs from keys/. */
export async function generate() {
  const tickets = await subtle.generateKey({ name: 'Ed25519' }, false, USES);
  const office = await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-384' }, false, USES);
  const terminals = await subtle.generateKey(
    { name: 'RSA-PSS', modulusLength: 3072, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
    false,
    USES,
  );
  return { tickets, office, terminals };
}

/** Sign a ticket reissued at the gate. */
export async function signTicket(ring, ticket) {
  return Buffer.from(await subtle.sign('Ed25519', ring.tickets.privateKey, ticket));
}

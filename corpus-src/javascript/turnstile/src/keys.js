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
  const tickets = await subtle.generateKey({ name: 'Ed25519' }, false, USES); //@PS js2-l1-ed25519|Ed25519|1|algorithm|ticket signing key, through Web Crypto
  const office = await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-384' }, false, USES); //@PS js2-l1-ecdsa|ECDSA-P384|1|algorithm|club office identity key, through Web Crypto
  const terminals = await subtle.generateKey(
    { name: 'RSA-PSS', modulusLength: 3072, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, //@PS js2-l1-rsapss|RSA-PSS-3072|1|algorithm|payment terminal settlement key, through Web Crypto
    false,
    USES,
  );
  return { tickets, office, terminals };
}

/** Sign a ticket reissued at the gate. */
export async function signTicket(ring, ticket) {
  return Buffer.from(await subtle.sign('Ed25519', ring.tickets.privateKey, ticket));
}

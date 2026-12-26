/**
 * References and exports for the admission journal.
 *
 * The crypto imports are aliased because the journal has changed both of them
 * once already and the call sites were left alone.
 */

import {
  createCipheriv as openStream, //@PS +js2-l2-chacha
  createHash as digestOf, //@PS +js2-l2-sha512
  randomBytes,
} from 'node:crypto';

/** Return the name an admission is filed under. */
export function of(admission) {
  return digestOf('sha512').update(admission).digest('hex'); //@PS js2-l2-sha512|SHA-512|2|algorithm|aliased import: createHash imported as digestOf
}

/** Seal an export for the auditor, whose tablet has no AES instructions. */
export function sealExport(secret, body) {
  const nonce = randomBytes(12);
  const stream = openStream('chacha20-poly1305', secret, nonce, { authTagLength: 16 }); //@PS js2-l2-chacha|ChaCha20-Poly1305|2|algorithm|aliased import: createCipheriv imported as openStream
  const sealed = Buffer.concat([stream.update(body), stream.final()]);
  return Buffer.concat([nonce, sealed, stream.getAuthTag()]);
}

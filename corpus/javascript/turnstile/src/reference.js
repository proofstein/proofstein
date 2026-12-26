/**
 * References and exports for the admission journal.
 *
 * The crypto imports are aliased because the journal has changed both of them
 * once already and the call sites were left alone.
 */

import {
  createCipheriv as openStream,
  createHash as digestOf,
  randomBytes,
} from 'node:crypto';

/** Return the name an admission is filed under. */
export function of(admission) {
  return digestOf('sha512').update(admission).digest('hex');
}

/** Seal an export for the auditor, whose tablet has no AES instructions. */
export function sealExport(secret, body) {
  const nonce = randomBytes(12);
  const stream = openStream('chacha20-poly1305', secret, nonce, { authTagLength: 16 });
  const sealed = Buffer.concat([stream.update(body), stream.final()]);
  return Buffer.concat([nonce, sealed, stream.getAuthTag()]);
}

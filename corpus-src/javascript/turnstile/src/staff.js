/**
 * Steward PINs.
 */

import { randomBytes, scryptSync } from 'node:crypto';

const SALT_BYTES = 16;

/** Return the stored record for a PIN: the salt, then the stretched PIN. */
export function enrolSteward(pin) {
  const salt = randomBytes(SALT_BYTES);
  return Buffer.concat([salt, scryptSync(pin, salt, 32, { N: 16384, r: 8, p: 1 })]); //@PS js2-l1-scrypt|scrypt|1|algorithm|steward PIN hash
}

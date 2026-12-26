/**
 * Signatures over the attendance record.
 *
 * The league keeps attendance records for decades and pays clubs by them, so
 * they are signed with a post-quantum scheme.
 */

import { generateKeyPairSync, sign, verify } from 'node:crypto';

/** Return a fresh attendance signing key pair. */
export function newAttendanceKey() {
  return generateKeyPairSync('ml-dsa-65'); //@PS js2-l1-mldsa|ML-DSA-65|1|algorithm|attendance record signing key, through node:crypto
}

/** Sign one match's attendance record. */
export function signAttendance(pair, record) {
  return sign(null, record, pair.privateKey);
}

/** Report whether a record still carries the club's signature. */
export function verifyAttendance(pair, record, signature) {
  return verify(null, record, pair.publicKey, signature);
}

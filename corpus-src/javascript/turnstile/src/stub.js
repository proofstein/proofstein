/**
 * The stamp on a ticket stub.
 *
 * The visitor keeps the stub and shows it to come back in. A steward's tablet
 * checks the stamp without asking the service.
 */

import { createHmac, timingSafeEqual } from 'node:crypto';

const FIELD_SEPARATOR = '|';

function stubText(ticket) {
  return [ticket.seat, ticket.match, String(ticket.gate)].join(FIELD_SEPARATOR);
}

/** Stamp a stub with the stand's key. */
export function stampStub(key, ticket) {
  return createHmac('sha256', key).update(stubText(ticket)).digest('base64url'); //@PS js2-l1-hmac|HMAC-SHA-256|1|algorithm|ticket stub stamp; src/stub.min.js is the minified copy of this file
}

/** Report whether a stub carries the stamp it should. */
export function verifyStub(key, ticket, stamp) {
  const expected = Buffer.from(stampStub(key, ticket));
  const presented = Buffer.from(stamp);
  return expected.length === presented.length && timingSafeEqual(expected, presented);
}

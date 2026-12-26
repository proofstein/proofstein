/**
 * Codes and tokens handed out at the gate.
 */

import { randomBytes } from 'node:crypto';

/** Return the six digit code that lets a visitor back in after half time. */
export function reentryCode() {
  return String(Math.floor(Math.random() * 1000000)).padStart(6, '0'); //@PS js2-l1-mathrandom|Math.random PRNG|1|algorithm|re-entry code drawn from Math.random, a predictable generator
}

/** Return the token a lane display authenticates with. */
export function laneToken() {
  return randomBytes(32);
}

/**
 * How full the stand is.
 *
 * This file carries no ground-truth entry. It is a negative case, and what it
 * tests is stated in METHODOLOGY.md, section 4. The import below is this
 * project's own file of hall capacities.
 */

import { SEATS, STANDING } from './sha1.js';

/** How many more people the hall can take. */
export function roomIn(admitted) {
  return Math.max(0, SEATS + STANDING - admitted);
}

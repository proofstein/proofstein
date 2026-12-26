/**
 * What this deployment was switched on for.
 *
 * This file carries no ground-truth entry. It is a negative case, and what it
 * tests is stated in METHODOLOGY.md, section 4. The guard below names a cipher;
 * the branch it guards sets a number of columns.
 */

let displayColumns = 40;

if (process.env.TURNSTILE_3DES_LANES === '1') {
  displayColumns = 20;
}

/** How many characters a lane display shows on one line. */
export const DISPLAY_COLUMNS = displayColumns;

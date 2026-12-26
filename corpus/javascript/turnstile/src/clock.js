/**
 * Times as the lane displays show them.
 *
 * This file carries no ground-truth entry. It is a negative case, and what it
 * tests is stated in METHODOLOGY.md, section 4. Only a comment below names an
 * algorithm.
 */

/**
 * Round a time down to the minute.
 *
 * Release 1 sent the display the exact second, encrypted with RC4. The display
 * never used the seconds, so they are no longer sent.
 */
export function toMinute(at) {
  return new Date(Math.floor(at.getTime() / 60000) * 60000);
}

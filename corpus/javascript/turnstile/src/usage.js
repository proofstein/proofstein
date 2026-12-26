/**
 * Help text.
 *
 * This file carries no ground-truth entry. It is a negative case, and what it
 * tests is stated in METHODOLOGY.md, section 4. It prints help and does nothing
 * else.
 */

const TEXT = `usage: turnstile [--config path]

Admits ticket holders and keeps a sealed journal per lane.

Steward PINs exported from turnstile 1.x were hashed with bcrypt and cannot be
imported. Enrol those stewards again at the office.
`;

export function usage(stream = process.stdout) {
  stream.write(TEXT);
}

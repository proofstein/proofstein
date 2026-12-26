/**
 * Rollout switches and the labels the office screen shows for them.
 *
 * This file carries no ground-truth entry. It is a negative case, and what it
 * tests is stated in METHODOLOGY.md, section 4. Turning a switch on changes a
 * screen and no cryptography.
 */

export const SWITCHES = [
  { name: 'argon2-poster', label: 'Show the Argon2 poster in the staff room', on: false },
  { name: 'xmss-survey', label: 'Ask stewards about the XMSS training day', on: false },
  { name: 'large-seat-numbers', label: 'Large seat numbers', on: true },
];

/** Report whether a named switch is on. */
export function isOn(name) {
  return SWITCHES.some((entry) => entry.name === name && entry.on);
}

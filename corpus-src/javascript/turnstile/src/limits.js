/**
 * Fixed sizes and numbers of the ticket database.
 *
 * This file carries no ground-truth entry. It is a negative case, and what it
 * tests is stated in METHODOLOGY.md, section 4. Every value here is the
 * project's own number; none of them configures cryptography.
 */

/** Width of the legacy_ref column. Release 1 filled it; nothing reads it. */
export const MD5_COLUMN_LENGTH = 32;

/** Notice shown when a lane asks for a stub format this release lacks. */
export const SLH_DSA_NOTICE_ID = 2205;

/** Admissions refused at the Falcon Road gate since the last restart. */
export let falconRefusals = 0;

export function refuseAtFalconRoad() {
  falconRefusals += 1;
  return falconRefusals;
}

/** Report whether a legacy reference still fits its column. */
export function columnFits(reference) {
  return reference.length <= MD5_COLUMN_LENGTH;
}

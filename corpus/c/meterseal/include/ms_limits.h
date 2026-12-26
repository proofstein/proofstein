/*
 * Fixed sizes and numbers of the meter's register map.
 *
 * This file carries no ground-truth entry. It is a negative case, and what it
 * tests is stated in METHODOLOGY.md, section 4. Every value here is the
 * project's own number; none of them configures cryptography.
 */

#ifndef MS_LIMITS_H
#define MS_LIMITS_H

/* Width of the register that held an image reference before release 3. */
#define MS_SHA1_REGISTER_LEN 40

/* Slot the installer writes a planned signature change into; always empty. */
#define MS_XMSS_SLOT_ID 12

/* Meters allotted to the Kyber Road substation. */
#define MS_KYBER_METER_COUNT 48

#endif /* MS_LIMITS_H */

/*
 * Meter data layout, revision 5.
 *
 * This file carries no ground-truth entry. It is a negative case, and what it
 * tests is stated in METHODOLOGY.md, section 4. The file is named after the
 * layout revision; it hashes nothing.
 */

#ifndef MS_MD5_H
#define MS_MD5_H

struct ms_day_layout {
	unsigned int peak_from;
	unsigned int peak_until;
};

static const struct ms_day_layout ms_day = { 7, 20 };

#endif /* MS_MD5_H */

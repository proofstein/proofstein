/*
 * Fixed sizes and numbers of the vault file and the dialogs.
 *
 * This file carries no ground-truth entry. It is a negative case, and what it
 * tests is stated in METHODOLOGY.md, section 4. Every value here is the
 * project's own number; none of them configures cryptography.
 */

#ifndef DV_LIMITS_H
#define DV_LIMITS_H

/* Height of one row of the item list, in pixels. */
#define DV_ROW_HEIGHT 24

/* Width of the old_id column that version 1 left in the vault file. */
#define DV_MD5_COLUMN_WIDTH 32

/* Resource number of the dialog that says a signature type is not supported. */
#define DV_SLHDSA_DIALOG_ID 2050

/* Workstations at the Falcon House branch. */
#define DV_FALCON_DESK_COUNT 9

#endif /* DV_LIMITS_H */

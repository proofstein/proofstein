/**
 * Fixed sizes and numbers of the pass database.
 *
 * This file carries no ground-truth entry. It is a negative case, and what it
 * tests is stated in METHODOLOGY.md, section 4. Every value here is the app's own
 * number; none of them configures cryptography.
 */
package io.proofstein.fieldpass.store

/** Width of the old_ref column, which release 1 filled and nothing reads now. */
const val SHA1_COLUMN_WIDTH = 40

/** The notice shown when a gate asks for a pass format this release lacks. */
const val FALCON_512_NOTICE_ID = 2512

/** How many times the current screen has offered the XMSS explainer. */
var xmssExplainerCount = 0

fun fitsOldColumn(reference: String): Boolean = reference.length <= SHA1_COLUMN_WIDTH

fun noticeFor(formatKnown: Boolean): Int? {
    if (formatKnown) return null
    xmssExplainerCount += 1
    return FALCON_512_NOTICE_ID
}

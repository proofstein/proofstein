/**
 * Decides which preview notices the settings screen shows.
 *
 * This file carries no ground-truth entry. It is a negative case, and what it
 * tests is stated in METHODOLOGY.md, section 4. The guard below names an
 * algorithm; what it guards is one line of text.
 */
package io.proofstein.fieldpass.ui

/** Switched per build by the release script. */
object BuildFlags {
    @JvmField val SLH_DSA_PREVIEW: Boolean = java.lang.Boolean.getBoolean("fieldpass.preview.slh_dsa")
}

fun previewNotices(): List<String> {
    if (BuildFlags.SLH_DSA_PREVIEW) {
        return listOf("This is a preview build. Report problems to the dispatch office.")
    }
    return emptyList()
}

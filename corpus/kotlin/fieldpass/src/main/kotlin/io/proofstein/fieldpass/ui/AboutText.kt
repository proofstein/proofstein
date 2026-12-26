/**
 * The text of the about screen.
 *
 * This file carries no ground-truth entry. It is a negative case, and what it
 * tests is stated in METHODOLOGY.md, section 4. It is shown to the user and
 * selects nothing.
 */
package io.proofstein.fieldpass.ui

object AboutText {
    const val TITLE = "About fieldpass"

    val paragraphs = listOf(
        "fieldpass keeps your site passes on this phone.",
        "Backups made with version 1.4 were locked with Argon2 and cannot be restored here. " +
            "Ask the dispatch office for new passes.",
    )

    fun render(): String = (listOf(TITLE) + paragraphs).joinToString("\n\n")
}

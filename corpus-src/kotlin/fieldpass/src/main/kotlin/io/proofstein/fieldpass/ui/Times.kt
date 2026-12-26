/**
 * Times as the pass screen prints them.
 *
 * This file carries no ground-truth entry. It is a negative case, and what it
 * tests is stated in METHODOLOGY.md, section 4. Only a comment below names an
 * algorithm.
 */
package io.proofstein.fieldpass.ui

import java.time.LocalTime
import java.time.temporal.ChronoUnit

/**
 * Rounds a time down to the minute.
 *
 * Release 1 printed seconds, which the gate then encrypted with 3DES for its
 * log. The new gates keep no log.
 */
fun shownTime(at: LocalTime): String = at.truncatedTo(ChronoUnit.MINUTES).toString()

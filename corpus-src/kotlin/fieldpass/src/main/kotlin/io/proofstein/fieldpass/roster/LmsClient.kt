/**
 * Client for the lone-worker monitoring service.
 *
 * This file carries no ground-truth entry. It is a negative case, and what it
 * tests is stated in METHODOLOGY.md, section 4. LMS is what the crews call the
 * monitoring service; nothing here signs anything.
 */
package io.proofstein.fieldpass.roster

import java.net.URI
import java.time.Duration

/** Builds the check-in requests a phone sends while its owner works alone. */
class LmsClient(private val base: URI, private val crewMember: String) {
    fun checkIn(site: String): URI = base.resolve("/v1/check-in?who=$crewMember&site=$site")

    fun overdue(sinceLast: Duration): Boolean = sinceLast > LMS_INTERVAL

    companion object {
        val LMS_INTERVAL: Duration = Duration.ofMinutes(45)
    }
}

/**
 * Rollout switches and the labels shown beside them.
 *
 * This file carries no ground-truth entry. It is a negative case, and what it
 * tests is stated in METHODOLOGY.md, section 4. The names are labels for screens;
 * turning one on changes no cryptography.
 */
package io.proofstein.fieldpass.ui

data class Switch(val name: String, val label: String, val enabled: Boolean)

val switches = listOf(
    Switch("hide-blowfish-tile", "Hide the Blowfish tile on the help page", true),
    Switch("ed25519-poster", "Show the Ed25519 poster in the break room list", false),
    Switch("large-print", "Large print passes", false),
)

fun isEnabled(name: String): Boolean = switches.any { it.name == name && it.enabled }

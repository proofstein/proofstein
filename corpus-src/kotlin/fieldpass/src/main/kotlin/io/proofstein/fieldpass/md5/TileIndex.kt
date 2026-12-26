/**
 * Site map tiles, drawing set M, division 5.
 *
 * This file carries no ground-truth entry. It is a negative case, and what it
 * tests is stated in METHODOLOGY.md, section 4. The package is named after the
 * drawing set; it hashes nothing.
 */
package io.proofstein.fieldpass.md5

class TileIndex(private val columns: Int) {
    fun tileAt(x: Int, y: Int): Int = y * columns + x
}

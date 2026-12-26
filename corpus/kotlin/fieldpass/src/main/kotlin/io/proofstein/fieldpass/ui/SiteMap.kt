/**
 * The site map screen.
 *
 * This file carries no ground-truth entry. It is a negative case, and what it
 * tests is stated in METHODOLOGY.md, section 4. The import below is this app's own
 * package of map tiles.
 */
package io.proofstein.fieldpass.ui

import io.proofstein.fieldpass.md5.TileIndex

private const val TILE_PIXELS = 256
private const val MAP_COLUMNS = 16

fun tileUnder(xPixels: Int, yPixels: Int): Int =
    TileIndex(MAP_COLUMNS).tileAt(xPixels / TILE_PIXELS, yPixels / TILE_PIXELS)

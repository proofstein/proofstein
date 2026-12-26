/**
 * Pass stores.
 *
 * Stores are resolved by the name in the config file, so adding one does not
 * mean touching the entry point.
 */
package io.proofstein.fieldpass.store

import io.proofstein.fieldpass.crypto.Envelope

interface PassStore {
    fun put(reference: String, pass: ByteArray)

    fun get(reference: String): ByteArray?
}

/** A store that seals every pass before it is written. */
class SealedStore(private val dataKey: ByteArray) : PassStore {
    private val items = HashMap<String, ByteArray>()

    override fun put(reference: String, pass: ByteArray) {
        items[reference] = Envelope.seal(dataKey, pass, reference.toByteArray())
    }

    override fun get(reference: String): ByteArray? =
        items[reference]?.let { Envelope.open(dataKey, it, reference.toByteArray()) }
}

private val storeTable: Map<String, (ByteArray) -> PassStore> = mapOf(
    "sealed-memory" to ::SealedStore,
    "sealed-spool" to ::SealedStore,
)

/** Resolves a store by config name. */
fun openStore(name: String, dataKey: ByteArray): PassStore {
    val factory = requireNotNull(storeTable[name]) { "store: unknown store $name" }
    return factory(dataKey)
}

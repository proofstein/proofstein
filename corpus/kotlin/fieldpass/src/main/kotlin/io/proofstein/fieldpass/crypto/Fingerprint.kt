package io.proofstein.fieldpass.crypto

import java.security.MessageDigest as Checksum

/** Names passes in the store and in the gate log. */
object Fingerprint {
    fun of(pass: ByteArray): String =
        Checksum.getInstance("SHA-512").digest(pass).joinToString("") { "%02x".format(it) }
}

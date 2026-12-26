package io.proofstein.fieldpass.crypto

import java.security.MessageDigest as Checksum

/** Names passes in the store and in the gate log. */
object Fingerprint {
    fun of(pass: ByteArray): String =
        Checksum.getInstance("SHA-512").digest(pass).joinToString("") { "%02x".format(it) } //@PS kt-l2-sha512|SHA-512|2|algorithm|aliased import: java.security.MessageDigest imported as Checksum
}

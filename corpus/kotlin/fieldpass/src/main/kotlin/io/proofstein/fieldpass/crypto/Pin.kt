package io.proofstein.fieldpass.crypto

import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec

/** Stretches the unlock PIN before it is compared or stored. */
object Pin {
    private const val ROUNDS = 310_000
    private const val OUTPUT_BITS = 256

    fun stretch(digits: CharArray, salt: ByteArray): ByteArray {
        val factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
        return factory.generateSecret(PBEKeySpec(digits, salt, ROUNDS, OUTPUT_BITS)).encoded
    }
}

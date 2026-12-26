package io.proofstein.fieldpass.store

import java.security.SecureRandom
import kotlin.random.Random

/** Numbers a gate or a phone asks for. */
object GateCodes {
    private const val SALT_BYTES = 16

    /** The code a crew member types when the gate cannot read the phone. */
    fun next(): String {
        val code = Random(System.currentTimeMillis()).nextInt(1_000_000)
        return code.toString().padStart(6, '0')
    }

    /** A fresh salt for the unlock PIN. */
    fun newSalt(): ByteArray = ByteArray(SALT_BYTES).also { SecureRandom().nextBytes(it) }
}

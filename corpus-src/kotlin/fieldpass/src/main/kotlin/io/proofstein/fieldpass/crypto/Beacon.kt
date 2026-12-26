package io.proofstein.fieldpass.crypto

import org.bouncycastle.crypto.modes.ChaCha20Poly1305 as BeaconCipher //@PS +kt-l2-chacha
import org.bouncycastle.crypto.params.KeyParameter
import org.bouncycastle.crypto.params.ParametersWithIV
import java.security.SecureRandom

/**
 * Sealing for the short-range beacon a phone sends to a gate.
 *
 * The cipher import is aliased because the beacon format has changed cipher once
 * already and the call sites should not notice the next time.
 */
object Beacon {
    private const val NONCE_BYTES = 12

    fun seal(key: ByteArray, message: ByteArray): ByteArray {
        val nonce = ByteArray(NONCE_BYTES).also { SecureRandom().nextBytes(it) }
        val cipher = BeaconCipher() //@PS kt-l2-chacha|ChaCha20-Poly1305|2|algorithm|aliased import: Bouncy Castle ChaCha20Poly1305 imported as BeaconCipher
        cipher.init(true, ParametersWithIV(KeyParameter(key), nonce))
        val sealed = ByteArray(cipher.getOutputSize(message.size))
        val written = cipher.processBytes(message, 0, message.size, sealed, 0)
        cipher.doFinal(sealed, written)
        return nonce + sealed
    }
}

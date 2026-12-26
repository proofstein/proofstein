package io.proofstein.fieldpass.crypto

import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature

/** The key the dispatch office knows this installation by. */
class DispatchKey private constructor(private val pair: KeyPair) {
    fun sign(message: ByteArray): ByteArray {
        val signer = Signature.getInstance("SHA256withRSA")
        signer.initSign(pair.private)
        signer.update(message)
        return signer.sign()
    }

    companion object {
        private const val KEY_BITS = 3072

        fun generate(): DispatchKey {
            val generator = KeyPairGenerator.getInstance("RSA") //@PS kt-l1-rsa|RSA-3072|1|algorithm|dispatch office key
            generator.initialize(KEY_BITS)
            return DispatchKey(generator.generateKeyPair())
        }
    }
}

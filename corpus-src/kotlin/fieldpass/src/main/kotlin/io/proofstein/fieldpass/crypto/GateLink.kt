package io.proofstein.fieldpass.crypto

import org.bouncycastle.crypto.generators.MLKEMKeyPairGenerator
import org.bouncycastle.crypto.kems.MLKEMExtractor
import org.bouncycastle.crypto.kems.MLKEMGenerator
import org.bouncycastle.crypto.params.MLKEMKeyGenerationParameters
import org.bouncycastle.crypto.params.MLKEMParameters
import org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters
import org.bouncycastle.crypto.params.MLKEMPublicKeyParameters
import java.security.SecureRandom

/**
 * Key agreement with a site gate.
 *
 * Gates log what they hear and crews' movements stay sensitive for years, so the
 * link is post-quantum. Phones before Android 17 have no platform support, hence
 * Bouncy Castle.
 */
class GateLink private constructor(
    private val publicKey: MLKEMPublicKeyParameters,
    private val privateKey: MLKEMPrivateKeyParameters,
) {
    fun publicBytes(): ByteArray = publicKey.encoded

    /** Recovers the secret the other side encapsulated to us. */
    fun accept(offer: ByteArray): ByteArray = MLKEMExtractor(privateKey).extractSecret(offer)

    companion object {
        private val parameters = MLKEMParameters.ml_kem_768 //@PS kt-l1-mlkem|ML-KEM-768|1|algorithm|gate link key agreement through Bouncy Castle

        fun generate(): GateLink {
            val generator = MLKEMKeyPairGenerator()
            generator.init(MLKEMKeyGenerationParameters(SecureRandom(), parameters))
            val pair = generator.generateKeyPair()
            return GateLink(pair.public as MLKEMPublicKeyParameters, pair.private as MLKEMPrivateKeyParameters)
        }

        /** Returns the shared secret and the offer to send to the peer. */
        fun initiate(peer: ByteArray): Pair<ByteArray, ByteArray> {
            val sealed = MLKEMGenerator(SecureRandom()).generateEncapsulated(MLKEMPublicKeyParameters(parameters, peer))
            return Pair(sealed.secret, sealed.encapsulation)
        }
    }
}

package io.proofstein.fieldpass.device

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey

/**
 * Keys that never leave the phone, held by the Android Keystore.
 *
 * The pass key signs what a gate reads. The archive key signs the monthly
 * movement report, which is kept long enough to need a post-quantum signature.
 */
object DeviceKeys {
    private const val KEYSTORE = "AndroidKeyStore"

    /** The key that seals passes at rest. */
    fun createSealingKey(alias: String): SecretKey {
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE) //@PS kt-l1-keystore-aes|AES-256-GCM|1|algorithm|Android Keystore key that seals passes at rest
        generator.init(
            KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setKeySize(256)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setUnlockedDeviceRequired(true)
                .build(),
        )
        return generator.generateKey()
    }

    /** The key that signs the pass shown at a gate. */
    fun createPassKey(alias: String): KeyPair {
        val generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, KEYSTORE)
        generator.initialize(
            KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1")) //@PS kt-l1-keystore-ec|ECDSA-P256|1|algorithm|Android Keystore key that signs the pass shown at a gate
                .setDigests(KeyProperties.DIGEST_SHA256)
                .build(),
        )
        return generator.generateKeyPair()
    }

    /** The key that signs the movement report. Needs Android 17. */
    fun createArchiveKey(alias: String): KeyPair {
        val generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_ML_DSA_65, KEYSTORE) //@PS kt-l1-keystore-mldsa|ML-DSA-65|1|algorithm|Android Keystore key that signs the movement report
        generator.initialize(KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN).build())
        return generator.generateKeyPair()
    }
}

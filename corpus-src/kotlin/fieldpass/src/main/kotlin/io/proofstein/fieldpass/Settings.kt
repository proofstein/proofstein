package io.proofstein.fieldpass

import java.io.File
import java.util.Properties

/** The subset of config/fieldpass.properties the app uses. */
data class Settings(
    val store: String,
    val passCipher: String,
    val passSignature: String,
    val gateKeyAgreement: String,
    val beaconCipher: String,
    val referenceHash: String,
) {
    companion object {
        fun load(path: String): Settings {
            val values = Properties()
            File(path).reader().use { values.load(it) }
            fun value(key: String) = values.getProperty(key, "").trim()
            return Settings(
                store = value("passes.store"),
                passCipher = value("crypto.pass_cipher"),
                passSignature = value("crypto.pass_signature"),
                gateKeyAgreement = value("crypto.gate_key_agreement"),
                beaconCipher = value("crypto.beacon_cipher"),
                referenceHash = value("references.hash"),
            )
        }
    }
}

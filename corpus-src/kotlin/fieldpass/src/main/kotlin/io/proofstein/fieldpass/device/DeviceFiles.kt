@file:Suppress("DEPRECATION")

package io.proofstein.fieldpass.device

import android.content.Context
import androidx.security.crypto.EncryptedFile
import androidx.security.crypto.MasterKey
import java.io.File

/** Files the app keeps on the phone, written through AndroidX Security. */
class DeviceFiles(private val context: Context) {
    private val masterKey: MasterKey by lazy {
        MasterKey.Builder(context)
            .setKeyScheme(MasterKey.KeyScheme.AES256_GCM) //@PS kt-l1-masterkey|AES-256-GCM|1|algorithm|AndroidX Security master key scheme
            .build()
    }

    /** Writes the crew roster so that only this app can read it back. */
    fun writeRoster(roster: ByteArray) {
        val target = File(context.filesDir, "roster.bin")
        val scheme = EncryptedFile.FileEncryptionScheme.AES256_GCM_HKDF_4KB //@PS kt-l1-encrypted-file|AES-256-GCM|1|algorithm|AndroidX Security EncryptedFile scheme for the crew roster
        EncryptedFile.Builder(context, target, masterKey, scheme).build().openFileOutput().use { it.write(roster) }
    }
}

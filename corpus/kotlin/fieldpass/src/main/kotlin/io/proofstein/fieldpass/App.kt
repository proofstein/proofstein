/**
 * fieldpass entry point for the desktop check.
 *
 * Runs everything that does not need a phone: settings, sealing, the gate link
 * and the dispatch key.
 */
package io.proofstein.fieldpass

import io.proofstein.fieldpass.crypto.Beacon
import io.proofstein.fieldpass.crypto.DispatchKey
import io.proofstein.fieldpass.crypto.Fingerprint
import io.proofstein.fieldpass.crypto.GateLink
import io.proofstein.fieldpass.crypto.Pin
import io.proofstein.fieldpass.store.GateCodes
import io.proofstein.fieldpass.store.openStore
import java.security.SecureRandom
import kotlin.system.exitProcess

private const val DEFAULT_CONFIG = "config/fieldpass.properties"

fun main(args: Array<String>) {
    val settings = Settings.load(args.firstOrNull() ?: DEFAULT_CONFIG)

    val dataKey = ByteArray(32).also { SecureRandom().nextBytes(it) }
    val store = openStore(settings.store, dataKey)

    val pass = "crew=17 site=quarry-north valid=2027-03-01".toByteArray()
    val reference = Fingerprint.of(pass)
    store.put(reference, pass)
    if (!store.get(reference).contentEquals(pass)) {
        System.err.println("fieldpass: a stored pass did not open")
        exitProcess(1)
    }

    val gate = GateLink.generate()
    val (gateSecret, offer) = GateLink.initiate(gate.publicBytes())
    if (!gate.accept(offer).contentEquals(gateSecret)) {
        System.err.println("fieldpass: gate link secrets differ")
        exitProcess(1)
    }

    val beacon = Beacon.seal(gateSecret, reference.toByteArray())
    val signature = DispatchKey.generate().sign(pass)
    val pin = Pin.stretch("2580".toCharArray(), GateCodes.newSalt())

    println(
        "fieldpass ready store=${settings.store} cipher=${settings.passCipher} " +
            "reference=${reference.take(12)} beacon=${beacon.size}B offer=${offer.size}B " +
            "sig=${signature.size}B pin=${pin.size}B code=${GateCodes.next()}",
    )
}

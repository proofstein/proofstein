// Signatures.
//
// A proof of delivery is evidence for as long as a claim can be raised, so it is
// signed with ML-DSA. A manifest is worthless by the evening and carries the
// shorter Ed25519 signature.

#include "courierd.hpp"

#include <botan/ed25519.h>
#include <botan/ml_dsa.h>
#include <botan/pubkey.h>
#include <botan/system_rng.h>

namespace courierd {

using ManifestKey = Botan::Ed25519_PrivateKey;

Bytes sign_proof(View proof) {
	auto &rng = Botan::system_rng();
	const Botan::ML_DSA_PrivateKey key(rng, Botan::ML_DSA_Mode::ML_DSA_6x5);
	Botan::PK_Signer signer(key, rng, "");
	return signer.sign_message(proof, rng);
}

Bytes sign_manifest(View manifest) {
	auto &rng = Botan::system_rng();
	const ManifestKey key(rng);
	Botan::PK_Signer signer(key, rng, "Pure");
	return signer.sign_message(manifest, rng);
}

}  // namespace courierd

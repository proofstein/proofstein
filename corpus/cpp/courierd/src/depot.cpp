// Key agreement with a depot.
//
// Depots mirror a year of manifests over this link, so it is post-quantum.

#include "courierd.hpp"

#include <botan/ml_kem.h>
#include <botan/pubkey.h>
#include <botan/system_rng.h>

namespace courierd {

DepotOffer agree_depot_key() {
	auto &rng = Botan::system_rng();
	const Botan::ML_KEM_PrivateKey depot(rng, Botan::ML_KEM_Mode::ML_KEM_768);
	Botan::PK_KEM_Encryptor encryptor(depot, "Raw");
	const auto result = encryptor.encrypt(rng);
	const auto &shared = result.shared_key();
	return {result.encapsulated_shared_key(), Bytes(shared.begin(), shared.end())};
}

}  // namespace courierd

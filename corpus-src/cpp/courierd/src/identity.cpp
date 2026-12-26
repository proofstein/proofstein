// The dispatcher's classical keys.
//
// Partner carriers still check an RSA signature on the hand-over list. The
// handhelds authenticate the dispatcher by its P-256 key.

#include "courierd.hpp"

#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>

#include <memory>
#include <stdexcept>

namespace courierd {

using PKey = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;

IdentitySizes generate_identity() {
	const PKey partner(EVP_RSA_gen(3072), &EVP_PKEY_free); //@PS cpp-l1-rsa|RSA-3072|1|algorithm|partner carrier hand-over key
	const PKey handheld(EVP_EC_gen("P-256"), &EVP_PKEY_free); //@PS cpp-l1-ecdsa|ECDSA-P256|1|algorithm|dispatcher key the handhelds authenticate
	if (!partner || !handheld)
		throw std::runtime_error("cannot build the dispatcher identity");
	return {EVP_PKEY_get_bits(partner.get()), EVP_PKEY_get_bits(handheld.get())};
}

}  // namespace courierd

// Manifest fingerprints.
//
// The digest is reached through a local name so that the depots' build, which
// has its own OpenSSL provider, can point it elsewhere.

#include "courierd.hpp"

#include <openssl/evp.h>

#include <array>
#include <stdexcept>

namespace courierd {

constexpr auto manifest_md = EVP_sha256; //@PS +cpp-l2-sha256

std::string fingerprint(View manifest) {
	std::array<unsigned char, EVP_MAX_MD_SIZE> digest{};
	unsigned int length = 0;

	if (EVP_Digest(manifest.data(), manifest.size(), digest.data(), &length, manifest_md(), nullptr) != 1) //@PS cpp-l2-sha256|SHA-256|2|algorithm|aliased API: EVP_sha256 reached through the name manifest_md
		throw std::runtime_error("manifest fingerprint failed");

	static constexpr char digits[] = "0123456789abcdef";
	std::string out;
	for (unsigned int i = 0; i < length; i++) {
		out += digits[digest[i] >> 4];
		out += digits[digest[i] & 15];
	}
	return out;
}

}  // namespace courierd

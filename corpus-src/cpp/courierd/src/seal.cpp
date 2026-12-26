// Manifest sealing.
//
// A manifest holds a street's worth of names and door codes, so it leaves the
// dispatcher sealed under a key that lasts one round.

#include "courierd.hpp"

#include <openssl/evp.h>

#include <memory>
#include <stdexcept>

namespace courierd {

namespace {

constexpr std::size_t kNonceBytes = 12;
constexpr std::size_t kTagBytes = 16;

using CipherContext = std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;

void require(int result) {
	if (result != 1)
		throw std::runtime_error("manifest seal failed");
}

}  // namespace

Bytes seal_manifest(View key, View manifest, View label) {
	if (key.size() != 32)
		throw std::invalid_argument("manifest key must be 32 bytes");

	const CipherContext context(EVP_CIPHER_CTX_new(), &EVP_CIPHER_CTX_free);
	Bytes out = random_bytes(kNonceBytes);
	out.resize(kNonceBytes + manifest.size() + kTagBytes);
	int length = 0;

	require(EVP_EncryptInit_ex(context.get(), EVP_aes_256_gcm(), nullptr, key.data(), out.data())); //@PS cpp-l1-aesgcm|AES-256-GCM|1|algorithm|delivery manifest AEAD
	require(EVP_EncryptUpdate(context.get(), nullptr, &length, label.data(), static_cast<int>(label.size())));
	require(EVP_EncryptUpdate(context.get(), out.data() + kNonceBytes, &length, manifest.data(),
	                          static_cast<int>(manifest.size())));
	require(EVP_EncryptFinal_ex(context.get(), out.data() + kNonceBytes + length, &length));
	require(EVP_CIPHER_CTX_ctrl(context.get(), EVP_CTRL_AEAD_GET_TAG, kTagBytes,
	                            out.data() + kNonceBytes + manifest.size()));
	return out;
}

}  // namespace courierd

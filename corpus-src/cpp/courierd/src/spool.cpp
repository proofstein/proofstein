// The offline spool.
//
// Notes a driver takes without a network are sealed on the handheld, which has
// no AES instructions.

#include "courierd.hpp"

#include <botan/aead.h>

namespace courierd {

Bytes spool(View key, View note) {
	const auto aead = Botan::AEAD_Mode::create_or_throw("ChaCha20Poly1305", Botan::Cipher_Dir::Encryption); //@PS cpp-l1-chacha|ChaCha20-Poly1305|1|algorithm|offline spool AEAD
	Bytes out = random_bytes(12);
	Botan::secure_vector<std::uint8_t> body(note.begin(), note.end());

	aead->set_key(key);
	aead->start(out);
	aead->finish(body);
	out.insert(out.end(), body.begin(), body.end());
	return out;
}

}  // namespace courierd

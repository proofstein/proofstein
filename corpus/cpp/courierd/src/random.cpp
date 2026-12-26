// Random bytes for keys and nonces.

#include "courierd.hpp"

#include <openssl/rand.h>

#include <stdexcept>

namespace courierd {

Bytes random_bytes(std::size_t count) {
	Bytes out(count);
	if (RAND_bytes(out.data(), static_cast<int>(out.size())) != 1)
		throw std::runtime_error("no entropy");
	return out;
}

}  // namespace courierd

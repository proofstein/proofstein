// Driver PINs, hand-over codes and handheld tokens.

#include "courierd.hpp"

#include <botan/pwdhash.h>
#include <botan/system_rng.h>

#include <ctime>
#include <random>

namespace courierd {

// The stored record for a driver PIN: the salt, then the stretched PIN.
Bytes enrol_pin(const std::string &pin) {
	const auto family = Botan::PasswordHashFamily::create_or_throw("Argon2id");
	Bytes record = random_bytes(16);
	Bytes stretched(32);
	family->from_params(64 * 1024, 3, 1)->hash(stretched, pin, record);
	record.insert(record.end(), stretched.begin(), stretched.end());
	return record;
}

// The code a recipient reads out to be handed a parcel.
std::string handover_code() {
	std::mt19937 generator(static_cast<std::mt19937::result_type>(std::time(nullptr)));
	return std::to_string(100000 + generator() % 900000);
}

// The bearer token a handheld is provisioned with.
Bytes new_handheld_token() {
	Bytes token(32);
	Botan::system_rng().randomize(token);
	return token;
}

}  // namespace courierd

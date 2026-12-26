// courierd -- dispatch daemon for a parcel courier.

#pragma once

#include <cstddef>
#include <cstdint>
#include <map>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace courierd {

using Bytes = std::vector<std::uint8_t>;
using View = std::span<const std::uint8_t>;

inline View view(std::string_view text) {
	return {reinterpret_cast<const std::uint8_t *>(text.data()), text.size()};
}

// config.cpp
struct Config {
	std::map<std::string, std::string> values;
	std::string get(const std::string &key) const;
};
Config load_config(const std::string &path);

// random.cpp
Bytes random_bytes(std::size_t count);

// seal.cpp
Bytes seal_manifest(View key, View manifest, View label);

// outbox.cpp
Bytes post(const std::string &outbox, View key, View manifest);

// identity.cpp
struct IdentitySizes {
	int partner_bits;
	int handheld_bits;
};
IdentitySizes generate_identity();

// tls.cpp
bool handheld_listener_ready();

// proof.cpp
Bytes sign_proof(View proof);
Bytes sign_manifest(View manifest);

// depot.cpp
struct DepotOffer {
	Bytes encapsulated;
	Bytes shared;
};
DepotOffer agree_depot_key();

// archive.cpp
Bytes seal_archive(View record);

// spool.cpp
Bytes spool(View key, View note);

// driver.cpp
Bytes enrol_pin(const std::string &pin);
std::string handover_code();
Bytes new_handheld_token();

// fingerprint.cpp
std::string fingerprint(View manifest);

// usage.cpp
void print_usage();

// scanners.cpp
int scanner_generation();

// routes.cpp
std::string first_stop();

}  // namespace courierd

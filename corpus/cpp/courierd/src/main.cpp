// courierd -- seal one manifest, sign one proof of delivery.

#include "courierd.hpp"

#include <exception>
#include <iostream>
#include <string>

int main(int argc, char **argv) {
	const std::string argument = argc > 1 ? argv[1] : "etc/courierd.conf";
	if (argument == "--help") {
		courierd::print_usage();
		return 0;
	}

	try {
		const auto config = courierd::load_config(argument);
		const auto key = courierd::random_bytes(32);
		const auto manifest = courierd::view("courierd: van=17 stops=42 round=morning");

		const auto sealed = courierd::post(config.get("outbox"), key, manifest);
		const auto identity = courierd::generate_identity();
		const auto offer = courierd::agree_depot_key();
		const auto proof = courierd::sign_proof(manifest);

		if (!courierd::handheld_listener_ready()) {
			std::cerr << "courierd: cannot build the handheld listener\n";
			return 1;
		}

		std::cout << "courierd ready outbox=" << config.get("outbox")
		          << " cipher=" << config.get("manifest_cipher") << " sealed=" << sealed.size()
		          << "B sig=" << courierd::sign_manifest(manifest).size() << "B proof=" << proof.size()
		          << "B archive=" << courierd::seal_archive(proof).size()
		          << "B spool=" << courierd::spool(key, manifest).size()
		          << "B depot=" << offer.encapsulated.size() << "B partner=" << identity.partner_bits
		          << " handheld=" << identity.handheld_bits
		          << " pin=" << courierd::enrol_pin("2580").size()
		          << "B code=" << courierd::handover_code()
		          << " token=" << courierd::new_handheld_token().size()
		          << "B scanner=" << courierd::scanner_generation()
		          << " first=" << courierd::first_stop()
		          << " fingerprint=" << courierd::fingerprint(manifest).substr(0, 12) << '\n';
	} catch (const std::exception &error) {
		std::cerr << "courierd: " << error.what() << '\n';
		return 1;
	}
	return 0;
}

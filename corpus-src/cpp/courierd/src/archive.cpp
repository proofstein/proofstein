// Archive seals.
//
// The archive is sealed once a day by one process, which makes a stateful
// hash-based signature workable: 1024 leaves last the better part of three
// years, and no other process ever holds the key.

#include "courierd.hpp"

#include <botan/pubkey.h>
#include <botan/system_rng.h>
#include <botan/xmss.h>

namespace courierd {

Bytes seal_archive(View record) {
	auto &rng = Botan::system_rng();
	const Botan::XMSS_PrivateKey key(Botan::XMSS_Parameters::XMSS_SHA2_10_256, rng); //@PS cpp-l1-xmss|XMSS|1|algorithm|Botan XMSS_PrivateKey with parameter set XMSS-SHA2_10_256; stateful hash-based signature
	Botan::PK_Signer signer(key, rng, "");
	return signer.sign_message(record, rng);
}

}  // namespace courierd

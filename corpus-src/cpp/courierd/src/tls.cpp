// The listener the drivers' handhelds connect to.

#include "courierd.hpp"

#include <openssl/ssl.h>

#include <memory>

namespace courierd {

bool handheld_listener_ready() {
	const std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)> context(SSL_CTX_new(TLS_server_method()),
	                                                                &SSL_CTX_free);
	if (!context)
		return false;
	if (SSL_CTX_set_min_proto_version(context.get(), TLS1_3_VERSION) != 1)
		return false;
	return SSL_CTX_set1_groups_list(context.get(), "X25519MLKEM768:X25519") == 1; //@PS cpp-l1-tls-groups|X25519MLKEM768|1|algorithm|handheld listener key exchange groups, hybrid first
}

}  // namespace courierd

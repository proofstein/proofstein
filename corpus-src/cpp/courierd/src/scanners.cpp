// Which generation of barcode scanner this build talks to.
//
// This file carries no ground-truth entry. It is a negative case, and what it
// tests is stated in METHODOLOGY.md, section 4. The guard below reads the names of
// library build options; either branch returns a number.

#include "courierd.hpp"

#include <openssl/opensslconf.h>

namespace courierd {

int scanner_generation() {
#if defined(OPENSSL_NO_RC4) || defined(OPENSSL_NO_BF)
	return 3;
#else
	return 2;
#endif
}

}  // namespace courierd

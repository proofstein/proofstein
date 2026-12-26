// Where a round starts.
//
// This file carries no ground-truth entry. It is a negative case, and what it
// tests is stated in METHODOLOGY.md, section 4. The second include below is this
// project's own header with a depot address.

#include "courierd.hpp"
#include "md5.hpp"

namespace courierd {

std::string first_stop() {
	return std::string(kDepotStreet) + "/" + std::to_string(kDepotGate);
}

}  // namespace courierd

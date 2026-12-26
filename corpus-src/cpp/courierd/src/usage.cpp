// The help text of the command.
//
// This file carries no ground-truth entry. It is a negative case, and what it
// tests is stated in METHODOLOGY.md, section 4. It prints text and does nothing
// else.

#include "courierd.hpp"

#include <iostream>

namespace courierd {

void print_usage() {
	std::cout << "usage: courierd [config]\n"
	             "\n"
	             "Seals the manifests of one round and signs proofs of delivery.\n"
	             "\n"
	             "Handhelds that only offer 3DES are refused. Exchange them at the depot.\n";
}

}  // namespace courierd

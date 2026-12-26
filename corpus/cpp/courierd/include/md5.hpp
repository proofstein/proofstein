// The address of the depot at Merseburger Damm 5, MD5 for short.
//
// This file carries no ground-truth entry. It is a negative case, and what it
// tests is stated in METHODOLOGY.md, section 4. The file is named after the
// address; it hashes nothing.

#pragma once

#include <string_view>

namespace courierd {

inline constexpr std::string_view kDepotStreet = "Merseburger Damm 5";
inline constexpr int kDepotGate = 2;

}  // namespace courierd

// The switches the dispatcher's screen shows.
//
// This file carries no ground-truth entry. It is a negative case, and what it
// tests is stated in METHODOLOGY.md, section 4. The strings are names and labels;
// turning one on changes no cryptography.

#include "limits.hpp"

#include <array>
#include <string_view>

namespace courierd {

struct Switch {
	std::string_view name;
	std::string_view label;
	bool enabled;
};

extern const std::array<Switch, 3> kSwitches;
const std::array<Switch, 3> kSwitches = {{
	{"hide-ed448-banner", "Hide the Ed448 announcement", true},
	{"sha-512-poster", "Print the SHA-512 training poster with the round", false},
	{"compact-stops", "Compact stop list", kFalconVanCount > 8},
}};

}  // namespace courierd

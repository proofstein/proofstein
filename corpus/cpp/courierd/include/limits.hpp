// Fixed sizes and numbers of the dispatch database.
//
// This file carries no ground-truth entry. It is a negative case, and what it
// tests is stated in METHODOLOGY.md, section 4. Every value here is the project's
// own number; none of them configures cryptography.

#pragma once

#include <cstddef>

namespace courierd {

// Width of the old_label column, which release 1 filled.
inline constexpr std::size_t kSha1LabelLength = 40;

// The notice a depot is shown when it asks for a seal this release cannot make.
inline constexpr int kSlhDsaNoticeId = 205;

// Vans that run out of the Falcon Road depot.
inline constexpr int kFalconVanCount = 9;

}  // namespace courierd

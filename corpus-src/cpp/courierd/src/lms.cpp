// Client for the last-mile scheduler, the LMS.
//
// This file carries no ground-truth entry. It is a negative case, and what it
// tests is stated in METHODOLOGY.md, section 4. LMS is what the planning office
// calls the scheduler; nothing here signs anything.

#include <string>

namespace courierd {

class LmsClient {
public:
	explicit LmsClient(std::string base) : base_(std::move(base)) {}

	// The address the stops of one van are fetched from.
	std::string stops_url(int van) const {
		return base_ + "/lms/v2/vans/" + std::to_string(van) + "/stops";
	}

private:
	std::string base_;
};

std::string lms_stops(int van);
std::string lms_stops(int van) {
	return LmsClient("https://planning.courier.internal").stops_url(van);
}

}  // namespace courierd

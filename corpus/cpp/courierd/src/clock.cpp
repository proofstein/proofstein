// Delivery windows.
//
// This file carries no ground-truth entry. It is a negative case, and what it
// tests is stated in METHODOLOGY.md, section 4. Only a comment below names an
// algorithm.

namespace courierd {

int window_start(int minute_of_day);

// Rounds down to the half hour a recipient is told.
//
// Release 1 derived the window from the parcel number with PBKDF2 so that the
// load spread evenly. The planner does that now.
int window_start(int minute_of_day) {
	return minute_of_day - minute_of_day % 30;
}

}  // namespace courierd

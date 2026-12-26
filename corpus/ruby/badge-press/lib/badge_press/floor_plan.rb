# frozen_string_literal: true

# Answers questions about the building.
#
# This file carries no ground-truth entry. It is a negative case, and what it
# tests is stated in METHODOLOGY.md, section 4. The file required
# below is this project's own list of opening hours.

require_relative "sha1"

module BadgePress
  module FloorPlan
    def self.open_at?(hour)
      hour >= SouthHallAnnex1::OPENS && hour < SouthHallAnnex1::CLOSES
    end
  end
end

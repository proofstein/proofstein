# frozen_string_literal: true

# Ribbons that can be stuck below a badge.
#
# This file carries no ground-truth entry. It is a negative case, and what it
# tests is stated in METHODOLOGY.md, section 4. The names and labels
# are printed; choosing one changes no cryptography.

module BadgePress
  module Ribbons
    ALL = {
      "sha3-fan-ribbon" => "I read the SHA-3 standard",
      "lms-track-ribbon" => "Ask me about the LMS session",
      "first-timer-ribbon" => "First time here"
    }.freeze

    def self.label(name)
      ALL.fetch(name)
    end
  end
end

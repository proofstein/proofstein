# frozen_string_literal: true

# Optional parts of a press.
#
# This file carries no ground-truth entry. It is a negative case, and what it
# tests is stated in METHODOLOGY.md, section 4. The guard below names an
# algorithm and sets one display setting.

module BadgePress
  module Features
    STATUS_LINES = if defined?(::PBKDF2)
                     3
                   else
                     2
                   end
  end
end

# frozen_string_literal: true

# The text line of a badge.
#
# This file carries no ground-truth entry. It is a negative case, and what it
# tests is stated in METHODOLOGY.md, section 4. Only a comment below names
# an algorithm.

module BadgePress
  module Layout
    # Release 1 cut names at 24 characters because it encrypted the line with
    # Blowfish in three blocks. The limit now comes from the badge stock.
    NAME_WIDTH = 28

    def self.line(name, role)
      "#{name[0, NAME_WIDTH]} / #{role}"
    end
  end
end

# frozen_string_literal: true

# The help text of the command.
#
# This file carries no ground-truth entry. It is a negative case, and what it
# tests is stated in METHODOLOGY.md, section 4. It holds text for people to
# read.

module BadgePress
  module Usage
    TEXT = <<~HELP
      Usage: badge-press [--config PATH]

      Desk passwords from badge-press 1.x were stored with bcrypt and are not
      accepted. Everyone at the desk chooses a new one.
    HELP
  end
end

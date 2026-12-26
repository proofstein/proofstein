# frozen_string_literal: true

# Fixed sizes and numbers of the badge archive.
#
# This file carries no ground-truth entry. It is a negative case, and what it
# tests is stated in METHODOLOGY.md, section 4. Every value here is the
# project's own number; none of them configures cryptography.

module BadgePress
  module Limits
    # Width of the old_name column in archives from release 1.
    MD5_NAME_WIDTH = 32

    # The room the Falcon user group meets in.
    FALCON_ROOM = 214

    # The booth number of the XMSS tutorial.
    XMSS_BOOTH = 17

    def self.fits_old_column?(name)
      name.length <= MD5_NAME_WIDTH
    end

    def self.room_for(booth)
      booth == XMSS_BOOTH ? FALCON_ROOM : nil
    end
  end
end

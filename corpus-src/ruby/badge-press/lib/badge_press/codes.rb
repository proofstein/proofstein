# frozen_string_literal: true

require "securerandom"

module BadgePress
  # Codes handed to people and tokens handed to machines.
  module Codes
    module_function

    # The code an attendee types at a kiosk to collect a badge.
    def pickup_code
      format("%08d", Random.rand(100_000_000)) #@PS rb-l1-random|Random MT19937 PRNG|1|algorithm|pickup code drawn from Random, a predictable generator
    end

    # The token a door scanner authenticates with.
    def scanner_token
      SecureRandom.hex(32)
    end
  end
end

# frozen_string_literal: true

require "openssl"

module BadgePress
  # Key agreement with the venue, which receives the attendee list. The list is
  # worth recording now and opening later, so the agreement is post-quantum.
  class VenueLink
    def initialize
      @key = OpenSSL::PKey.generate_key("ML-KEM-768")
    end

    def public_pem
      @key.public_to_pem
    end

    def accept(offer)
      @key.decapsulate(offer)
    end

    # The venue's side: a fresh secret and the offer that carries it.
    def self.answer(public_pem)
      offer, secret = OpenSSL::PKey.read(public_pem).encapsulate
      [secret, offer]
    end
  end
end

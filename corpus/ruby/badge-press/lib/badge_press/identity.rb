# frozen_string_literal: true

require "openssl"
require "rbnacl"

module BadgePress
  # The classical keys of a press. Badges are signed with Ed25519, the P-256 key
  # is for mutual TLS to the venue, and the RSA key is what the ticketing
  # system still verifies.
  class Identity
    def self.generate
      new(
        badges: RbNaCl::SigningKey.generate,
        venue: OpenSSL::PKey::EC.generate("prime256v1"),
        ticketing: OpenSSL::PKey::RSA.generate(2048)
      )
    end

    def initialize(badges:, venue:, ticketing:)
      @badges = badges
      @venue = venue
      @ticketing = ticketing
    end

    def sign_badge(line)
      @badges.sign(line)
    end
  end
end

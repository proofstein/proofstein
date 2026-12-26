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
        badges: RbNaCl::SigningKey.generate, #@PS rb-l1-ed25519|Ed25519|1|algorithm|badge signing key: RbNaCl::SigningKey
        venue: OpenSSL::PKey::EC.generate("prime256v1"), #@PS rb-l1-ecdsa|ECDSA-P256|1|algorithm|venue mutual TLS key
        ticketing: OpenSSL::PKey::RSA.generate(2048) #@PS rb-l1-rsa|RSA-2048|1|algorithm|ticketing system key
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

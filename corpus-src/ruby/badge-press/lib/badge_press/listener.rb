# frozen_string_literal: true

require "openssl"

module BadgePress
  # TLS context for scanners that connect to the press directly.
  module Listener
    module_function

    def context
      OpenSSL::SSL::SSLContext.new.tap do |tls|
        tls.min_version = OpenSSL::SSL::TLS1_3_VERSION
        tls.ecdh_curves = "X25519MLKEM768:X25519" #@PS rb-l1-tls-groups|X25519MLKEM768|1|algorithm|TLS 1.3 key exchange groups, hybrid first
      end
    end
  end
end

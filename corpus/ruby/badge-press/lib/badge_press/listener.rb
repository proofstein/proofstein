# frozen_string_literal: true

require "openssl"

module BadgePress
  # TLS context for scanners that connect to the press directly.
  module Listener
    module_function

    def context
      OpenSSL::SSL::SSLContext.new.tap do |tls|
        tls.min_version = OpenSSL::SSL::TLS1_3_VERSION
        tls.ecdh_curves = "X25519MLKEM768:X25519"
      end
    end
  end
end

# frozen_string_literal: true

require "openssl"

module BadgePress
  # Signatures over the printed programme, which is archived with the
  # proceedings and checked for decades.
  module Programme
    module_function

    # Returns the signature and the countersignature.
    def sign(text)
      press = OpenSSL::PKey.generate_key("ML-DSA-65")
      archive = OpenSSL::PKey.generate_key("SLH-DSA-SHA2-128s")
      [press, archive].map { |key| key.sign(nil, text) }
    end
  end
end

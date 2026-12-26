# frozen_string_literal: true

require "openssl"

module BadgePress
  # Names and tags for printed badges.
  module Fingerprint
    # The digest class has a local name because the archive changed hashes once
    # and the call sites were left alone.
    ContentName = OpenSSL::Digest::SHA256

    module_function

    def of(line)
      ContentName.hexdigest(line)
    end

    def tag(key, line)
      OpenSSL::HMAC.hexdigest("SHA256", key, line)
    end
  end
end

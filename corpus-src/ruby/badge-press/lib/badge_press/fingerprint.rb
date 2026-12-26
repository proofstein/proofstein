# frozen_string_literal: true

require "openssl"

module BadgePress
  # Names and tags for printed badges.
  module Fingerprint
    # The digest class has a local name because the archive changed hashes once
    # and the call sites were left alone.
    ContentName = OpenSSL::Digest::SHA256 #@PS +rb-l2-sha256

    module_function

    def of(line)
      ContentName.hexdigest(line) #@PS rb-l2-sha256|SHA-256|2|algorithm|aliased constant: OpenSSL::Digest::SHA256 as ContentName
    end

    def tag(key, line)
      OpenSSL::HMAC.hexdigest("SHA256", key, line) #@PS rb-l1-hmac|HMAC-SHA-256|1|algorithm|tag the reprint desk checks
    end
  end
end

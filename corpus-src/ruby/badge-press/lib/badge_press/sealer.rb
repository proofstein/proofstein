# frozen_string_literal: true

require "openssl"

module BadgePress
  # Sealing for attendee records. A record stays sealed until the event starts.
  module Sealer
    NONCE_BYTES = 12
    TAG_BYTES = 16

    module_function

    # Returns nonce, tag and ciphertext in one string.
    def seal(key, record, label)
      cipher = OpenSSL::Cipher.new("aes-256-gcm").encrypt #@PS rb-l1-aesgcm|AES-256-GCM|1|algorithm|attendee record AEAD
      cipher.key = key
      nonce = cipher.random_iv
      cipher.auth_data = label
      ciphertext = cipher.update(record) + cipher.final
      nonce + cipher.auth_tag(TAG_BYTES) + ciphertext
    end

    # Reverses seal.
    def unseal(key, sealed, label)
      cipher = OpenSSL::Cipher.new("aes-256-gcm").decrypt
      cipher.key = key
      cipher.iv = sealed.byteslice(0, NONCE_BYTES)
      cipher.auth_tag = sealed.byteslice(NONCE_BYTES, TAG_BYTES)
      cipher.auth_data = label
      plain = cipher.update(sealed.byteslice(NONCE_BYTES + TAG_BYTES..)) + cipher.final
      plain.force_encoding(Encoding::UTF_8)
    end
  end
end

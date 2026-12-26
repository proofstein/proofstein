# frozen_string_literal: true

require "rbnacl"

module BadgePress
  # Bundles for the reprint kiosks, which open them with their NaCl library.
  module KioskBox
    Crate = RbNaCl::SecretBox

    module_function

    def pack(key, bundle)
      nonce = RbNaCl::Random.random_bytes(Crate.nonce_bytes)
      nonce + Crate.new(key).box(nonce, bundle)
    end
  end
end

# frozen_string_literal: true

require "rbnacl"

module BadgePress
  # Bundles for the reprint kiosks, which open them with their NaCl library.
  module KioskBox
    Crate = RbNaCl::SecretBox #@PS +rb-l2-secretbox

    module_function

    def pack(key, bundle)
      nonce = RbNaCl::Random.random_bytes(Crate.nonce_bytes)
      nonce + Crate.new(key).box(nonce, bundle) #@PS rb-l2-secretbox|XSalsa20-Poly1305|2|algorithm|aliased constant: RbNaCl::SecretBox as Crate
    end
  end
end

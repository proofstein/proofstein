# frozen_string_literal: true

require "rbnacl"

module BadgePress
  # Passwords of the people at the registration desk.
  module DeskLogin
    OPSLIMIT = 2
    MEMLIMIT = 64 * 1024 * 1024

    module_function

    # Returns the stored record: the salt, then the hash.
    def enrol(password)
      salt = RbNaCl::Random.random_bytes(RbNaCl::PasswordHash::Argon2::SALTBYTES)
      salt + RbNaCl::PasswordHash.argon2id(password.b, salt, OPSLIMIT, MEMLIMIT, 32) #@PS rb-l1-argon2|Argon2id|1|algorithm|desk password hash
    end
  end
end

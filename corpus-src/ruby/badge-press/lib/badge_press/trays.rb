# frozen_string_literal: true

require_relative "sealer"

module BadgePress
  # Trays for attendee records, resolved by the name in the config file, so
  # adding one does not mean touching the entry point.
  module Trays
    # Keeps records in memory and seals each one before it is kept.
    class SealedTray
      def initialize(key)
        @key = key
        @records = {}
      end

      def put(name, record)
        @records[name] = Sealer.seal(@key, record, name) #@PS rb-l3-wrapper|AES-256-GCM|3|algorithm|AEAD reached only through the tray table; the helper is in sealer.rb
      end

      def get(name)
        Sealer.unseal(@key, @records.fetch(name), name)
      end
    end

    # Tray names as they appear in config/badge-press.yml.
    REGISTRY = {
      "sealed-memory" => SealedTray,
      "sealed-spool" => SealedTray
    }.freeze

    def self.open(name, key)
      REGISTRY.fetch(name) { raise ArgumentError, "trays: unknown tray #{name}" }.new(key) #@PS +rb-l3-wrapper
    end
  end
end

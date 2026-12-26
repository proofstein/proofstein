# frozen_string_literal: true

require "yaml"

module BadgePress
  # The subset of config/badge-press.yml the press uses.
  Settings = Struct.new(:tray, :record_cipher, :badge_signature, :key_file, keyword_init: true) do
    def self.load(path)
      values = YAML.safe_load_file(path)
      crypto = values.fetch("crypto")
      new(
        tray: values.dig("press", "tray"),
        record_cipher: crypto["record_cipher"],
        badge_signature: crypto["badge_signature"],
        key_file: crypto["key_file"]
      )
    end
  end
end

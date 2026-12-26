# frozen_string_literal: true

require "optparse"

require_relative "badge_press/codes"
require_relative "badge_press/desk_login"
require_relative "badge_press/features"
require_relative "badge_press/fingerprint"
require_relative "badge_press/floor_plan"
require_relative "badge_press/identity"
require_relative "badge_press/kiosk_box"
require_relative "badge_press/layout"
require_relative "badge_press/limits"
require_relative "badge_press/listener"
require_relative "badge_press/programme"
require_relative "badge_press/ribbons"
require_relative "badge_press/settings"
require_relative "badge_press/trays"
require_relative "badge_press/usage"
require_relative "badge_press/venue_link"

# Prints conference badges and signs the line the door scanners check.
module BadgePress
  module_function

  def main(argv)
    config = "config/badge-press.yml"
    OptionParser.new(Usage::TEXT) do |options|
      options.on("--config PATH", "path to the press config") { |path| config = path }
    end.parse!(argv)
    run(config)
  end

  def run(config_path)
    settings = Settings.load(config_path)
    identity = Identity.generate
    tray = Trays.open(settings.tray, OpenSSL::Random.random_bytes(32))

    badge = Layout.line("Ines Aguado", "Speaker")
    name = Fingerprint.of(badge)
    sealed = tray.put(name, badge)
    raise "probe record did not survive the tray" unless tray.get(name) == badge

    programme = Programme.sign(badge)
    link = VenueLink.new
    secret, offer = VenueLink.answer(link.public_pem)
    raise "venue link disagrees" unless link.accept(offer) == secret

    puts "press ready tray=#{settings.tray} cipher=#{settings.record_cipher} name=#{name[0, 12]} " \
         "sealed=#{sealed.bytesize}B sig=#{identity.sign_badge(badge).bytesize}B " \
         "programme=#{programme.map(&:bytesize).join('+')}B offer=#{offer.bytesize}B " \
         "tag=#{Fingerprint.tag(secret, badge)[0, 12]} desk=#{DeskLogin.enrol('open sesame').bytesize}B " \
         "kiosk=#{KioskBox.pack(secret, badge).bytesize}B tls=#{Listener.context.class.name.split('::').last} " \
         "code=#{Codes.pickup_code.length}ch token=#{Codes.scanner_token.length}ch hall_open=#{FloorPlan.open_at?(10)}"
    0
  end
end

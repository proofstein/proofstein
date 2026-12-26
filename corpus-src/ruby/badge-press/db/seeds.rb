# frozen_string_literal: true

# Example rows for a fresh development database.
#
# This file carries no ground-truth entry. It is a negative case, and what it
# tests is stated in METHODOLOGY.md, section 4. SEED is the name
# for example data; nothing here encrypts.

SEED = [
  { name: "Ines Aguado", role: "Speaker" },
  { name: "Piotr Zielinski", role: "Volunteer" },
  { name: "Mei Tanaka", role: "Attendee" }
].freeze

SEED.each_with_index do |row, index|
  puts format("%<index>02d %<name>s (%<role>s)", index: index, **row)
end

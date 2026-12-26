// Config reader: a flat `key = value` list; anything after a '#' is a comment.

#include "courierd.hpp"

#include <fstream>
#include <stdexcept>

namespace courierd {

namespace {

std::string trim(const std::string &text) {
	const auto first = text.find_first_not_of(" \t\r");
	if (first == std::string::npos)
		return {};
	return text.substr(first, text.find_last_not_of(" \t\r") - first + 1);
}

}  // namespace

std::string Config::get(const std::string &key) const {
	const auto found = values.find(key);
	return found == values.end() ? std::string{} : found->second;
}

Config load_config(const std::string &path) {
	std::ifstream file(path);
	if (!file)
		throw std::runtime_error("cannot read config " + path);

	Config config;
	for (std::string line; std::getline(file, line);) {
		line = line.substr(0, line.find('#'));
		const auto separator = line.find('=');
		if (separator != std::string::npos)
			config.values[trim(line.substr(0, separator))] = trim(line.substr(separator + 1));
	}
	return config;
}

}  // namespace courierd

// Outboxes.
//
// An outbox is resolved by the name in etc/courierd.conf and reached through a
// table, so adding one does not mean touching main.

#include "courierd.hpp"

#include <functional>
#include <stdexcept>

namespace courierd {

namespace {

using Sealer = std::function<Bytes(View, View, View)>;

const std::map<std::string, Sealer> &outboxes() {
	static const std::map<std::string, Sealer> table = {
		{"van-direct", seal_manifest},
		{"depot-relay", seal_manifest},
	};
	return table;
}

}  // namespace

Bytes post(const std::string &outbox, View key, View manifest) {
	const auto entry = outboxes().find(outbox);
	if (entry == outboxes().end())
		throw std::invalid_argument("unknown outbox " + outbox);
	return entry->second(key, manifest, view(outbox));
}

}  // namespace courierd

/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

#include "World.hpp"

#include "../include/ZeroTierOne.h"

#include <algorithm>
#include <cstring>
#include <new>

namespace {

static_assert(ZT_RUSTTIER_WORLD_KEY_SIZE == ZT_ECC_PUBLIC_KEY_SET_LEN);
static_assert(ZT_RUSTTIER_WORLD_KEY_SIZE == ZT_ECC_PRIVATE_KEY_SET_LEN);
static_assert(ZT_RUSTTIER_WORLD_PLANET == ZeroTier::World::TYPE_PLANET);
static_assert(ZT_RUSTTIER_WORLD_MOON == ZeroTier::World::TYPE_MOON);
static_assert(ZT_RUSTTIER_WORLD_MAX_SIZE == ZT_WORLD_MAX_SERIALIZED_LENGTH);

struct TemporaryKeyPair {
	ZeroTier::ECC::Pair keys;

	~TemporaryKeyPair()
	{
		ZeroTier::Utils::burn(keys.priv.data, sizeof(keys.priv.data));
	}
};

bool validWorldRoot(const ZeroTier::World::Root& root)
{
	return ! root.identity.hasPrivate() && root.identity.locallyValidate()
		&& std::all_of(root.stableEndpoints.begin(), root.stableEndpoints.end(), [](const ZeroTier::InetAddress& endpoint) {
			return (endpoint.isV4() || endpoint.isV6()) && endpoint.port() != 0;
		});
}

}  // namespace

ZT_ResultCode ZT_RustTier_moonId(const void* data, size_t length, uint64_t* id)
{
	using namespace ZeroTier;
	if (! data || ! id || length == 0 || length > ZT_WORLD_MAX_SERIALIZED_LENGTH) {
		return ZT_RESULT_ERROR_BAD_PARAMETER;
	}
	try {
		const Buffer<ZT_WORLD_MAX_SERIALIZED_LENGTH> encoded(data, static_cast<unsigned int>(length));
		World world;
		if (world.deserialize(encoded) != length || world.type() != World::TYPE_MOON || ! world.id() || world.roots().empty()) {
			return ZT_RESULT_ERROR_BAD_PARAMETER;
		}
		if (! std::all_of(world.roots().begin(), world.roots().end(), validWorldRoot)) {
			return ZT_RESULT_ERROR_BAD_PARAMETER;
		}
		*id = world.id();
		return ZT_RESULT_OK;
	}
	catch (const std::bad_alloc&) {
		return ZT_RESULT_FATAL_ERROR_OUT_OF_MEMORY;
	}
	catch (...) {
		return ZT_RESULT_ERROR_BAD_PARAMETER;
	}
}

ZT_ResultCode ZT_RustTier_generateWorldKeyPair(ZT_RustTier_WorldKeyPair* output)
{
	if (! output) {
		return ZT_RESULT_ERROR_BAD_PARAMETER;
	}
	try {
		const TemporaryKeyPair generated { ZeroTier::ECC::generate() };
		std::memcpy(output->publicKey, generated.keys.pub.data, sizeof(output->publicKey));
		std::memcpy(output->privateKey, generated.keys.priv.data, sizeof(output->privateKey));
		return ZT_RESULT_OK;
	}
	catch (...) {
		return ZT_RESULT_FATAL_ERROR_INTERNAL;
	}
}

ZT_ResultCode ZT_RustTier_signWorld(const ZT_RustTier_WorldDefinition* definition, const ZT_RustTier_WorldKeyPair* keys, void* user, ZT_RustTier_BytesFunction visitor)
{
	using namespace ZeroTier;
	if ((! definition) || (! keys) || (! visitor) || (definition->id == 0) || (definition->rootCount > ZT_WORLD_MAX_ROOTS)
		|| (definition->type == ZT_RUSTTIER_WORLD_MOON && definition->rootCount == 0)
		|| ((definition->rootCount != 0) && (! definition->roots))
		|| ((definition->type != ZT_RUSTTIER_WORLD_MOON) && (definition->type != ZT_RUSTTIER_WORLD_PLANET))) {
		return ZT_RESULT_ERROR_BAD_PARAMETER;
	}
	try {
		std::vector<World::Root> roots;
		roots.reserve(definition->rootCount);
		for (size_t i = 0; i < definition->rootCount; ++i) {
			const ZT_RustTier_WorldRoot& input = definition->roots[i];
			World::Root& root = roots.emplace_back();
			if ((! input.identity) || (! root.identity.fromString(input.identity)) || (input.endpointCount > ZT_WORLD_MAX_STABLE_ENDPOINTS_PER_ROOT)
				|| ((input.endpointCount != 0) && (! input.endpoints))) {
				return ZT_RESULT_ERROR_BAD_PARAMETER;
			}
			for (size_t j = 0; j < input.endpointCount; ++j) {
				root.stableEndpoints.emplace_back(input.endpoints[j]);
			}
			if (! validWorldRoot(root)) {
				return ZT_RESULT_ERROR_BAD_PARAMETER;
			}
			std::sort(root.stableEndpoints.begin(), root.stableEndpoints.end());
		}
		std::sort(roots.begin(), roots.end());

		TemporaryKeyPair signing;
		std::memcpy(signing.keys.pub.data, keys->publicKey, sizeof(keys->publicKey));
		std::memcpy(signing.keys.priv.data, keys->privateKey, sizeof(keys->privateKey));
		ECC::Public next;
		std::memcpy(next.data, definition->nextSigningKey, sizeof(next.data));
		const World world = World::make(static_cast<World::Type>(definition->type), definition->id, definition->timestamp, next, roots, signing.keys);
		Buffer<ZT_WORLD_MAX_SERIALIZED_LENGTH> bytes;
		world.serialize(bytes, true);
		if (! ECC::verify(signing.keys.pub, bytes.data(), bytes.size(), world.signature())) {
			return ZT_RESULT_ERROR_BAD_PARAMETER;
		}
		bytes.clear();
		world.serialize(bytes);
		visitor(user, static_cast<const uint8_t*>(bytes.data()), bytes.size());
		return ZT_RESULT_OK;
	}
	catch (...) {
		return ZT_RESULT_FATAL_ERROR_INTERNAL;
	}
}

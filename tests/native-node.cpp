// Exercise native node initialization and state handling with a local host fixture.

#include "node/Node.hpp"
#include "node/Peer.hpp"
#include "node/Topology.hpp"

#include <cassert>
#include <cstring>
#include <stdexcept>

namespace {

struct Host {
	bool failPlanetRead = false;
	bool dropNetworkWrites = false;
	unsigned int networkWrites = 0;
	std::string networkState;
	uint64_t peerId = 0;
	std::string peerState;

	static int load(ZT_Node*, void* user, void*, ZT_StateObjectType type, const uint64_t id[2], void* output, unsigned int capacity)
	{
		const auto& host = *static_cast<Host*>(user);
		if (type == ZT_STATE_OBJECT_PLANET && host.failPlanetRead) {
			throw std::runtime_error("injected topology initialization failure");
		}
		const std::string* state = nullptr;
		if (type == ZT_STATE_OBJECT_NETWORK_CONFIG) {
			state = &host.networkState;
		}
		else if (type == ZT_STATE_OBJECT_PEER && id[0] == host.peerId) {
			state = &host.peerState;
		}
		if (state && ! state->empty() && state->size() <= capacity) {
			memcpy(output, state->data(), state->size());
			return static_cast<int>(state->size());
		}
		return -1;
	}

	static void save(ZT_Node*, void* user, void*, ZT_StateObjectType type, const uint64_t[2], const void* input, int length)
	{
		auto& host = *static_cast<Host*>(user);
		if (type == ZT_STATE_OBJECT_NETWORK_CONFIG) {
			++host.networkWrites;
			if (! host.dropNetworkWrites) {
				host.networkState = length > 0 ? std::string(static_cast<const char*>(input), length) : std::string();
			}
		}
	}

	static void event(ZT_Node*, void*, void*, ZT_Event, const void*) {}
	static int configurePort(ZT_Node*, void*, void*, uint64_t, void**, ZT_VirtualNetworkConfigOperation, const ZT_VirtualNetworkConfig*) { return 0; }

	ZT_ResultCode start(ZT_Node** node)
	{
		ZT_Node_Config config{};
		ZT_Node_Callbacks callbacks{};
		callbacks.stateGetFunction = load;
		callbacks.statePutFunction = save;
		callbacks.eventCallback = event;
		callbacks.virtualNetworkConfigFunction = configurePort;
		return ZT_Node_new(node, &config, this, nullptr, &callbacks, 1000);
	}
};

void nodeInitializationRecoversFromTopologyFailure()
{
	Host host;
	ZT_Node* node = nullptr;
	host.failPlanetRead = true;
	assert(host.start(&node) == ZT_RESULT_FATAL_ERROR_DATA_STORE_FAILED);
	assert(node == nullptr);
	host.failPlanetRead = false;
	assert(host.start(&node) == ZT_RESULT_OK);
	assert(node != nullptr);
	ZT_Node_delete(node);
}

void controllerBlocksDeduplicateOnlyAfterPersistence()
{
	constexpr uint64_t id = 0x123456789a000005;
	Host host;
	ZT_Node* raw = nullptr;
	assert(host.start(&raw) == ZT_RESULT_OK);
	auto* node = reinterpret_cast<ZeroTier::Node*>(raw);
	assert(node->join(id, nullptr, nullptr) == ZT_RESULT_OK);
	assert(host.networkWrites == 1);
	// The legacy callback cannot acknowledge writes. Retry if the marker did not stick.
	host.dropNetworkWrites = true;
	node->network(id)->setAccessDenied(nullptr);
	host.dropNetworkWrites = false;
	node->network(id)->setAccessDenied(nullptr);
	node->network(id)->setAccessDenied(nullptr);
	assert(host.networkState == "access-denied\n");
	assert(host.networkWrites == 3);
	node->network(id)->setNotFound(nullptr);
	node->network(id)->setNotFound(nullptr);
	assert(host.networkState == "not-found\n");
	assert(host.networkWrites == 4);
	ZT_Node_delete(raw);

	assert(host.start(&raw) == ZT_RESULT_OK);
	node = reinterpret_cast<ZeroTier::Node*>(raw);
	assert(node->join(id, nullptr, nullptr) == ZT_RESULT_OK);
	node->network(id)->setNotFound(nullptr);
	assert(host.networkWrites == 4);
	ZT_Node_delete(raw);
}

void cachedPeerIsReturnedOnFirstLookup()
{
	using ZeroTier::Path;
	using ZeroTier::Peer;

	Host host;
	ZT_Node* raw = nullptr;
	assert(host.start(&raw) == ZT_RESULT_OK);
	auto* node = reinterpret_cast<ZeroTier::Node*>(raw);
	auto* topology = node->RR->topology;
	ZeroTier::Identity remote;
	remote.generate();
	host.peerId = remote.address().toInt();
	Peer peer(node->RR, node->RR->identity, remote);
	ZeroTier::Buffer<ZT_PEER_MAX_SERIALIZED_STATE_SIZE> saved;
	peer.serializeForCache(saved);
	host.peerState.assign(reinterpret_cast<const char*>(saved.data()), saved.size());
	assert(! topology->getPeerNoCache(remote.address()));
	{
		const auto loaded = topology->getPeer(nullptr, remote.address());
		assert(loaded && loaded->address() == remote.address());
		assert(loaded.ptr() == topology->getPeerNoCache(remote.address()).ptr());
	}
	ZT_Node_delete(raw);
}

void endpointReplacementIsAtomic()
{
	using ZeroTier::InetAddress;

	Host host;
	ZT_Node* raw = nullptr;
	assert(host.start(&raw) == ZT_RESULT_OK);
	auto* node = reinterpret_cast<ZeroTier::Node*>(raw);
	const InetAddress initial("192.168.10.2/9993");
	const InetAddress replacement("fd00::2/9993");
	const InetAddress unsupported("127.0.0.1/9993");
	const sockaddr_storage mixed[] = { replacement, unsupported, replacement };
	assert(ZT_RustTier_replaceLocalInterfaceAddresses(raw, &initial, 1, 1) == ZT_RESULT_OK);
	assert(ZT_RustTier_replaceLocalInterfaceAddresses(raw, mixed, 3, 1) == ZT_RESULT_ERROR_BAD_PARAMETER);
	assert(node->directPaths() == std::vector<InetAddress>{ initial });
	assert(ZT_RustTier_replaceLocalInterfaceAddresses(raw, mixed, 3, 0) == ZT_RESULT_OK);
	assert(node->directPaths() == std::vector<InetAddress>{ replacement });
	assert(ZT_RustTier_replaceLocalInterfaceAddresses(raw, nullptr, 0, 1) == ZT_RESULT_OK);
	assert(node->directPaths().empty());
	ZT_Node_delete(raw);
}

}

int main()
{
	nodeInitializationRecoversFromTopologyFailure();
	controllerBlocksDeduplicateOnlyAfterPersistence();
	cachedPeerIsReturnedOnFirstLookup();
	endpointReplacementIsAtomic();
}

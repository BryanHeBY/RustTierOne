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
	unsigned int frames = 0;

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
	static int configurePort(ZT_Node* node, void*, void*, uint64_t id, void**, ZT_VirtualNetworkConfigOperation operation, const ZT_VirtualNetworkConfig* config)
	{
		if (operation == ZT_VIRTUAL_NETWORK_CONFIG_OPERATION_UP || operation == ZT_VIRTUAL_NETWORK_CONFIG_OPERATION_CONFIG_UPDATE) {
			auto* current = ZT_Node_networkConfig(node, id);
			assert(current && current->status == config->status);
			ZT_Node_freeQueryResult(node, current);
		}
		return 0;
	}
	static void frame(ZT_Node*, void* user, void*, uint64_t, void**, uint64_t, uint64_t, unsigned int, unsigned int, const void*, unsigned int)
	{
		++static_cast<Host*>(user)->frames;
	}

	ZT_ResultCode start(ZT_Node** node)
	{
		ZT_Node_Config config{};
		ZT_Node_Callbacks callbacks{};
		callbacks.stateGetFunction = load;
		callbacks.statePutFunction = save;
		callbacks.eventCallback = event;
		callbacks.virtualNetworkConfigFunction = configurePort;
		callbacks.virtualNetworkFrameFunction = frame;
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
		ZT_Peer snapshot;
		assert(ZT_RustTier_queryPeer(raw, host.peerId, &snapshot) == ZT_RESULT_OK);
		assert(snapshot.address == host.peerId && snapshot.pathCount == 0);
		assert(ZT_RustTier_queryPeer(raw, node->RR->identity.address().toInt(), &snapshot) == ZT_RESULT_OK_IGNORED);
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

void blockedNetworksStopSynchronousFrames()
{
	constexpr uint64_t id = 0x123456789a000005;
	Host host;
	ZT_Node* raw = nullptr;
	assert(host.start(&raw) == ZT_RESULT_OK);
	auto* node = reinterpret_cast<ZeroTier::Node*>(raw);
	assert(node->join(id, nullptr, nullptr) == ZT_RESULT_OK);
	{
		const auto network = node->network(id);
		ZeroTier::NetworkConfig config;
		config.networkId = id;
		config.issuedTo = node->RR->identity.address();
		config.type = ZT_NETWORK_TYPE_PUBLIC;
		config.ruleCount = 1;
		config.rules[0].t = ZT_NETWORK_RULE_ACTION_ACCEPT;
		assert(network->setConfiguration(nullptr, config, false) == 2);
		ZeroTier::Identity remote;
		remote.generate();
		ZeroTier::SharedPtr<ZeroTier::Peer> peer(new ZeroTier::Peer(node->RR, node->RR->identity, remote));
		const auto mac = network->mac();
		const uint8_t data[] = { 1, 2 };
		volatile int64_t next = 0;
		const auto submit = [&] {
			assert(ZT_Node_processVirtualNetworkFrame(raw, nullptr, 1000, id, mac.toInt(), mac.toInt(), 0x88b5, 0, data, sizeof(data), &next) == ZT_RESULT_OK);
		};
		assert(network->gate(nullptr, peer));
		const auto queued = network->frameAuthorization();
		assert(queued.valid());
		const auto snapshot = ZT_RustTier_networkSnapshotRevision(raw, id);
		submit();
		assert(host.frames == 1);
		network->setAccessDenied(nullptr);
		assert(! queued.valid());
		assert(ZT_RustTier_networkSnapshotRevision(raw, id) != snapshot);
		assert(network->hasConfig() && ! network->gate(nullptr, peer));
		assert(network->filterIncomingPacket(nullptr, peer, config.issuedTo, mac, mac, data, sizeof(data), 0x88b5, 0) == 0);
		submit();
		assert(host.frames == 1);
		assert(network->setConfiguration(nullptr, config, false) == 2);
		assert(network->frameAuthorization().valid() && ! queued.valid());
		submit();
		assert(host.frames == 2);
	}
	ZT_Node_delete(raw);
}

void leaveReturnsHostPointer()
{
	constexpr uint64_t id = 0x123456789a000005;
	Host host;
	ZT_Node* raw = nullptr;
	assert(host.start(&raw) == ZT_RESULT_OK);
	int context = 7;
	void* returned = nullptr;
	assert(ZT_Node_join(raw, id, &context, nullptr) == ZT_RESULT_OK);
	assert(ZT_Node_leave(raw, id, &returned, nullptr) == ZT_RESULT_OK);
	assert(returned == &context);
	assert(ZT_Node_leave(raw, id, &returned, nullptr) == ZT_RESULT_OK);
	assert(returned == nullptr);
	ZT_Node_delete(raw);
}

void networkMetricsFollowTheLastActiveMember()
{
	constexpr uint64_t id = 0x123456789a000005;
	Host first, second;
	ZT_Node* a = nullptr;
	ZT_Node* b = nullptr;
	assert(first.start(&a) == ZT_RESULT_OK && second.start(&b) == ZT_RESULT_OK);
	assert(ZT_Node_join(a, id, nullptr, nullptr) == ZT_RESULT_OK);
	assert(ZT_Node_join(b, id, nullptr, nullptr) == ZT_RESULT_OK);
	const auto published = [] {
		ZT_RustTier_TransportMetrics transport{};
		std::string metrics;
		const auto capture = [](void* out, const uint8_t* text, size_t size) {
			static_cast<std::string*>(out)->assign(reinterpret_cast<const char*>(text), size);
		};
		assert(ZT_RustTier_exportMetrics(&transport, &metrics, capture) == ZT_RESULT_OK);
		return metrics.find("network_id=\"123456789a000005\"") != std::string::npos;
	};
	assert(published());
	assert(ZT_Node_leave(a, id, nullptr, nullptr) == ZT_RESULT_OK);
	assert(published());
	assert(ZT_Node_leave(b, id, nullptr, nullptr) == ZT_RESULT_OK);
	assert(! published());
	ZT_Node_delete(a);
	ZT_Node_delete(b);
}

}

int main()
{
	nodeInitializationRecoversFromTopologyFailure();
	controllerBlocksDeduplicateOnlyAfterPersistence();
	cachedPeerIsReturnedOnFirstLookup();
	endpointReplacementIsAtomic();
	blockedNetworksStopSynchronousFrames();
	leaveReturnsHostPointer();
	networkMetricsFollowTheLastActiveMember();
}

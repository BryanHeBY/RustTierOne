// Exercise native node initialization and state handling with a local host fixture.

#include "node/Node.hpp"
#include "node/Peer.hpp"
#include "node/Revocation.hpp"
#include "node/Topology.hpp"

#include <cassert>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <mutex>
#include <set>
#include <stdexcept>
#include <thread>

namespace {

struct Host {
	bool failPlanetRead = false;
	bool dropNetworkWrites = false;
	bool failNetworkWrite = false;
	unsigned int networkWrites = 0;
	std::string networkState;
	uint64_t peerId = 0;
	std::string peerState;
	unsigned int frames = 0;
	bool holdPortUp = false;
	int nextPortError = 0;
	bool portUpEntered = false;
	bool leaveStarted = false;
	bool holdFrame = false;
	bool frameEntered = false;
	bool captureWire = false;
	int wireResult = 0;
	std::vector<std::vector<unsigned char>> wire;
	std::mutex portMutex;
	std::condition_variable portChanged;
	std::vector<ZT_VirtualNetworkConfigOperation> portEvents;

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
			if (host.failNetworkWrite) {
				throw std::bad_alloc();
			}
			++host.networkWrites;
			if (! host.dropNetworkWrites) {
				host.networkState = length > 0 ? std::string(static_cast<const char*>(input), length) : std::string();
			}
		}
	}

	static void event(ZT_Node*, void*, void*, ZT_Event, const void*) {}
	static int configurePort(ZT_Node* node, void* user, void*, uint64_t id, void**, ZT_VirtualNetworkConfigOperation operation, const ZT_VirtualNetworkConfig* config)
	{
		auto& host = *static_cast<Host*>(user);
		std::unique_lock<std::mutex> lock(host.portMutex);
		if (operation == ZT_VIRTUAL_NETWORK_CONFIG_OPERATION_UP && host.holdPortUp && ! host.portUpEntered) {
			host.portUpEntered = true;
			host.portChanged.notify_all();
			host.portChanged.wait(lock, [&] { return ! host.holdPortUp; });
		}
		if (operation == ZT_VIRTUAL_NETWORK_CONFIG_OPERATION_UP || operation == ZT_VIRTUAL_NETWORK_CONFIG_OPERATION_CONFIG_UPDATE) {
			auto* current = ZT_Node_networkConfig(node, id);
			assert(current && (current->status == config->status || (current->portError && ! config->portError)));
			ZT_Node_freeQueryResult(node, current);
		}
		host.portEvents.push_back(operation);
		host.portChanged.notify_all();
		const int error = host.nextPortError;
		host.nextPortError = 0;
		return error;
	}
	static void frame(ZT_Node* node, void* user, void*, uint64_t id, void**, uint64_t, uint64_t, unsigned int, unsigned int, const void*, unsigned int)
	{
		auto& host = *static_cast<Host*>(user);
		std::unique_lock<std::mutex> lock(host.portMutex);
		++host.frames;
		if (host.holdFrame) {
			auto* current = ZT_Node_networkConfig(node, id);
			assert(current && current->status == ZT_NETWORK_STATUS_OK);
			ZT_Node_freeQueryResult(node, current);
			host.frameEntered = true;
			host.portChanged.notify_all();
			host.portChanged.wait(lock, [&] { return ! host.holdFrame; });
		}
	}

	ZT_ResultCode start(ZT_Node** node)
	{
		ZT_Node_Config config{};
		ZT_Node_Callbacks callbacks{};
		callbacks.stateGetFunction = load;
		callbacks.statePutFunction = save;
		callbacks.eventCallback = event;
		callbacks.wirePacketSendFunction = [](ZT_Node*, void* user, void*, int64_t, const sockaddr_storage*, const void* data, unsigned int size, unsigned int) {
			auto& host = *static_cast<Host*>(user);
			if (host.captureWire) {
				const auto* bytes = static_cast<const unsigned char*>(data);
				host.wire.emplace_back(bytes, bytes + size);
			}
			return host.wireResult;
		};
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
		assert(network->filterIncomingPacket(nullptr, peer, config.issuedTo, mac, mac, data, sizeof(data), 0x88b5, 0, queued) == 0);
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

void leaveWaitsForThePortUpCallback()
{
	constexpr uint64_t id = 0x123456789a000005;
	Host host;
	ZT_Node* raw = nullptr;
	assert(host.start(&raw) == ZT_RESULT_OK);
	host.holdPortUp = true;
	std::thread join([&] { assert(ZT_Node_join(raw, id, nullptr, nullptr) == ZT_RESULT_OK); });
	{
		std::unique_lock<std::mutex> lock(host.portMutex);
		assert(host.portChanged.wait_for(lock, std::chrono::seconds(2), [&] { return host.portUpEntered; }));
	}
	// Both IDs collided with the earlier striped membership locks.
	std::thread independent([&] { assert(ZT_Node_join(raw, id + 64, nullptr, nullptr) == ZT_RESULT_OK); });
	{
		std::unique_lock<std::mutex> lock(host.portMutex);
		assert(host.portChanged.wait_for(lock, std::chrono::seconds(2), [&] { return host.portEvents.size() == 1; }));
	}
	independent.join();
	std::thread leave([&] {
		{
			std::lock_guard<std::mutex> lock(host.portMutex);
			host.leaveStarted = true;
			host.portChanged.notify_all();
		}
		assert(ZT_Node_leave(raw, id, nullptr, nullptr) == ZT_RESULT_OK);
	});
	{
		std::unique_lock<std::mutex> lock(host.portMutex);
		assert(host.portChanged.wait_for(lock, std::chrono::seconds(2), [&] { return host.leaveStarted; }));
		assert(! host.portChanged.wait_for(lock, std::chrono::milliseconds(100), [&] { return host.portEvents.size() != 1; }));
		host.holdPortUp = false;
		host.portChanged.notify_all();
	}
	join.join();
	leave.join();
	const std::vector<ZT_VirtualNetworkConfigOperation> events {
		ZT_VIRTUAL_NETWORK_CONFIG_OPERATION_UP,
		ZT_VIRTUAL_NETWORK_CONFIG_OPERATION_UP, ZT_VIRTUAL_NETWORK_CONFIG_OPERATION_DESTROY
	};
	assert(host.portEvents == events);
	ZT_Node_delete(raw);
}

void retriesPortErrorWithoutResavingConfiguration()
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
		config.revision = 1;
		host.nextPortError = EAGAIN;
		assert(network->setConfiguration(nullptr, config, true) == 2);
		assert(network->status() == ZT_NETWORK_STATUS_PORT_ERROR);
		const auto writes = host.networkWrites;
		assert(network->setConfiguration(nullptr, config, true) == 2);
		assert(network->status() == ZT_NETWORK_STATUS_OK && network->frameAuthorization().valid());
		assert(host.networkWrites == writes && host.portEvents.size() == 3);
		host.nextPortError = EAGAIN;
		network->setAccessDenied(nullptr);
		ZT_VirtualNetworkConfig denied;
		network->externalConfig(&denied);
		assert(denied.status == ZT_NETWORK_STATUS_ACCESS_DENIED && denied.portError == EAGAIN);
		const auto deniedWrites = host.networkWrites;
		volatile int64_t deadline = 0;
		assert(ZT_Node_processBackgroundTasks(raw, nullptr, 10000, &deadline) == ZT_RESULT_OK);
		network->externalConfig(&denied);
		assert(denied.status == ZT_NETWORK_STATUS_ACCESS_DENIED && ! denied.portError);
		assert(host.networkWrites == deniedWrites && ! network->frameAuthorization().valid());
	}
	ZT_Node_delete(raw);
}

void leaveWaitsForAFrameAtTheAdvertisedMtu()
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
		config.mtu = ZT_MAX_MTU;
		assert(network->setConfiguration(nullptr, config, false) == 2);
		ZT_VirtualNetworkConfig visible;
		network->externalConfig(&visible);
		assert(visible.mtu == ZT_MAX_VIRTUAL_FRAME_PAYLOAD);
		std::vector<uint8_t> data(visible.mtu, 0);
		host.holdFrame = true;
		std::thread frame([&] {
			volatile int64_t next = 0;
			const auto mac = network->mac().toInt();
			assert(ZT_Node_processVirtualNetworkFrame(raw, nullptr, 1000, id, mac, mac, 0x88b5, 0, data.data(), data.size(), &next) == ZT_RESULT_OK);
		});
		{
			std::unique_lock<std::mutex> lock(host.portMutex);
			assert(host.portChanged.wait_for(lock, std::chrono::seconds(2), [&] { return host.frameEntered; }));
		}
		std::thread leave([&] {
			{
				std::lock_guard<std::mutex> lock(host.portMutex);
				host.leaveStarted = true;
				host.portChanged.notify_all();
			}
			assert(ZT_Node_leave(raw, id, nullptr, nullptr) == ZT_RESULT_OK);
		});
		{
			std::unique_lock<std::mutex> lock(host.portMutex);
			assert(host.portChanged.wait_for(lock, std::chrono::seconds(2), [&] { return host.leaveStarted; }));
			assert(! host.portChanged.wait_for(lock, std::chrono::milliseconds(100), [&] { return host.portEvents.size() > 2; }));
			host.holdFrame = false;
			host.portChanged.notify_all();
		}
		frame.join();
		leave.join();
		assert(host.frames == 1 && host.portEvents.back() == ZT_VIRTUAL_NETWORK_CONFIG_OPERATION_DESTROY);
	}
	ZT_Node_delete(raw);
}

void controllerCredentialUpdatesInvalidateOlderFrameDecisions()
{
	Host host;
	ZT_Node* raw = nullptr;
	assert(host.start(&raw) == ZT_RESULT_OK);
	auto* node = reinterpret_cast<ZeroTier::Node*>(raw);
	const auto& controller = node->RR->identity;
	const uint64_t id = (controller.address().toInt() << 24) | 1;
	assert(node->join(id, nullptr, nullptr) == ZT_RESULT_OK);
	{
		const auto network = node->network(id);
		ZeroTier::Identity member;
		member.generate();
		ZeroTier::NetworkConfig config;
		config.networkId = id;
		config.issuedTo = controller.address();
		config.type = ZT_NETWORK_TYPE_PRIVATE;
		assert(network->setConfiguration(nullptr, config, false) == 2);

		using ZeroTier::Credential;
		using ZeroTier::Membership;
		ZeroTier::Revocation membership(1, id, 0, 500, 0, member.address(), Credential::CREDENTIAL_TYPE_COM);
		ZeroTier::Revocation tag(2, id, 1, 200, 0, member.address(), Credential::CREDENTIAL_TYPE_TAG);
		assert(membership.sign(controller) && tag.sign(controller));
		for (bool membershipFirst : { false, true }) {
			Membership state;
			Membership::RevocationThresholds thresholds;
			state.setRevocationThresholds(&thresholds);
			assert(thresholds.recordVerified(membershipFirst ? membership : tag) == Membership::ADD_ACCEPTED_NEW);
			assert(thresholds.recordVerified(membershipFirst ? tag : membership) == Membership::ADD_ACCEPTED_NEW);
			assert(state.comRevocationThreshold() == 500);
		}
		const auto admitted = network->frameAuthorization();
		assert(admitted.valid());
		assert(network->addCredential(nullptr, controller.address(), membership) == Membership::ADD_ACCEPTED_NEW);
		assert(! admitted.valid() && network->frameAuthorization().valid());
		const auto updated = network->frameAuthorization();
		network->clean();
		assert(network->addCredential(nullptr, controller.address(), membership) == Membership::ADD_ACCEPTED_REDUNDANT);
		assert(network->addCredential(nullptr, controller.address(), tag) == Membership::ADD_ACCEPTED_NEW);
		ZeroTier::Tag oldTag(id, 199, member.address(), 1, 5);
		assert(oldTag.sign(controller));
		assert(network->addCredential(nullptr, oldTag) == Membership::ADD_REJECTED);
		assert(! updated.valid());
		network->clean();
		const auto refreshed = network->frameAuthorization();
		assert(network->addCredential(nullptr, oldTag) == Membership::ADD_REJECTED);
		assert(network->addCredential(nullptr, controller.address(), tag) == Membership::ADD_ACCEPTED_REDUNDANT);
		assert(refreshed.valid());
	}
	ZT_Node_delete(raw);
}

void directHelloStaysWithinTheMtuAndRotatesMoonAnnouncements()
{
	using namespace ZeroTier;
	Host host;
	host.captureWire = true;
	ZT_Node* raw = nullptr;
	assert(host.start(&raw) == ZT_RESULT_OK);
	auto* node = reinterpret_cast<Node*>(raw);
	const InetAddress destination("192.0.2.9/9993");
	ZT_RustTier_PhysicalPath limit{};
	limit.network = InetAddress("192.0.2.9/32");
	limit.configuration.mtu = 510;
	Identity remote;
	remote.generate();
	{
		Peer peer(node->RR, node->RR->identity, remote);
		for (const int encrypted : { 0, 1 }) {
			ZT_Node_Config options{};
			options.enableEncryptedHello = encrypted;
			assert(ZT_RustTier_configureLocal(raw, &options, &limit, 1) == ZT_RESULT_OK);
			std::set<uint64_t> observed;
			for (unsigned int hello = 0; hello < 4; ++hello) {
				host.wire.clear();
				peer.sendHELLO(nullptr, 1, destination, node->now());
				assert(host.wire.size() == 1);
				assert(host.wire[0].size() <= 510);
				Packet packet(host.wire[0].data(), host.wire[0].size());
				assert(packet.dearmor(peer.key(), nullptr, remote) && packet.verb() == Packet::VERB_HELLO);
				Identity remoteLocal;
				InetAddress surface;
				unsigned int offset = ZT_PROTO_VERB_HELLO_IDX_IDENTITY;
				offset += remoteLocal.deserialize(packet, offset);
				offset += surface.deserialize(packet, offset);
				offset += 2 * sizeof(uint64_t);
				packet.cryptField(peer.key(), offset, packet.size() - offset);
				const auto count = packet.at<uint16_t>(offset);
				offset += sizeof(uint16_t);
				for (unsigned int i = 0; i < count; ++i) {
					assert(packet[offset++] == World::TYPE_MOON);
					observed.insert(packet.at<uint64_t>(offset));
					offset += 2 * sizeof(uint64_t);
				}
				assert(offset == packet.size());
				if (! encrypted && hello == 0) {
					assert(count == 0);
					for (uint64_t moon = 1; moon <= 24; ++moon) {
						assert(ZT_Node_orbit(raw, nullptr, moon, remote.address().toInt()) == ZT_RESULT_OK);
					}
				}
			}
			assert(observed.size() == 24);
		}
		// The largest configured UDP MTU exceeds the protocol Packet buffer.
		for (uint64_t moon = 25; moon <= 640; ++moon) {
			assert(ZT_Node_orbit(raw, nullptr, moon, remote.address().toInt()) == ZT_RESULT_OK);
		}
		ZT_Node_Config options{};
		options.enableEncryptedHello = 1;
		limit.configuration.mtu = ZT_MAX_PHYSMTU;
		assert(ZT_RustTier_configureLocal(raw, &options, &limit, 1) == ZT_RESULT_OK);
		host.wire.clear();
		peer.sendHELLO(nullptr, 1, destination, node->now());
		assert(host.wire.size() == 1);
		assert(host.wire[0].size() >= ZT_PROTO_MAX_PACKET_LENGTH - 16);
		assert(host.wire[0].size() <= ZT_PROTO_MAX_PACKET_LENGTH);
	}
	ZT_Node_delete(raw);
}

void pathPushMetricsCountOneAttemptPerWireCallback()
{
	using namespace ZeroTier;
	Host host;
	host.captureWire = true;
	ZT_Node* raw = nullptr;
	assert(host.start(&raw) == ZT_RESULT_OK);
	auto* node = reinterpret_cast<Node*>(raw);
	const int64_t now = 2 * ZT_DIRECT_PATH_PUSH_INTERVAL;
	volatile int64_t deadline = 0;
	assert(ZT_Node_processBackgroundTasks(raw, nullptr, now, &deadline) == ZT_RESULT_OK);
	const InetAddress local("192.0.2.8/9993");
	assert(ZT_Node_addLocalInterfaceAddress(raw, &local));
	Identity remote;
	remote.generate();
	{
		Peer peer(node->RR, node->RR->identity, remote);
		const auto path = node->RR->topology->getPath(1, InetAddress("192.0.2.9/9993"));
		for (int sendResult : { 0, -1 }) {
			host.wireResult = sendResult;
			assert(ZT_Node_processBackgroundTasks(raw, nullptr, node->now() + now, &deadline) == ZT_RESULT_OK);
			host.wire.clear();
			const auto before = Metrics::pkt_push_direct_paths_out.value();
			peer.received(nullptr, path, 1, 1, 0, Packet::VERB_ECHO, 0, Packet::VERB_NOP, true, 0, ZT_QOS_NO_FLOW);
			unsigned int count = 0;
			for (const auto& bytes : host.wire) {
				Packet packet(bytes.data(), bytes.size());
				if (packet.dearmor(peer.key(), nullptr, remote) && packet.verb() == Packet::VERB_PUSH_DIRECT_PATHS) {
					++count;
				}
			}
			assert(count == 1);
			assert(Metrics::pkt_push_direct_paths_out.value() - before == count);
		}
	}
	ZT_Node_delete(raw);
}

void redirectAndReprobePreserveReceiveHistory()
{
	Host host;
	ZT_Node* raw = nullptr;
	assert(host.start(&raw) == ZT_RESULT_OK);
	auto* node = reinterpret_cast<ZeroTier::Node*>(raw);
	{
		auto* topology = node->RR->topology;
		ZeroTier::Identity remote;
		remote.generate();
		auto peer = topology->addPeer(nullptr, ZeroTier::SharedPtr<ZeroTier::Peer>(new ZeroTier::Peer(node->RR, node->RR->identity, remote)));
		const auto origin = topology->getPath(1, ZeroTier::InetAddress("192.0.2.8/9993"));
		const ZeroTier::InetAddress address("192.0.2.9/9993");
		const auto path = topology->getPath(1, address);
		peer->clusterRedirect(nullptr, origin, address, node->now());
		const auto lastReceive = [&] {
			ZT_Peer snapshot{};
			assert(ZT_RustTier_queryPeer(raw, remote.address().toInt(), &snapshot) == ZT_RESULT_OK && snapshot.pathCount == 1);
			return snapshot.paths[0].lastReceive;
		};
		assert(lastReceive() == 0);
		peer->received(nullptr, path, 0, 42, 0, ZeroTier::Packet::VERB_OK, 7, ZeroTier::Packet::VERB_HELLO, false, 0, ZT_QOS_NO_FLOW);
		assert(lastReceive() == 1000);
		peer->resetWithinScope(nullptr, address.ipScope(), AF_INET, 1600);
		assert(lastReceive() == 1000);
	}
	ZT_Node_delete(raw);
}

void configurationFailureKeepsAuthorizationAndCanBeRetried()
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
		config.revision = 1;
		assert(network->setConfiguration(nullptr, config, true) == 2);
		const auto authorization = network->frameAuthorization();
		config.revision = 2;
		host.failNetworkWrite = true;
		assert(network->setConfiguration(nullptr, config, true) == 0);
		assert(authorization.valid());
		assert(host.portEvents.size() == 2);
		host.failNetworkWrite = false;
		assert(network->setConfiguration(nullptr, config, true) == 2);
		assert(! authorization.valid());
		assert(network->frameAuthorization().valid());
		assert(host.portEvents.size() == 3);
	}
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
	leaveWaitsForThePortUpCallback();
	configurationFailureKeepsAuthorizationAndCanBeRetried();
	retriesPortErrorWithoutResavingConfiguration();
	leaveWaitsForAFrameAtTheAdvertisedMtu();
	controllerCredentialUpdatesInvalidateOlderFrameDecisions();
	directHelloStaysWithinTheMtuAndRotatesMoonAnnouncements();
	pathPushMetricsCountOneAttemptPerWireCallback();
	redirectAndReprobePreserveReceiveHistory();
	networkMetricsFollowTheLastActiveMember();
}

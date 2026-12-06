// Serve signed network configurations and browser challenges on an isolated test link.
#include "include/ZeroTierOne.h"
#include "node/NetworkController.hpp"
#include "echo-peer.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <map>
#include <optional>
#include <string_view>
#if !defined(_WIN32)
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <unistd.h>
#endif

using namespace ZeroTier;

namespace {

constexpr const char *login_url = "https://login.example.invalid/start?mode=legacy";

int64_t now_ms()
{
	return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch())
		.count();
}

// This controller serves fixed challenges and configurations on an isolated link.
class FixtureController : public NetworkController {
	Sender *sender = nullptr;
	Identity signer;
	std::filesystem::path home;
	std::string issuer;
	uint64_t tun_network = 0;
	uint64_t tun_revision = 1;
	std::map<Address, unsigned int> tun_members;
	uint64_t route_network = 0;
	uint64_t route_revision = 1;
	std::map<Address, unsigned int> route_members;
	struct PrivateMember {
		Identity identity;
		unsigned int host;
	};
	uint64_t private_network = 0;
	uint64_t private_revision = 1;
	std::map<Address, PrivateMember> private_members;

  public:
	FixtureController(std::filesystem::path home, std::string issuer) : home(std::move(home)), issuer(std::move(issuer))
	{
	}

	void init(const Identity &identity, Sender *link) override
	{
		signer = identity;
		sender = link;
	}

	void push_tun_update()
	{
		if (tun_members.empty()) {
			return;
		}
		uint64_t revision = 0;
		std::ifstream(home / "tun-revision") >> revision;
		if (revision <= tun_revision || revision > 5) {
			return;
		}
		tun_revision = revision;
		for (const auto &[peer, host] : tun_members) {
			serve_tun(0, peer, host);
		}
	}

	void push_private_update()
	{
		if (private_members.size() < 2) {
			return;
		}
		uint64_t revision = 0;
		std::ifstream(home / "private-revision") >> revision;
		if (revision <= private_revision || revision > 6) {
			return;
		}
		private_revision = revision;
		for (const auto &[peer, member] : private_members) {
			if (member.host == 2 || is_bridge_revision()) {
				serve_private(0, member);
			}
		}
	}

	void push_route_update()
	{
		if (route_members.empty()) {
			return;
		}
		uint64_t revision = 0;
		std::ifstream(home / "route-revision") >> revision;
		const auto limit = std::filesystem::is_regular_file(home / "desktop-routes") ? 5U : 4U;
		if (revision <= route_revision || revision > limit) {
			return;
		}
		route_revision = revision;
		for (const auto &[peer, host] : route_members) {
			serve_routes(0, peer, host);
		}
	}

	void request(uint64_t network, const InetAddress &, uint64_t request, const Identity &identity,
				 const Dictionary<ZT_NETWORKCONFIG_METADATA_DICT_CAPACITY> &) override
	{
		Dictionary<4096> payload;
		switch (network & 0xff) {
		case 1:
			payload.add(ZT_AUTHINFO_DICT_KEY_VERSION, uint64_t(0));
			payload.add(ZT_AUTHINFO_DICT_KEY_AUTHENTICATION_URL, login_url);
			break;
		case 2: {
			char state[64];
			std::snprintf(state, sizeof(state), "fixture-state_%016llx", static_cast<unsigned long long>(network));
			if (!issuer.empty() && std::filesystem::is_regular_file(home / "oidc-authorized")) {
				serve_authorized(network, request, identity, state);
				return;
			}
			const auto endpoint = issuer.empty() ? "https://controller.example.invalid/sso" : issuer + "/central";
			payload.add(ZT_AUTHINFO_DICT_KEY_VERSION, uint64_t(1));
			payload.add(ZT_AUTHINFO_DICT_KEY_ISSUER_URL,
						issuer.empty() ? "https://issuer.example.invalid/oidc" : issuer.c_str());
			payload.add(ZT_AUTHINFO_DICT_KEY_CENTRAL_ENDPOINT_URL, endpoint.c_str());
			payload.add(ZT_AUTHINFO_DICT_KEY_CLIENT_ID, "rusttier-test");
			payload.add(ZT_AUTHINFO_DICT_KEY_SSO_PROVIDER, "default");
			payload.add(ZT_AUTHINFO_DICT_KEY_NONCE, "fixture-nonce");
			payload.add(ZT_AUTHINFO_DICT_KEY_STATE, state);
			break;
		}
		case 3: {
			NetworkConfig config;
			config.networkId = network;
			config.issuedTo = identity.address();
			config.revision = 1;
			config.timestamp = now_ms();
			config.type = ZT_NETWORK_TYPE_PUBLIC;
			config.mtu = 1500;
			config.ssoEnabled = true;
			config.authenticationExpiryTime = config.timestamp + 120000;
			std::snprintf(config.authenticationURL, sizeof(config.authenticationURL), "%s", login_url);
			sender->ncSendConfig(network, request, identity.address(), config, false);
			return;
		}
		case 4: {
			tun_network = network;
			const auto peer = identity.address();
			const auto member = tun_members.try_emplace(peer, static_cast<unsigned int>(tun_members.size() + 1)).first;
			serve_tun(request, peer, member->second);
			return;
		}
		case 5: {
			private_network = network;
			const auto peer = identity.address();
			const auto member =
				private_members
					.try_emplace(peer, PrivateMember{identity, static_cast<unsigned int>(private_members.size() + 1)})
					.first;
			serve_private(request, member->second);
			return;
		}
		case 6: {
			route_network = network;
			const auto peer = identity.address();
			const auto member =
				route_members.try_emplace(peer, static_cast<unsigned int>(route_members.size() + 1)).first;
			serve_routes(request, peer, member->second);
			return;
		}
		default:
			return;
		}
		sender->ncSendError(network, request, identity.address(), NC_ERROR_AUTHENTICATION_REQUIRED, payload.data(),
							payload.sizeBytes());
	}

  private:
	bool is_bridge_revision() const { return private_revision >= 4; }

	void serve_private(uint64_t request, const PrivateMember &member)
	{
		const auto peer = member.identity.address();
		if (member.host == 2 && std::filesystem::is_regular_file(home / "deny-private-member")) {
			sender->ncSendError(private_network, request, peer, NC_ERROR_ACCESS_DENIED, nullptr, 0);
			return;
		}
		if (member.host == 2 && std::filesystem::is_regular_file(home / "challenge-private-member")) {
			Dictionary<8192> payload;
			payload.add(ZT_AUTHINFO_DICT_KEY_VERSION, uint64_t(0));
			payload.add(ZT_AUTHINFO_DICT_KEY_AUTHENTICATION_URL, login_url);
			sender->ncSendError(private_network, request, peer, NC_ERROR_AUTHENTICATION_REQUIRED, payload.data(),
								payload.sizeBytes());
			return;
		}
		if (member.host == 2 && std::filesystem::is_regular_file(home / "remove-private-network")) {
			sender->ncSendError(private_network, request, peer, NC_ERROR_OBJECT_NOT_FOUND, nullptr, 0);
			return;
		}
		NetworkConfig config;
		config.networkId = private_network;
		config.issuedTo = peer;
		config.revision = (member.host == 2 || is_bridge_revision()) ? private_revision : 1;
		config.timestamp = now_ms();
		config.type = ZT_NETWORK_TYPE_PRIVATE;
		config.flags = ZT_NETWORKCONFIG_FLAG_ENABLE_BROADCAST;
		config.multicastLimit = 64;
		config.mtu = 1500;
		config.credentialTimeMaxDelta = ZT_NETWORKCONFIG_DEFAULT_CREDENTIAL_TIME_DFL_MAX_DELTA;
		config.com =
			CertificateOfMembership(config.timestamp, config.credentialTimeMaxDelta, private_network, member.identity);
		if (!config.com.sign(signer)) {
			std::abort();
		}
		if (!std::filesystem::is_regular_file(home / "omit-private-ips")) {
			const auto number = std::to_string(member.host);
			config.staticIpCount = 2;
			config.staticIps[0] = InetAddress(("172.28.5." + number + "/24").c_str());
			config.staticIps[1] = InetAddress(("fd28:5::" + number + "/64").c_str());
			auto &owned = config.certificatesOfOwnership[0];
			owned = CertificateOfOwnership(private_network, config.timestamp, peer, 1);
			owned.addThing(config.staticIps[0]);
			owned.addThing(config.staticIps[1]);
			if (!owned.sign(signer)) {
				std::abort();
			}
			config.certificateOfOwnershipCount = 1;
		}
		if (private_revision == 4 || private_revision == 6) {
			for (const auto &[address, participant] : private_members) {
				if (participant.host == 2) {
					config.specialists[config.specialistCount++] =
						address.toInt() | ZT_NETWORKCONFIG_SPECIALIST_TYPE_ACTIVE_BRIDGE;
				}
			}
		}
		if (config.revision == 2) {
			config.rules[config.ruleCount].t = ZT_NETWORK_RULE_MATCH_ETHERTYPE;
			config.rules[config.ruleCount++].v.etherType = 0x0800;
			config.rules[config.ruleCount++].t = ZT_NETWORK_RULE_ACTION_DROP;
		}
		config.rules[config.ruleCount++].t = ZT_NETWORK_RULE_ACTION_ACCEPT;
		sender->ncSendConfig(private_network, request, peer, config, false);
	}

	void serve_tun(uint64_t request, const Address &peer, unsigned int host)
	{
		if (tun_revision == 4 && host == 2) {
			// The core sends a denial only in response to a configuration request.
			if (request) {
				sender->ncSendError(tun_network, request, peer, NC_ERROR_ACCESS_DENIED, nullptr, 0);
			}
			return;
		}
		NetworkConfig config;
		config.networkId = tun_network;
		config.issuedTo = peer;
		config.revision = tun_revision;
		config.timestamp = now_ms();
		config.type = ZT_NETWORK_TYPE_PUBLIC;
		config.flags = ZT_NETWORKCONFIG_FLAG_ENABLE_BROADCAST;
		config.multicastLimit = 64;
		config.mtu = tun_revision == 1 ? 1450 : (tun_revision == 2 ? 2300 : 1280);
		const std::string subnet = tun_revision == 1 ? "1" : "2";
		const std::string number = std::to_string(host);
		config.staticIpCount = 2;
		config.staticIps[0] = InetAddress(("172.26." + subnet + "." + number + "/24").c_str());
		config.staticIps[1] = InetAddress(("fd26:" + subnet + "::" + number + "/64").c_str());
		config.ruleCount = 1;
		config.rules[0].t = ZT_NETWORK_RULE_ACTION_ACCEPT;
		sender->ncSendConfig(tun_network, request, peer, config, false);
	}

	void serve_authorized(uint64_t network, uint64_t request, const Identity &identity, const char *state)
	{
		NetworkConfig config;
		config.networkId = network;
		config.issuedTo = identity.address();
		config.revision = 1;
		config.timestamp = now_ms();
		config.type = ZT_NETWORK_TYPE_PUBLIC;
		config.mtu = 1500;
		config.ssoEnabled = true;
		config.ssoVersion = 1;
		std::snprintf(config.issuerURL, sizeof(config.issuerURL), "%s", issuer.c_str());
		std::snprintf(config.centralAuthURL, sizeof(config.centralAuthURL), "%s/central", issuer.c_str());
		std::snprintf(config.ssoClientID, sizeof(config.ssoClientID), "rusttier-test");
		std::snprintf(config.ssoNonce, sizeof(config.ssoNonce), "fixture-nonce");
		std::snprintf(config.ssoState, sizeof(config.ssoState), "%s", state);
		sender->ncSendConfig(network, request, identity.address(), config, false);
	}

	void serve_routes(uint64_t request, const Address &peer, unsigned int host)
	{
		NetworkConfig config;
		config.networkId = route_network;
		config.issuedTo = peer;
		config.revision = route_revision;
		config.timestamp = now_ms();
		config.type = ZT_NETWORK_TYPE_PUBLIC;
		config.flags = ZT_NETWORKCONFIG_FLAG_ENABLE_BROADCAST;
		config.multicastLimit = 64;
		config.mtu = route_revision == 2 ? 1280 : 1500;
		const bool desktop = std::filesystem::is_regular_file(home / "desktop-routes");
		const auto assigned_host = route_revision == 4 && host != 1 && !desktop ? host + 32 : host;
		const bool host_prefixes = desktop && host != 1 && route_revision != 4;
		char ipv6[32];
		std::snprintf(ipv6, sizeof(ipv6), "fd27:6::%x/%d", assigned_host, host_prefixes ? 128 : 64);
		config.staticIpCount = 2;
		config.staticIps[0] =
			InetAddress(("172.27.6." + std::to_string(assigned_host) + (host_prefixes ? "/32" : "/24")).c_str());
		config.staticIps[1] = InetAddress(ipv6);
		if (host != 1 && route_revision != 3) {
			config.routeCount = 2;
			config.routes[0].target = InetAddress("198.51.100.0/24");
			config.routes[0].via = InetAddress(route_revision == 2 ? "172.27.6.11" : "172.27.6.1");
			config.routes[1].target = InetAddress("2001:db8:717::/64");
			config.routes[1].via = InetAddress(route_revision == 2 ? "fd27:6::11" : "fd27:6::1");
		}
		if (desktop && host != 1) {
			// More specific gateway routes precede the links needed to reach them.
			// At revision two, a second gateway for each destination wins by metric.
			config.routeCount = route_revision == 2 ? 6 : 4;
			config.routes[0].target = InetAddress("198.51.100.8/32");
			config.routes[0].via = InetAddress("172.27.6.1");
			config.routes[0].metric = 20;
			config.routes[1].target = InetAddress("2001:db8:717::8/128");
			config.routes[1].via = InetAddress("fd27:6::1");
			config.routes[1].metric = 20;
			config.routes[2].target = InetAddress("172.27.6.0/24");
			config.routes[3].target = InetAddress("fd27:6::/64");
			config.routes[2].via = config.routes[3].via = InetAddress();
			if (route_revision == 2) {
				config.routes[4] = config.routes[0];
				config.routes[4].via = InetAddress("172.27.6.11");
				config.routes[4].metric = 5;
				config.routes[5] = config.routes[1];
				config.routes[5].via = InetAddress("fd27:6::11");
				config.routes[5].metric = 5;
			}
		}
		if (desktop && host != 1 && route_revision == 4) {
			// The controller suggests gateways for exactly the assigned link
			// prefixes. The host's connected routes must still win.
			config.routes[2].via = InetAddress("172.27.6.1");
			config.routes[3].via = InetAddress("fd27:6::1");
			config.routes[2].metric = config.routes[3].metric = 1;
		}

		if (desktop && host != 1 && route_revision == 5) {
			config.routes[0] = config.routes[2];
			config.routes[1] = config.routes[3];
			config.routeCount = 2;
		}

		if (host != 1 && route_revision != 3 && std::filesystem::is_regular_file(home / "serve-managed-dns")) {
			const bool second = route_revision != 1;
			std::snprintf(config.dns.domain, sizeof(config.dns.domain), "%s",
						  second ? "second.rusttier.example" : "first.rusttier.example");
			config.dns.server_addr[0] = InetAddress(second ? "fd27:6::1" : "172.27.6.1");
			config.dnsCount = 1;
		}
		config.ruleCount = 1;
		config.rules[0].t = ZT_NETWORK_RULE_ACTION_ACCEPT;
		sender->ncSendConfig(route_network, request, peer, config, false);
	}
};

#ifdef _WIN32
using Socket = SOCKET;
using SocketLength = int;
using PollFd = WSAPOLLFD;

int wait_socket(PollFd &socket, int timeout) { return WSAPoll(&socket, 1, timeout); }
#else
using Socket = int;
using SocketLength = socklen_t;
using PollFd = pollfd;

int wait_socket(PollFd &socket, int timeout)
{
	const auto result = poll(&socket, 1, timeout);
	return result < 0 && errno == EINTR ? 0 : result;
}
#endif

struct Host {
	Socket socket;
	std::filesystem::path home;
	std::optional<EchoPeer> echo;
};

void receive_frame(ZT_Node *, void *user, void *, uint64_t, void **, uint64_t source, uint64_t, unsigned type, unsigned,
				   const void *bytes, unsigned length)
{
	auto &echo = static_cast<Host *>(user)->echo;
	if (echo) {
		echo->receive(source, type, bytes, length);
	}
}

int load_state(ZT_Node *, void *user, void *, ZT_StateObjectType type, const uint64_t id[2], void *buffer,
			   unsigned int capacity)
{
	const auto &home = static_cast<Host *>(user)->home;
	std::filesystem::path path;
	if (type == ZT_STATE_OBJECT_IDENTITY_SECRET) {
		path = home / "identity.secret";
	}
	else if (type == ZT_STATE_OBJECT_IDENTITY_PUBLIC) {
		path = home / "identity.public";
	}
	else if (type == ZT_STATE_OBJECT_PLANET) {
		path = home / "planet";
	}
	else if (type == ZT_STATE_OBJECT_MOON) {
		char name[22];
		std::snprintf(name, sizeof(name), "%016llx.moon", static_cast<unsigned long long>(id[0]));
		path = home / "moons.d" / name;
	}
	else {
		return -1;
	}
	std::ifstream input(path, std::ios::binary | std::ios::ate);
	const auto size = input.tellg();
	if (size < 0 || size > capacity) {
		return -1;
	}
	return input.seekg(0).read(static_cast<char *>(buffer), size) ? static_cast<int>(size) : -1;
}

int send_packet(ZT_Node *, void *user, void *, int64_t, const sockaddr_storage *remote, const void *bytes,
				unsigned int length, unsigned int)
{
	SocketLength address_size;
	switch (remote->ss_family) {
	case AF_INET:
		address_size = sizeof(sockaddr_in);
		break;
	case AF_INET6:
		address_size = sizeof(sockaddr_in6);
		break;
	default:
		return -1;
	}
	const auto sent = sendto(static_cast<Host *>(user)->socket, static_cast<const char *>(bytes),
							 static_cast<int>(length), 0, reinterpret_cast<const sockaddr *>(remote), address_size);
	return sent >= 0 && static_cast<unsigned>(sent) == length ? 0 : -1;
}

bool check_result(const char *operation, ZT_ResultCode result)
{
	if (result == ZT_RESULT_OK) {
		return true;
	}
	std::fprintf(stderr, "%s failed with ZeroTier result %d\n", operation, static_cast<int>(result));
	return false;
}

} // namespace

int main(int argc, char **argv)
{
	if (argc != 4 && argc != 5) {
		std::fprintf(stderr, "usage: %s <state directory> <IP address> <moon ID> [test issuer URL|--echo]\n", argv[0]);
		return 2;
	}
	const bool echo = argc == 5 && std::string_view(argv[4]) == "--echo";
#ifdef _WIN32
	WSADATA winsock{};
	const int winsock_error = WSAStartup(MAKEWORD(2, 2), &winsock);
	if (winsock_error != 0) {
		std::fprintf(stderr, "WSAStartup failed with error %d\n", winsock_error);
		return 1;
	}
	const int socket_type = SOCK_DGRAM;
	const Socket invalid_socket = INVALID_SOCKET;
#else
#ifdef SOCK_CLOEXEC
	const int socket_type = SOCK_DGRAM | SOCK_CLOEXEC;
#else
	const int socket_type = SOCK_DGRAM;
#endif
	const Socket invalid_socket = -1;
#endif
	addrinfo hints{};
	hints.ai_flags = AI_NUMERICHOST | AI_NUMERICSERV;
	hints.ai_socktype = SOCK_DGRAM;
	addrinfo *local = nullptr;
	const int error = getaddrinfo(argv[2], "9993", &hints, &local);
	if (error != 0) {
		std::fprintf(stderr, "controller listen address %s: %s\n", argv[2], gai_strerror(error));
		return 1;
	}
	Host host{socket(local->ai_family, socket_type, 0), argv[1], std::nullopt};
#if !defined(_WIN32) && !defined(SOCK_CLOEXEC)
	if (host.socket != invalid_socket && fcntl(host.socket, F_SETFD, FD_CLOEXEC) < 0) {
		std::perror("could not set close-on-exec on the controller socket");
		freeaddrinfo(local);
		return 1;
	}
#endif
	const bool bound = host.socket != invalid_socket &&
					   bind(host.socket, local->ai_addr, static_cast<SocketLength>(local->ai_addrlen)) == 0;
	if (!bound) {
#ifdef _WIN32
		std::fprintf(stderr, "could not bind the controller UDP socket: Winsock error %d\n", WSAGetLastError());
#else
		std::perror("could not bind the controller UDP socket");
#endif
		freeaddrinfo(local);
		return 1;
	}
	freeaddrinfo(local);
	ZT_Node_Callbacks callbacks{};
	callbacks.stateGetFunction = load_state;
	callbacks.statePutFunction = [](ZT_Node *, void *, void *, ZT_StateObjectType, const uint64_t *, const void *,
									int) {};
	callbacks.wirePacketSendFunction = send_packet;
	callbacks.eventCallback = [](ZT_Node *, void *, void *, ZT_Event, const void *) {};
	if (echo) {
		host.echo.emplace();
		callbacks.virtualNetworkFrameFunction = receive_frame;
		callbacks.virtualNetworkConfigFunction = [](ZT_Node *, void *, void *, uint64_t, void **,
													ZT_VirtualNetworkConfigOperation,
													const ZT_VirtualNetworkConfig *) { return 0; };
	}
	ZT_Node_Config config{};
	ZT_Node *node = nullptr;
	if (!check_result("create controller node", ZT_Node_new(&node, &config, &host, nullptr, &callbacks, now_ms()))) {
		return 1;
	}
	const auto moon = std::strtoull(argv[3], nullptr, 16);
	if (ZT_Node_address(node) != moon) {
		std::fprintf(stderr, "controller identity does not match the Moon root\n");
		return 1;
	}
	if (!check_result("load controller Moon", ZT_Node_orbit(node, nullptr, moon, moon))) {
		return 1;
	}
	FixtureController controller(host.home, argc == 5 && !echo ? argv[4] : "");
	ZT_Node_setNetconfMaster(node, &controller);
	const uint64_t test_network = (moon << 24) | 6;
	if (echo && !check_result("join echo network", ZT_Node_join(node, test_network, nullptr, nullptr))) {
		return 1;
	}
	bool ready_for_echo = false;
	std::array<uint8_t, 65536> buffer;
	PollFd listener{host.socket, POLLIN, 0};
	int64_t deadline = 0;
	for (;;) {
		controller.push_tun_update();
		controller.push_private_update();
		controller.push_route_update();
		const auto now = now_ms();
		if (now >= deadline &&
			!check_result("run controller timers", ZT_Node_processBackgroundTasks(node, nullptr, now, &deadline))) {
			return 1;
		}
		if (host.echo) {
			if (!ready_for_echo && host.echo->configure(node, test_network)) {
				ready_for_echo = true;
				std::ofstream(host.home / "echo-ready").put('1');
			}
			if (ready_for_echo && !host.echo->flush(node, test_network, now, &deadline)) {
				std::fprintf(stderr, "send echo response failed\n");
				return 1;
			}
		}
		const int ready = wait_socket(listener, static_cast<int>(std::clamp<int64_t>(deadline - now, 0, 1000)));
		if (ready < 0) {
#ifdef _WIN32
			std::fprintf(stderr, "WSAPoll failed with error %d\n", WSAGetLastError());
#else
			std::perror("poll failed");
#endif
			return 1;
		}
		if (ready <= 0) {
			continue;
		}
		sockaddr_storage remote{};
		SocketLength addr_size = sizeof(remote);
		const auto length =
			recvfrom(host.socket, reinterpret_cast<char *>(buffer.data()), static_cast<int>(buffer.size()), 0,
					 reinterpret_cast<sockaddr *>(&remote), &addr_size);
		if (length > 0 &&
			!check_result("process controller datagram", ZT_Node_processWirePacket(node, nullptr, now_ms(), -1, &remote,
																				   buffer.data(), length, &deadline))) {
			return 1;
		}
	}
}

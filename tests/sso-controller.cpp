#include "include/ZeroTierOne.h"
#include "node/NetworkController.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <poll.h>
#include <unistd.h>

using namespace ZeroTier;

namespace {

constexpr const char* login_url = "https://login.example.invalid/start?mode=legacy";

int64_t now_ms()
{
	return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count();
}

// This controller serves fixed test challenges on an isolated link.
class FixtureController : public NetworkController {
	Sender* sender = nullptr;
	std::filesystem::path home;
	std::string issuer;

  public:
	FixtureController(std::filesystem::path home, std::string issuer) : home(std::move(home)), issuer(std::move(issuer)) {}

	void init(const Identity&, Sender* link) override { sender = link; }

	void request(uint64_t network, const InetAddress&, uint64_t request, const Identity& identity, const Dictionary<ZT_NETWORKCONFIG_METADATA_DICT_CAPACITY>&) override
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
				payload.add(ZT_AUTHINFO_DICT_KEY_ISSUER_URL, issuer.empty() ? "https://issuer.example.invalid/oidc" : issuer.c_str());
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
			default:
				return;
		}
		sender->ncSendError(network, request, identity.address(), NC_ERROR_AUTHENTICATION_REQUIRED, payload.data(), payload.sizeBytes());
	}

  private:
	void serve_authorized(uint64_t network, uint64_t request, const Identity& identity, const char* state)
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
};

struct Host {
	int socket;
	std::filesystem::path home;
};

int load_state(ZT_Node*, void* user, void*, ZT_StateObjectType type, const uint64_t id[2], void* buffer, unsigned int capacity)
{
	const auto& home = static_cast<Host*>(user)->home;
	std::filesystem::path path;
	if (type == ZT_STATE_OBJECT_IDENTITY_SECRET) {
		path = home / "identity.secret";
	}
	else if (type == ZT_STATE_OBJECT_IDENTITY_PUBLIC) {
		path = home / "identity.public";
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
	return input.seekg(0).read(static_cast<char*>(buffer), size) ? static_cast<int>(size) : -1;
}

int send_packet(ZT_Node*, void* user, void*, int64_t, const sockaddr_storage* remote, const void* bytes, unsigned int length, unsigned int)
{
	if (remote->ss_family != AF_INET) {
		return -1;
	}
	return sendto(static_cast<Host*>(user)->socket, bytes, length, 0, reinterpret_cast<const sockaddr*>(remote), sizeof(sockaddr_in)) == length ? 0 : -1;
}

} // namespace

int main(int argc, char** argv)
{
	if (argc != 4 && argc != 5) {
		std::fprintf(stderr, "usage: %s <state directory> <IPv4 address> <moon ID> [test issuer URL]\n", argv[0]);
		return 2;
	}
	Host host { socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0), argv[1] };
	sockaddr_in local {};
	local.sin_family = AF_INET;
	local.sin_port = htons(9993);
	if (host.socket < 0 || inet_pton(AF_INET, argv[2], &local.sin_addr) != 1 || bind(host.socket, reinterpret_cast<const sockaddr*>(&local), sizeof(local)) != 0) {
		return 1;
	}
	ZT_Node_Callbacks callbacks {};
	callbacks.stateGetFunction = load_state;
	callbacks.statePutFunction = [](ZT_Node*, void*, void*, ZT_StateObjectType, const uint64_t*, const void*, int) {};
	callbacks.wirePacketSendFunction = send_packet;
	callbacks.eventCallback = [](ZT_Node*, void*, void*, ZT_Event, const void*) {};
	ZT_Node_Config config {};
	ZT_Node* node = nullptr;
	if (ZT_Node_new(&node, &config, &host, nullptr, &callbacks, now_ms()) != ZT_RESULT_OK) {
		return 1;
	}
	const auto moon = std::strtoull(argv[3], nullptr, 16);
	if (ZT_Node_address(node) != moon || ZT_Node_orbit(node, nullptr, moon, moon) != ZT_RESULT_OK) {
		return 1;
	}
	FixtureController controller(host.home, argc == 5 ? argv[4] : "");
	ZT_Node_setNetconfMaster(node, &controller);
	std::array<uint8_t, 65536> buffer;
	pollfd listener { host.socket, POLLIN, 0 };
	int64_t deadline = 0;
	for (;;) {
		const auto now = now_ms();
		if (now >= deadline && ZT_Node_processBackgroundTasks(node, nullptr, now, &deadline) != ZT_RESULT_OK) {
			return 1;
		}
		const int ready = poll(&listener, 1, std::clamp<int64_t>(deadline - now, 0, 1000));
		if (ready < 0 && errno != EINTR) {
			return 1;
		}
		if (ready <= 0) {
			continue;
		}
		sockaddr_storage remote {};
		socklen_t addr_size = sizeof(remote);
		const auto length = recvfrom(host.socket, buffer.data(), buffer.size(), 0, reinterpret_cast<sockaddr*>(&remote), &addr_size);
		if (length > 0 && ZT_Node_processWirePacket(node, nullptr, now_ms(), -1, &remote, buffer.data(), length, &deadline) != ZT_RESULT_OK) {
			return 1;
		}
	}
}

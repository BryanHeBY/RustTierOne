// Exercise the public IP runtime from a process that only links the C SDK.
#define _POSIX_C_SOURCE 200809L

#include "RustTierOne.h"
#include <arpa/inet.h>
#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define FIRST UINT64_C(0xff5f645f65000000)
#define SECOND UINT64_C(0xff5f665f67000000)
#define SEED UINT64_C(0xa2b3c4d5e6)

static RT_Bytes bytes(const char *input) { return (RT_Bytes){(const uint8_t *)input, strlen(input)}; }

static int udp_socket(void)
{
	struct sockaddr_in local = {0};
	local.sin_family = AF_INET;
	local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	assert(fd >= 0);
	assert(bind(fd, (const struct sockaddr *)&local, sizeof(local)) == 0);
	return fd;
}

static uint64_t identity(const RT_Runtime *node)
{
	RT_StatusSnapshot *snapshot = NULL;
	assert(RT_Runtime_status(node, &snapshot) == RT_OK);
	uint64_t id = RT_StatusSnapshot_view(snapshot)->address;
	RT_StatusSnapshot_free(snapshot);
	assert(id != 0);
	return id;
}

static RT_IpPort *open_port(const RT_Runtime *node, uint64_t network, uint64_t *revision)
{
	RT_IpPort *port = NULL;
	assert(RT_Runtime_requestNetworkConfiguration(node, network) == RT_OK);
	assert(RT_Runtime_openIpPort(node, network, NULL, 0, &port) == RT_OK);
	for (unsigned int retry = 0; retry < 100; ++retry) {
		RT_NetworkSnapshot *snapshot = NULL;
		RT_ResultCode code = RT_IpPort_configuration(port, revision, &snapshot);
		if (code == RT_OK) {
			const RT_NetworkInfo *view = RT_NetworkSnapshot_view(snapshot);
			assert(view->id == network);
			uint32_t status = view->status;
			RT_NetworkSnapshot_free(snapshot);
			if (status == RT_NETWORK_OK)
				return port;
		}
		else {
			assert(code == RT_ERROR_NOT_FOUND);
		}
		nanosleep(&(struct timespec){.tv_nsec = 20000000L}, NULL);
	}
	fprintf(stderr, "network %016llx did not reach OK\n", (unsigned long long)network);
	abort();
}

static void check_buffer(RT_Buffer *buffer, const char *expected)
{
	RT_Bytes data = RT_Buffer_bytes(buffer);
	char *copy = malloc(data.size + 1);
	assert(copy);
	memcpy(copy, data.data, data.size);
	copy[data.size] = 0;
	assert(strstr(copy, expected));
	assert(!strstr(copy, "identity.secret"));
	assert(!strstr(copy, "authenticationUrl"));
	free(copy);
	RT_Buffer_free(buffer);
}

_Static_assert(sizeof(RT_PeerSpeedTestOptions) == 12, "Legacy options layout changed");
_Static_assert(sizeof(RT_PeerSpeedTestResult) == 72, "Legacy result layout changed");
_Static_assert(sizeof(RT_PeerMeasurementOptions) == 20, "Measurement options layout changed");
_Static_assert(sizeof(RT_PeerMeasurementResult) == 88, "Measurement result layout changed");
_Static_assert(offsetof(RT_PeerMeasurementResult, available) == 80, "Measurement flags moved");

int main(void)
{
	const char *temporary = getenv("TMPDIR");
	if (!temporary)
		temporary = "/tmp";
	char home[4096];
	assert(snprintf(home, sizeof(home), "%s/rt-c-runtime.XXXXXX", temporary) > 0);
	assert(mkdtemp(home));
	assert(RT_abiVersion() >= UINT32_C(0x00010004));
	RT_Runtime *runtime = NULL;
	assert(RT_Runtime_new(bytes(home), &runtime) == RT_OK);
	uint64_t saved = identity(runtime);
	RT_PeerNetworkIpList *peer_ips = NULL;
	assert(RT_Runtime_peerNetworkIps(runtime, &saved, 1, &peer_ips) == RT_OK);
	assert(RT_PeerNetworkIpList_count(peer_ips) == 0);
	RT_PeerNetworkIpList_free(peer_ips);
	assert(RT_Runtime_peerNetworkIps(runtime, NULL, 1, &peer_ips) == RT_ERROR_INVALID_ARGUMENT);
	assert(peer_ips == NULL);
	assert(RT_Runtime_requestPeerNetworkCredentials(runtime, 0, FIRST) == RT_ERROR_INVALID_ARGUMENT);
	assert(RT_Runtime_requestPeerNetworkCredentials(runtime, SEED, FIRST) == RT_ERROR_NOT_FOUND);
	uint64_t speed_network = 100;
	assert(RT_Runtime_selectPeerSpeedTestNetwork(runtime, SEED, &speed_network) == RT_ERROR_NOT_FOUND);
	assert(speed_network == 0);
	assert(RT_Runtime_selectPeerSpeedTestNetwork(runtime, 0, &speed_network) == RT_ERROR_INVALID_ARGUMENT);
	assert(RT_Runtime_selectPeerSpeedTestNetwork(runtime, SEED, NULL) == RT_ERROR_INVALID_ARGUMENT);
	RT_PeerSpeedTest *speed = NULL;
	const RT_PeerSpeedTestOptions invalid_limits = {.duration_ms = 1};
	assert(RT_Runtime_startPeerSpeedTest(runtime, SEED, FIRST, &invalid_limits, &speed) == RT_ERROR_INVALID_ARGUMENT);
	assert(speed == NULL);
	assert(RT_Runtime_setPeerSpeedTestResponder(runtime, 2) == RT_ERROR_INVALID_ARGUMENT);

	RT_PeerMeasurement *planned = NULL;
	RT_PeerMeasurementOptions measure_options = {0};
	measure_options.struct_size = sizeof(uint32_t);
	assert(RT_Runtime_startPeerMeasurement(runtime, SEED, FIRST, &measure_options, &planned) ==
		   RT_ERROR_INVALID_ARGUMENT);
	assert(planned == NULL);
	measure_options.struct_size = sizeof(measure_options);
	measure_options.mode = UINT32_MAX;
	assert(RT_Runtime_startPeerMeasurement(runtime, SEED, FIRST, &measure_options, &planned) ==
		   RT_ERROR_INVALID_ARGUMENT);
	assert(planned == NULL);
	measure_options.mode = RT_PEER_MEASUREMENT_PING;
	measure_options.duration_ms = 250;
	assert(RT_Runtime_startPeerMeasurement(runtime, SEED, FIRST, &measure_options, &planned) ==
		   RT_ERROR_INVALID_ARGUMENT);
	measure_options.duration_ms = 0;
	assert(RT_Runtime_startPeerMeasurement(runtime, SEED, FIRST, &measure_options, &planned) == RT_OK);
	assert(planned != NULL);
	RT_PeerMeasurementResult measured = {0};
	const RT_ResultCode planned_status = RT_PeerMeasurement_poll(planned, &measured);
	assert(planned_status == RT_ERROR_WOULD_BLOCK || planned_status == RT_ERROR_NOT_AUTHORIZED ||
		   planned_status == RT_ERROR_NOT_FOUND);
	assert(measured.available == 0);
	assert(RT_PeerMeasurement_cancel(planned) == RT_OK);
	RT_PeerMeasurement_free(planned);
	assert(RT_Runtime_setPeerSpeedTestResponder(runtime, 0) == RT_OK);
	assert(RT_Runtime_setPeerSpeedTestResponder(runtime, 1) == RT_OK);
	uint32_t support = 99;
	assert(RT_Runtime_peerSpeedTestSupport(runtime, SEED, FIRST, &support) == RT_ERROR_NOT_AUTHORIZED);
	assert(support == RT_SPEED_TEST_SUPPORT_UNCONFIRMED);
	assert(RT_Runtime_startPeerSpeedTest(runtime, SEED, FIRST, NULL, &speed) == RT_OK);
	RT_PeerSpeedTestResult measurement;
	RT_ResultCode test_status = RT_ERROR_WOULD_BLOCK;
	for (unsigned int retry = 0; retry < 100 && test_status == RT_ERROR_WOULD_BLOCK; ++retry) {
		nanosleep(&(struct timespec){.tv_nsec = 20000000L}, NULL);
		test_status = RT_PeerSpeedTest_poll(speed, &measurement);
	}
	assert(test_status == RT_ERROR_NOT_AUTHORIZED);
	assert(RT_PeerSpeedTest_cancel(speed) == RT_OK);
	assert(RT_PeerSpeedTest_poll(speed, &measurement) == RT_ERROR_NOT_AUTHORIZED);
	RT_PeerSpeedTest_free(speed);
	assert(RT_Runtime_waitStopped(runtime, 0) == RT_ERROR_TIMED_OUT);
	assert(RT_Runtime_setDisplayName(runtime, bytes("Office")) == RT_OK);
	assert(RT_Runtime_setPeerAlias(runtime, SEED, bytes("Office")) == RT_OK);
	assert(RT_Runtime_setPeerAlias(runtime, 0, bytes("invalid")) == RT_ERROR_INVALID_ARGUMENT);
	assert(RT_Runtime_setDisplayName(runtime, bytes("invalid\n")) == RT_ERROR_INVALID_ARGUMENT);
	RT_Buffer *name_view = NULL;
	assert(RT_Runtime_peerNameSettings(runtime, &name_view) == RT_OK);
	check_buffer(name_view, "\"displayName\":\"Office\"");
	assert(RT_Runtime_setDisplayName(runtime, (RT_Bytes){0}) == RT_OK);
	assert(RT_Runtime_peerNameSettings(runtime, &name_view) == RT_OK);
	check_buffer(name_view, "\"a2b3c4d5e6\":\"Office\"");
	assert(RT_Runtime_setPeerAlias(runtime, SEED, (RT_Bytes){0}) == RT_OK);
	assert(RT_Runtime_peerNameSettings(runtime, &name_view) == RT_OK);
	check_buffer(name_view, "\"peerAliases\":{}");
	assert(RT_Runtime_peerDisplayNames(runtime, &name_view) == RT_OK);
	check_buffer(name_view, "\"peers\":[]");

	int fd = udp_socket();
	assert(RT_Runtime_updateUdp(runtime, fd, 1, NULL, 0) == RT_OK);
	assert(close(fd) == 0);
	assert(RT_Runtime_updateUdp(runtime, -1, 1, NULL, 0) == RT_ERROR_STALE_GENERATION);
	RT_MoonEndpointCandidate candidate = {
		.world = SEED,
		.root = SEED,
		.socket = -1,
		.remote = {.family = RT_FAMILY_IPV4, .port = 9993, .address = {192, 0, 2, 1}},
		.preferred = 1,
	};
	assert(RT_Runtime_replaceMoonEndpoints(runtime, 1, &candidate, 1) == RT_OK);
	assert(RT_Runtime_refreshMoonEndpoint(runtime, 1, &candidate) == RT_OK);
	candidate.socket = RT_FIRST_MOON_STREAM_SOCKET;
	assert(RT_Runtime_replaceMoonEndpoints(runtime, 1, &candidate, 1) == RT_ERROR_NOT_FOUND);
	fd = udp_socket();
	const int flags = fcntl(fd, F_GETFL);
	assert(flags >= 0 && (flags & O_NONBLOCK) == 0);
	struct sockaddr_in bound = {0};
	socklen_t bound_len = sizeof(bound);
	assert(getsockname(fd, (struct sockaddr *)&bound, &bound_len) == 0);
	const RT_Endpoint wrong_port = {
		.family = RT_FAMILY_IPV4,
		.port = ntohs(bound.sin_port) == 1 ? 2 : 1,
		.address = {127, 0, 0, 1},
	};
	assert(RT_Runtime_updateUdp(runtime, fd, 2, &wrong_port, 1) == RT_ERROR_INVALID_ARGUMENT);
	assert(fcntl(fd, F_GETFL) == flags);
	assert(RT_Runtime_updateUdp(runtime, fd, 2, NULL, 1) == RT_ERROR_INVALID_ARGUMENT);
	assert(fcntl(fd, F_GETFL) == flags);
	assert(RT_Runtime_updateUdp(runtime, fd, 2, NULL, 0) == RT_OK);
	assert((fcntl(fd, F_GETFL) & O_NONBLOCK) != 0);
	assert(close(fd) == 0);
	assert(RT_Runtime_replaceMoonEndpoints(runtime, 1, NULL, 0) == RT_ERROR_STALE_GENERATION);
	assert(RT_Runtime_replaceMoonEndpoints(runtime, 2, NULL, 0) == RT_OK);
	RT_MoonProbe moon_probe;
	assert(RT_Runtime_probeMoonEndpointAtGeneration(runtime, 1, SEED, SEED, &candidate.remote, -1, 10, &moon_probe) ==
		   RT_ERROR_STALE_GENERATION);
	int64_t stream = 0;
	const RT_MoonSpeedTestTarget old_path = {
		.generation = 1,
		.world = SEED,
		.root = SEED,
		.network = FIRST,
		.remote = candidate.remote,
		.tcp_fd = -1,
	};
	assert(RT_Runtime_startMoonSpeedTest(runtime, &old_path, NULL, &speed) == RT_ERROR_STALE_GENERATION);
	assert(speed == NULL);
	assert(RT_Runtime_attachMoonStream(runtime, 1, SEED, SEED, -1, &stream) == RT_ERROR_STALE_GENERATION);
	assert(stream == -1);
	assert(RT_Runtime_attachMoonStream(runtime, 2, SEED, SEED, -1, &stream) == RT_ERROR_INVALID_ARGUMENT);
	assert(identity(runtime) == saved);

	assert(RT_Runtime_join(runtime, FIRST) == RT_OK);
	assert(RT_Runtime_join(runtime, SECOND) == RT_OK);
	uint64_t a_revision = 0, b_revision = 0;
	RT_IpPort *a = open_port(runtime, FIRST, &a_revision);
	RT_IpPort *b = open_port(runtime, SECOND, &b_revision);
	assert(a_revision > 0 && b_revision > 0);
	RT_IpPacket *packet = NULL;
	assert(RT_IpPort_tryReceive(a, &packet) == RT_ERROR_WOULD_BLOCK);
	assert(packet == NULL);
	assert(RT_IpPort_waitClosed(a, 0) == RT_ERROR_TIMED_OUT);
	assert(RT_IpPort_requestClose(a) == RT_OK);
	assert(RT_IpPort_waitClosed(a, 3000) == RT_OK);
	assert(RT_IpPort_waitClosed(a, 0) == RT_OK);
	RT_IpPort_free(a);
	a = open_port(runtime, FIRST, &a_revision);

	assert(RT_Runtime_setNetworkEnabled(runtime, FIRST, 0) == RT_OK);
	uint8_t ip[20] = {0x45, 0, 0, 20, 0, 0, 0, 0, 32, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2};
	assert(RT_IpPort_enqueue(a, (RT_Bytes){ip, sizeof(ip)}, NULL) == RT_ERROR_PORT_CLOSED);
	assert(RT_IpPort_waitClosed(a, 3000) == RT_OK);
	RT_IpPort_free(a);
	assert(RT_IpPort_enqueue(b, (RT_Bytes){ip, sizeof(ip)}, NULL) == RT_OK);
	assert(RT_Runtime_leave(runtime, SECOND) == RT_OK);
	assert(RT_IpPort_waitClosed(b, 3000) == RT_OK);
	RT_IpPort_free(b);

	uint64_t world = 1;
	assert(RT_inspectMoon(bytes("not a Moon"), &world) != RT_OK);
	assert(world == 0);
	assert(RT_Runtime_configureMoon(runtime, SEED, SEED, bytes("fixture"), (RT_Bytes){0}) == RT_OK);
	RT_Buffer *view = NULL;
	assert(RT_Runtime_diagnostics(runtime, &view) == RT_OK);
	check_buffer(view, "\"enabled\":false");
	assert(RT_Runtime_requestStop(runtime) == RT_OK);
	assert(RT_Runtime_waitStopped(runtime, 3000) == RT_OK);
	assert(RT_Runtime_waitStopped(runtime, 0) == RT_OK);
	assert(RT_Runtime_free(runtime) == RT_OK);

	assert(RT_Runtime_new(bytes(home), &runtime) == RT_OK);
	assert(identity(runtime) == saved);
	assert(RT_Runtime_openIpPort(runtime, FIRST, NULL, 0, &a) == RT_ERROR_NOT_FOUND);
	assert(RT_Runtime_moons(runtime, &view) == RT_OK);
	check_buffer(view, "000000a2b3c4d5e6");
	assert(RT_Runtime_deorbit(runtime, SEED) == RT_OK);
	assert(RT_Runtime_setNetworkEnabled(runtime, FIRST, 1) == RT_OK);
	a = open_port(runtime, FIRST, &a_revision);
	assert(RT_IpPort_requestClose(a) == RT_OK);
	assert(RT_IpPort_waitClosed(a, 3000) == RT_OK);
	RT_IpPort_free(a);
	assert(RT_Runtime_leave(runtime, FIRST) == RT_OK);
	assert(RT_Runtime_free(runtime) == RT_OK);

	const char *files[] = {"identity.secret", "identity.public", ".rusttier.lock", "networks.d/paused",
						   "networks.d",	  "moons.d",		 "peers.d"};
	for (size_t index = 0; index < sizeof(files) / sizeof(*files); ++index) {
		char path[4200];
		assert(snprintf(path, sizeof(path), "%s/%s", home, files[index]) > 0);
		(void)remove(path);
	}
	(void)rmdir(home);
	puts("RustTier C packet runtime smoke test passed");
}

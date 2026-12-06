/* Compile and run a real C consumer against the staged public SDK. */
#include "RustTierOne.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#if defined(_WIN32)
#include <windows.h>
#else
#include <pthread.h>
#endif

#define NETWORK UINT64_C(0xff0000ffff000000)

struct host {
	RT_Node *node;
	uint8_t identity[512];
	size_t identity_size;
	uint8_t paused[256];
	size_t paused_size;
	uint32_t have_identity;
	uint32_t fail_read;
	uint32_t up;
	uint32_t down;
	uint32_t ports;
	uint32_t sends;
};

static RT_ResultCode RT_CALL state_get(void *user, uint32_t kind, uint64_t id, uint8_t *buffer, size_t capacity,
									   size_t *out_size)
{
	const struct host *host = user;
	(void)id;
	if (kind == RT_STATE_PAUSED_NETWORKS) {
		if (!host->paused_size)
			return RT_ERROR_NOT_FOUND;
		const size_t size = capacity < host->paused_size ? capacity : host->paused_size;
		if (size)
			memcpy(buffer, host->paused, size);
		*out_size = host->paused_size;
		return RT_OK;
	}
	if (kind != RT_STATE_IDENTITY_SECRET)
		return RT_ERROR_NOT_FOUND;
	if (host->fail_read)
		return RT_ERROR_STATE;
	if (!host->have_identity)
		return RT_ERROR_NOT_FOUND;
	const size_t size = capacity < host->identity_size ? capacity : host->identity_size;
	if (size)
		memcpy(buffer, host->identity, size);
	*out_size = host->identity_size;
	return RT_OK;
}

static RT_ResultCode RT_CALL state_put(void *user, uint32_t kind, uint64_t id, uint32_t present, RT_Bytes value)
{
	struct host *host = user;
	(void)id;
	if (kind == RT_STATE_IDENTITY_SECRET) {
		assert(value.size <= sizeof(host->identity));
		if (value.size)
			memcpy(host->identity, value.data, value.size);
		host->identity_size = value.size;
		host->have_identity = present;
	}
	else if (kind == RT_STATE_PAUSED_NETWORKS) {
		assert(value.size <= sizeof(host->paused));
		if (present && value.size)
			memcpy(host->paused, value.data, value.size);
		host->paused_size = present ? value.size : 0;
	}
	return RT_OK;
}

static RT_ResultCode RT_CALL wire_send(void *user, int64_t socket, const RT_Endpoint *remote, RT_Bytes packet,
									   uint32_t ttl)
{
	struct host *host = user;
	(void)socket;
	(void)ttl;
	assert(remote->family == RT_FAMILY_IPV4 || remote->family == RT_FAMILY_IPV6);
	assert(remote->port != 0 && packet.data != NULL && packet.size != 0);
	++host->sends;
	return RT_OK;
}

static void RT_CALL frame_receive(void *user, uint64_t network, const RT_Frame *frame)
{
	(void)user;
	(void)network;
	(void)frame;
}

static RT_ResultCode RT_CALL port_configure(void *user, uint32_t operation, const RT_NetworkInfo *network)
{
	struct host *host = user;
	uint64_t address = 0;
	assert(network->id == NETWORK);
	assert(RT_Node_address(host->node, &address) == RT_ERROR_BUSY);
	if (operation == RT_PORT_DOWN) {
		assert(RT_Node_delete(host->node) == RT_ERROR_BUSY);
		++host->down;
	}
	if ((operation == RT_PORT_UP || operation == RT_PORT_UPDATE) && network->status == RT_NETWORK_OK) {
		assert(network->mtu > 0 && network->address_count > 0);
		assert(network->addresses[0].address.family == RT_FAMILY_IPV6);
		assert(network->addresses[0].prefix_length <= 128);
		++host->ports;
	}
	return RT_OK;
}

static void RT_CALL node_event(void *user, uint32_t event)
{
	struct host *host = user;
	if (event == RT_EVENT_UP)
		++host->up;
}

static void check_foreign_thread(void *user)
{
	struct host *host = user;
	uint64_t address = 0;
	assert(RT_Node_address(host->node, &address) == RT_ERROR_WRONG_THREAD);
	assert(RT_Node_delete(host->node) == RT_ERROR_WRONG_THREAD);
}

#if defined(_WIN32)
static DWORD WINAPI foreign_thread(void *user)
{
	check_foreign_thread(user);
	return 0;
}

static void test_thread_affinity(struct host *host)
{
	HANDLE thread = CreateThread(NULL, 0, foreign_thread, host, 0, NULL);
	assert(thread != NULL);
	assert(WaitForSingleObject(thread, INFINITE) == WAIT_OBJECT_0);
	assert(CloseHandle(thread));
}
#else
static void *foreign_thread(void *user)
{
	check_foreign_thread(user);
	return NULL;
}

static void test_thread_affinity(struct host *host)
{
	pthread_t thread;
	assert(pthread_create(&thread, NULL, foreign_thread, host) == 0);
	assert(pthread_join(thread, NULL) == 0);
}
#endif

int main(void)
{
	const int64_t now = (int64_t)time(NULL) * 1000;
	const RT_NodeConfig config = {.struct_size = sizeof(config)};
	RT_NodeCallbacks callbacks = {
		.struct_size = sizeof(callbacks),
		.state_get = state_get,
		.state_put = state_put,
		.send_wire = wire_send,
		.receive_frame = frame_receive,
		.configure_port = port_configure,
		.event = node_event,
	};
	struct host host = {0};
	const RT_Version version = RT_coreVersion();
	assert(RT_abiVersion() == RT_ABI_VERSION);
	assert(version.major == 1 && version.minor == 16 && version.patch == 2);
	assert(RT_Node_new(&host.node, &config, &host, NULL, now) == RT_ERROR_INVALID_ARGUMENT);
	assert(host.node == NULL);
	assert(RT_Node_new(&host.node, &config, &host, &callbacks, now) == RT_OK);
	assert(host.node != NULL && host.up == 1 && host.identity_size > 0);
	test_thread_affinity(&host);

	uint64_t address = 0;
	RT_StatusSnapshot *status = NULL;
	assert(RT_Node_address(host.node, &address) == RT_OK);
	assert(address != 0 && (address >> 40) == 0);
	assert(RT_Node_status(host.node, &status) == RT_OK);

	const RT_Endpoint remote = {.family = RT_FAMILY_IPV4, .port = 9993, .address = {192, 0, 2, 1}};
	RT_MoonEndpointCandidate candidate = {
		.world = NETWORK,
		.root = address,
		.socket = -1,
		.remote = remote,
		.preferred = 1,
	};
	assert(RT_Node_replaceMoonEndpoints(host.node, &candidate, 1) == RT_OK);
	assert(RT_Node_refreshMoonEndpoint(host.node, &candidate) == RT_OK);
	candidate.preferred = 2;
	assert(RT_Node_replaceMoonEndpoints(host.node, &candidate, 1) == RT_ERROR_INVALID_ARGUMENT);
	assert(RT_Node_replaceMoonEndpoints(host.node, NULL, 0) == RT_OK);
	uint64_t ticket = 0;
	uint64_t elapsed = 0;
	assert(RT_Node_probeMoonEndpoint(host.node, NETWORK, address, -1, &remote, NULL) == RT_ERROR_INVALID_ARGUMENT);
	assert(RT_Node_probeMoonEndpoint(host.node, NETWORK, address, -1, &remote, &ticket) == RT_ERROR_NOT_FOUND);
	assert(RT_Node_moonProbeResult(host.node, ticket, &elapsed) == RT_ERROR_NOT_FOUND);
	int64_t deadline = 0;
	assert(RT_Node_processBackgroundTasks(host.node, now, &deadline) == RT_OK);
	assert(deadline >= now && host.sends > 0);
	assert(RT_Node_processWirePacket(host.node, now, 3, NULL, (RT_Bytes){0}, &deadline) == RT_ERROR_INVALID_ARGUMENT);
	assert(RT_Node_processWirePacket(host.node, now, 3, &remote, (RT_Bytes){NULL, 9}, &deadline) ==
		   RT_ERROR_INVALID_ARGUMENT);
	assert(RT_Node_processWirePacket(host.node, now, 3, &remote, (RT_Bytes){0}, &deadline) == RT_OK);

	RT_NetworkSnapshot *network = NULL;
	const RT_Frame frame = {.ether_type = 0x86dd};
	assert(RT_Node_processVirtualNetworkFrame(host.node, now, NETWORK, &frame, &deadline) == RT_ERROR_NOT_FOUND);
	assert(RT_Node_join(host.node, NETWORK) == RT_OK);
	assert(RT_Node_requestNetworkConfiguration(host.node, NETWORK) == RT_OK);
	assert(host.ports > 0);
	assert(RT_Node_processVirtualNetworkFrame(host.node, now, NETWORK, &frame, &deadline) == RT_OK);
	assert(RT_Node_networkConfig(host.node, NETWORK, &network) == RT_OK);
	RT_NetworkList *networks = NULL;
	assert(RT_Node_networks(host.node, &networks) == RT_OK);
	assert(RT_NetworkList_count(networks) == 1);
	assert(RT_NetworkList_at(networks, 0)->id == NETWORK);
	assert(RT_NetworkList_at(networks, 1) == NULL);

	RT_PeerList *peers = NULL;
	assert(RT_Node_peers(host.node, &peers) == RT_OK);
	assert(RT_PeerList_at(peers, RT_PeerList_count(peers)) == NULL);
	RT_PeerList_free(peers);
	RT_PeerNetworkIpList *peer_ips = NULL;
	assert(RT_Node_peerNetworkIps(host.node, &address, 1, &peer_ips) == RT_OK);
	assert(RT_PeerNetworkIpList_count(peer_ips) == 0);
	assert(RT_PeerNetworkIpList_at(peer_ips, 0) == NULL);
	RT_PeerNetworkIpList_free(peer_ips);
	const uint64_t invalid_peer = UINT64_C(1) << 40;
	assert(RT_Node_peerNetworkIps(host.node, &invalid_peer, 1, &peer_ips) == RT_ERROR_INVALID_ARGUMENT);
	assert(peer_ips == NULL);
	assert(RT_Node_requestPeerNetworkCredentials(host.node, invalid_peer, NETWORK) == RT_ERROR_INVALID_ARGUMENT);
	assert(RT_Node_requestPeerNetworkCredentials(host.node, address, NETWORK) == RT_ERROR_NOT_FOUND);
	uint8_t enabled = 0;
	assert(RT_Node_getNetworkEnabled(host.node, NETWORK, &enabled) == RT_OK && enabled == 1);
	assert(RT_Node_setNetworkEnabled(host.node, NETWORK, 2) == RT_ERROR_INVALID_ARGUMENT);
	assert(RT_Node_setNetworkEnabled(host.node, NETWORK, 0) == RT_OK);
	assert(RT_Node_setNetworkEnabled(host.node, NETWORK, 0) == RT_OK);
	assert(RT_Node_getNetworkEnabled(host.node, NETWORK, &enabled) == RT_OK && enabled == 0);
	assert(RT_Node_processVirtualNetworkFrame(host.node, now, NETWORK, &frame, &deadline) == RT_ERROR_NOT_FOUND);
	assert(RT_Node_delete(host.node) == RT_OK && host.paused_size > 0);
	host.node = NULL;
	assert(RT_Node_new(&host.node, &config, &host, &callbacks, now) == RT_OK);
	assert(RT_Node_getNetworkEnabled(host.node, NETWORK, &enabled) == RT_OK && enabled == 0);
	assert(RT_Node_setNetworkEnabled(host.node, NETWORK, 1) == RT_OK);
	assert(RT_Node_getNetworkEnabled(host.node, NETWORK, &enabled) == RT_OK && enabled == 1);
	assert(host.paused_size == 0);
	assert(RT_Node_leave(host.node, NETWORK) == RT_OK);
	assert(RT_Node_join(host.node, NETWORK) == RT_OK);
	assert(RT_Node_requestNetworkConfiguration(host.node, NETWORK) == RT_OK);
	assert(RT_Node_delete(host.node) == RT_OK && host.down == 1);
	host.node = NULL;
	assert(RT_Node_delete(NULL) == RT_OK);

	const RT_NodeStatus *view = RT_StatusSnapshot_view(status);
	assert(view->address == address && view->public_identity.size > 0);
	assert(RT_NetworkSnapshot_view(network)->status == RT_NETWORK_OK);
	assert(RT_NetworkList_at(networks, 0)->id == NETWORK);
	RT_StatusSnapshot_free(status);
	RT_NetworkSnapshot_free(network);
	RT_NetworkList_free(networks);

	callbacks.struct_size = offsetof(RT_NodeCallbacks, configure_port);
	assert(RT_Node_new(&host.node, NULL, &host, &callbacks, now) == RT_ERROR_INVALID_ARGUMENT);
	callbacks.struct_size = offsetof(RT_NodeCallbacks, event);
	assert(RT_Node_new(&host.node, NULL, &host, &callbacks, now) == RT_OK);
	uint64_t restarted_address = 0;
	assert(RT_Node_address(host.node, &restarted_address) == RT_OK);
	assert(restarted_address == address && host.up == 2);
	assert(RT_Node_delete(host.node) == RT_OK);
	host.node = NULL;
	host.fail_read = 1;
	assert(RT_Node_new(&host.node, NULL, &host, &callbacks, now) == RT_ERROR_STATE);
	assert(host.node == NULL && host.identity_size > 0);
	host.fail_read = 0;
	host.identity_size = 0;
	assert(RT_Node_new(&host.node, NULL, &host, &callbacks, now) == RT_ERROR_INVALID_IDENTITY);
	assert(host.node == NULL && host.identity_size == 0);

	puts("RustTier C ABI smoke test passed");
	return 0;
}

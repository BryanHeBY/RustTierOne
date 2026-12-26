/* Public C ABI for embedding a RustTier node in a caller-owned event loop. */
#ifndef RUSTTIER_ONE_H
#define RUSTTIER_ONE_H

#include <stddef.h>
#include <stdint.h>

#if defined(_WIN32)
#define RT_API __declspec(dllimport)
#define RT_CALL __cdecl
#else
#define RT_API
#define RT_CALL
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define RT_ABI_VERSION UINT32_C(0x00010009)
#define RT_FIRST_MOON_STREAM_SOCKET INT64_C(4611686018427387904)

typedef struct RT_Node RT_Node;
typedef struct RT_StatusSnapshot RT_StatusSnapshot;
typedef struct RT_NetworkSnapshot RT_NetworkSnapshot;
typedef struct RT_NetworkList RT_NetworkList;
typedef struct RT_PeerList RT_PeerList;
typedef struct RT_PeerNetworkIpList RT_PeerNetworkIpList;

typedef int32_t RT_ResultCode;
enum {
	RT_OK = 0,
	RT_ERROR_INVALID_ARGUMENT = -1,
	RT_ERROR_NOT_FOUND = -2,
	RT_ERROR_STATE = -3,
	RT_ERROR_CORE = -4,
	RT_ERROR_INVALID_IDENTITY = -5,
	RT_ERROR_IDENTITY_COLLISION = -6,
	RT_ERROR_HALTED = -7,
	RT_ERROR_WRONG_THREAD = -8,
	RT_ERROR_BUSY = -9,
	RT_ERROR_INTERNAL = -10,
	RT_ERROR_PACKET_TOO_LARGE = -11,
	RT_ERROR_WOULD_BLOCK = -12,
	RT_ERROR_PORT_CLOSED = -13,
	RT_ERROR_NOT_AUTHORIZED = -14,
	RT_ERROR_TIMED_OUT = -15,
	RT_ERROR_STALE_GENERATION = -16,
	RT_ERROR_CANCELLED = -17,
	RT_ERROR_MEASUREMENT_UNCONFIRMED = -18,
};

typedef struct RT_Version {
	int32_t major;
	int32_t minor;
	int32_t patch;
} RT_Version;

/* ABI major is in the upper 16 bits and minor is in the lower 16 bits. */
RT_API uint32_t RT_CALL RT_abiVersion(void);
RT_API RT_Version RT_CALL RT_coreVersion(void);

/* An empty view may have a null pointer. Text views are UTF-8 without a terminator. */
typedef struct RT_Bytes {
	const uint8_t *data;
	size_t size;
} RT_Bytes;

enum {
	RT_FAMILY_UNSPECIFIED = 0,
	RT_FAMILY_IPV4 = 4,
	RT_FAMILY_IPV6 = 6,
};

/* Address bytes are in network order. IPv4 occupies the first four bytes.
 * The port, IPv6 scope ID and IPv6 flow information are in host order.
 * Set scope_id and flow_info to zero for IPv4. */
typedef struct RT_Endpoint {
	uint16_t family;
	uint16_t port;
	uint8_t address[16];
	uint32_t scope_id;
	uint32_t flow_info;
} RT_Endpoint;

/* A resolved endpoint for a root in a trusted Moon definition.
 * Set socket to -1 for UDP or to a Moon stream ID for TCP.
 * Set preferred to 0 or 1. The runtime validates the identity and address
 * against the attached stream. */
typedef struct RT_MoonEndpointCandidate {
	uint64_t world;
	uint64_t root;
	int64_t socket;
	RT_Endpoint remote;
	uint8_t preferred;
} RT_MoonEndpointCandidate;

typedef struct RT_Frame {
	uint8_t source[6];
	uint8_t destination[6];
	uint16_t ether_type; /* Host order. */
	uint16_t vlan_id;	 /* Zero for untagged frames. */
	RT_Bytes payload;	 /* Bytes after the Ethernet header. */
} RT_Frame;

typedef struct RT_IpPrefix {
	RT_Endpoint address; /* IP only. Port is zero. */
	uint8_t prefix_length;
} RT_IpPrefix;

typedef struct RT_Route {
	RT_IpPrefix target;
	RT_Endpoint via; /* RT_FAMILY_UNSPECIFIED for on-link routes. */
	uint16_t flags;
	uint16_t metric;
} RT_Route;

typedef struct RT_MulticastGroup {
	uint8_t mac[6];
	uint32_t adi;
} RT_MulticastGroup;

typedef struct RT_OidcChallenge {
	RT_Bytes issuer_url;
	RT_Bytes authorization_service_url;
	RT_Bytes client_id;
	RT_Bytes provider;
	RT_Bytes nonce;
	RT_Bytes state;
} RT_OidcChallenge;

enum {
	RT_NETWORK_REQUESTING_CONFIGURATION = 0,
	RT_NETWORK_OK = 1,
	RT_NETWORK_ACCESS_DENIED = 2,
	RT_NETWORK_NOT_FOUND = 3,
	RT_NETWORK_PORT_ERROR = 4,
	RT_NETWORK_CLIENT_TOO_OLD = 5,
	RT_NETWORK_AUTHENTICATION_REQUIRED = 6,
};
#define RT_NETWORK_STATUS_UNKNOWN UINT32_MAX

enum {
	RT_NETWORK_PUBLIC = 1u << 0,
	RT_NETWORK_DHCP = 1u << 1,
	RT_NETWORK_BRIDGE = 1u << 2,
	RT_NETWORK_BROADCAST = 1u << 3,
	RT_NETWORK_SSO = 1u << 4,
};

typedef struct RT_NetworkInfo {
	uint64_t id;
	uint64_t revision;
	uint8_t mac[6];
	uint32_t status;
	uint32_t mtu;
	uint32_t flags;
	int32_t port_error;
	RT_Bytes name;
	RT_Bytes authentication_url;
	const RT_IpPrefix *addresses;
	size_t address_count;
	const RT_Route *routes;
	size_t route_count;
	const RT_MulticastGroup *multicast_groups;
	size_t multicast_group_count;
	RT_Bytes dns_domain;
	const RT_Endpoint *dns_servers; /* IP only. Ports are zero. */
	size_t dns_server_count;
	uint64_t sso_version;
	uint64_t sso_expires_at_ms;
	const RT_OidcChallenge *oidc; /* Null when there is no OIDC challenge. */
} RT_NetworkInfo;

typedef struct RT_NodeStatus {
	uint64_t address; /* 40-bit node ID. */
	uint32_t online;
	RT_Bytes public_identity;
} RT_NodeStatus;

enum {
	RT_PEER_LEAF = 0,
	RT_PEER_MOON = 1,
	RT_PEER_PLANET = 2,
};
#define RT_PEER_ROLE_UNKNOWN UINT32_MAX

enum {
	RT_PATH_PREFERRED = 1u << 0,
	RT_PATH_EXPIRED = 1u << 1,
};

typedef struct RT_PeerPath {
	RT_Endpoint remote;
	uint64_t socket_id;
	uint64_t last_send_ms;
	uint64_t last_receive_ms;
	uint16_t local_port;
	uint32_t flags;
} RT_PeerPath;

typedef struct RT_PeerInfo {
	uint64_t address; /* 40-bit node ID. */
	uint32_t role;
	int64_t latency_ms; /* -1 when unavailable. */
	uint32_t version_major;
	uint32_t version_minor;
	uint32_t version_patch;
	uint32_t version_known;
	const RT_PeerPath *paths;
	size_t path_count;
} RT_PeerInfo;

typedef struct RT_PeerNetworkIp {
	uint64_t peer;
	uint64_t network;
	RT_Endpoint address; /* Network IP address with port zero. */
} RT_PeerNetworkIp;

enum {
	RT_NODE_ENCRYPTED_HELLO = 1u << 0,
	RT_NODE_LOW_BANDWIDTH = 1u << 1,
};

typedef struct RT_NodeConfig {
	size_t struct_size;
	uint32_t flags;
} RT_NodeConfig;

enum {
	RT_STATE_IDENTITY_PUBLIC = 1,
	RT_STATE_IDENTITY_SECRET = 2,
	RT_STATE_PLANET = 3,
	RT_STATE_MOON = 4,
	RT_STATE_PEER = 5,
	RT_STATE_NETWORK = 6,
	RT_STATE_MOON_ORBIT = 7,
	RT_STATE_PAUSED_NETWORKS = 8,
};

enum {
	RT_PORT_UP = 1,
	RT_PORT_UPDATE = 2,
	RT_PORT_DOWN = 3,
	RT_PORT_DESTROY = 4,
};

enum {
	RT_EVENT_UP = 1,
	RT_EVENT_ONLINE = 2,
	RT_EVENT_OFFLINE = 3,
	RT_EVENT_DOWN = 4,
	RT_EVENT_IDENTITY_COLLISION = 5,
};

/* Copy the first min(capacity, object size) bytes and return the full object
 * size in out_size. A zero-capacity read has a null buffer. RT_ERROR_NOT_FOUND
 * denotes a missing record. Return RT_OK and size zero for a present empty
 * record. Any other error halts the node to protect persisted state. */
typedef RT_ResultCode(RT_CALL *RT_StateGet)(void *user, uint32_t kind, uint64_t id, uint8_t *buffer, size_t capacity,
											size_t *out_size);

/* A zero present flag deletes the record. A present empty record has size
 * zero. The caller is responsible for securing RT_STATE_IDENTITY_SECRET. */
typedef RT_ResultCode(RT_CALL *RT_StatePut)(void *user, uint32_t kind, uint64_t id, uint32_t present, RT_Bytes value);

/* Return RT_OK once the datagram is accepted. Socket -1 lets the host choose
 * an appropriate socket. TTL zero requests the transport default. */
typedef RT_ResultCode(RT_CALL *RT_SendWire)(void *user, int64_t socket, const RT_Endpoint *remote, RT_Bytes packet,
											uint32_t ttl);
typedef void(RT_CALL *RT_ReceiveFrame)(void *user, uint64_t network, const RT_Frame *frame);
/* Return RT_OK after accepting the port operation. Down and destroy retire the port. */
typedef RT_ResultCode(RT_CALL *RT_ConfigurePort)(void *user, uint32_t operation, const RT_NetworkInfo *network);
typedef void(RT_CALL *RT_Event)(void *user, uint32_t event);
/* Return nonzero to allow the path. A zero peer means the ID is unavailable. */
typedef uint32_t(RT_CALL *RT_PathCheck)(void *user, uint64_t peer, int64_t socket, const RT_Endpoint *remote);
/* Return nonzero and fill out_endpoint when a matching hint is available. */
typedef uint32_t(RT_CALL *RT_PathLookup)(void *user, uint64_t peer, uint16_t family, RT_Endpoint *out_endpoint);
typedef void(RT_CALL *RT_ReceiveUserMessage)(void *user, uint64_t origin, uint64_t message_type, RT_Bytes payload);

typedef struct RT_NodeCallbacks {
	size_t struct_size;
	RT_StateGet state_get;
	RT_StatePut state_put;
	RT_SendWire send_wire;
	RT_ReceiveFrame receive_frame;
	RT_ConfigurePort configure_port;
	/* Optional fields may be null or omitted by using a shorter struct_size. */
	RT_Event event;
	RT_PathCheck path_check;
	RT_PathLookup path_lookup;
	RT_ReceiveUserMessage receive_user_message;
} RT_NodeCallbacks;

/* Node calls and callbacks run synchronously on the thread that creates it.
 * The config may be null for defaults. Set struct_size on each supplied
 * table to its actual byte size. RustTier copies the tables before returning.
 * Keep user and the callback functions alive until deletion returns.
 * Callback buffers and nested views are borrowed until the callback returns.
 * Calls reentering the same node from a callback return RT_ERROR_BUSY.
 * Callbacks must return normally. On an internal failure, destroy the node
 * on its owner thread. Serialize destruction and discard the handle after it.
 * Output pointers must be writable and separate from the inputs.
 * Timestamps and deadlines are Unix epoch milliseconds. */
RT_API RT_ResultCode RT_CALL RT_Node_new(RT_Node **out, const RT_NodeConfig *config, void *user,
										 const RT_NodeCallbacks *callbacks, int64_t now_ms);
RT_API RT_ResultCode RT_CALL RT_Node_delete(RT_Node *node);
RT_API RT_ResultCode RT_CALL RT_Node_address(RT_Node *node, uint64_t *out_address);
RT_API RT_ResultCode RT_CALL RT_Node_join(RT_Node *node, uint64_t network);
RT_API RT_ResultCode RT_CALL RT_Node_leave(RT_Node *node, uint64_t network);
/* Enable or pause an existing local membership (0 or 1). Use state callbacks
 * that support RT_STATE_PAUSED_NETWORKS to retain pauses across node restarts.
 * Query a remembered ID before rejoining it to honor a saved pause. */
RT_API RT_ResultCode RT_CALL RT_Node_setNetworkEnabled(RT_Node *node, uint64_t network, uint8_t enabled);
RT_API RT_ResultCode RT_CALL RT_Node_getNetworkEnabled(RT_Node *node, uint64_t network, uint8_t *enabled);
RT_API RT_ResultCode RT_CALL RT_Node_requestNetworkConfiguration(RT_Node *node, uint64_t network);
RT_API RT_ResultCode RT_CALL RT_Node_installMoon(RT_Node *node, uint64_t world, RT_Bytes encoded);
/* Replace the complete candidate list (up to 256, or NULL and zero to clear).
 * Keep fallback candidates in the list. Refresh preferred paths periodically
 * with RT_Node_refreshMoonEndpoint to check their authenticated liveness. */
RT_API RT_ResultCode RT_CALL RT_Node_replaceMoonEndpoints(RT_Node *node, const RT_MoonEndpointCandidate *endpoints,
														  size_t count);
RT_API RT_ResultCode RT_CALL RT_Node_refreshMoonEndpoint(RT_Node *node, const RT_MoonEndpointCandidate *endpoint);
/* Use socket -1 for UDP or a host-owned stream ID at or above RT_FIRST_MOON_STREAM_SOCKET. */
RT_API RT_ResultCode RT_CALL RT_Node_probeMoonEndpoint(RT_Node *node, uint64_t world, uint64_t root, int64_t socket,
													   const RT_Endpoint *remote, uint64_t *ticket);
/* Consume the authenticated round-trip time. RT_ERROR_NOT_FOUND means no reply is ready. */
RT_API RT_ResultCode RT_CALL RT_Node_moonProbeResult(RT_Node *node, uint64_t ticket, uint64_t *elapsed_ms);
RT_API RT_ResultCode RT_CALL RT_Node_orbit(RT_Node *node, uint64_t world, uint64_t seed);
RT_API RT_ResultCode RT_CALL RT_Node_deorbit(RT_Node *node, uint64_t world);
RT_API RT_ResultCode RT_CALL RT_Node_multicastSubscribe(RT_Node *node, uint64_t network, const uint8_t mac[6],
														uint32_t adi);
RT_API RT_ResultCode RT_CALL RT_Node_multicastUnsubscribe(RT_Node *node, uint64_t network, const uint8_t mac[6],
														  uint32_t adi);
RT_API RT_ResultCode RT_CALL RT_Node_setLocalEndpoints(RT_Node *node, const RT_Endpoint *endpoints, size_t count);
RT_API RT_ResultCode RT_CALL RT_Node_retireLocalSockets(RT_Node *node, const int64_t *sockets, size_t count,
														int64_t now_ms);
RT_API RT_ResultCode RT_CALL RT_Node_sendUserMessage(RT_Node *node, uint64_t destination, uint64_t message_type,
													 RT_Bytes payload);

/* Run background tasks immediately after creation and at the returned
 * deadline. Pass that same initialized deadline to the packet/frame APIs,
 * which can update it. The packet/frame APIs consume borrowed input only. */
RT_API RT_ResultCode RT_CALL RT_Node_processBackgroundTasks(RT_Node *node, int64_t now_ms, int64_t *next_deadline_ms);
RT_API RT_ResultCode RT_CALL RT_Node_processWirePacket(RT_Node *node, int64_t now_ms, int64_t socket,
													   const RT_Endpoint *remote, RT_Bytes packet,
													   int64_t *next_deadline_ms);
RT_API RT_ResultCode RT_CALL RT_Node_processVirtualNetworkFrame(RT_Node *node, int64_t now_ms, uint64_t network,
																const RT_Frame *frame, int64_t *next_deadline_ms);

/* Owned snapshots survive node deletion. Release each with the matching
 * library function. Nested pointers remain valid until the snapshot or list
 * is freed. A failed query clears a supplied output pointer to null. */
RT_API RT_ResultCode RT_CALL RT_Node_status(RT_Node *node, RT_StatusSnapshot **out);
RT_API RT_ResultCode RT_CALL RT_Node_networkConfig(RT_Node *node, uint64_t network, RT_NetworkSnapshot **out);
RT_API RT_ResultCode RT_CALL RT_Node_networks(RT_Node *node, RT_NetworkList **out);
RT_API RT_ResultCode RT_CALL RT_Node_peers(RT_Node *node, RT_PeerList **out);
/* ABI 1.5. Query controller-certified IP ownership on authorized networks.
 * Request explicit 40-bit peer IDs. Zero peers returns an empty snapshot. */
RT_API RT_ResultCode RT_CALL RT_Node_peerNetworkIps(RT_Node *node, const uint64_t *peers, size_t count,
													RT_PeerNetworkIpList **out);
/* ABI 1.8. Request signed credentials from a known peer on an active local
 * network. RT_OK means the request was accepted. Drive the node and read
 * RT_Node_peerNetworkIps for results. RT_ERROR_NOT_FOUND means no eligible
 * peer or network was found. */
RT_API RT_ResultCode RT_CALL RT_Node_requestPeerNetworkCredentials(RT_Node *node, uint64_t peer, uint64_t network);

RT_API const RT_NodeStatus *RT_CALL RT_StatusSnapshot_view(const RT_StatusSnapshot *snapshot);
RT_API void RT_CALL RT_StatusSnapshot_free(RT_StatusSnapshot *snapshot);
RT_API const RT_NetworkInfo *RT_CALL RT_NetworkSnapshot_view(const RT_NetworkSnapshot *snapshot);
RT_API void RT_CALL RT_NetworkSnapshot_free(RT_NetworkSnapshot *snapshot);
RT_API size_t RT_CALL RT_NetworkList_count(const RT_NetworkList *list);
RT_API const RT_NetworkInfo *RT_CALL RT_NetworkList_at(const RT_NetworkList *list, size_t index);
RT_API void RT_CALL RT_NetworkList_free(RT_NetworkList *list);
RT_API size_t RT_CALL RT_PeerList_count(const RT_PeerList *list);
RT_API const RT_PeerInfo *RT_CALL RT_PeerList_at(const RT_PeerList *list, size_t index);
RT_API void RT_CALL RT_PeerList_free(RT_PeerList *list);
RT_API size_t RT_CALL RT_PeerNetworkIpList_count(const RT_PeerNetworkIpList *list);
RT_API const RT_PeerNetworkIp *RT_CALL RT_PeerNetworkIpList_at(const RT_PeerNetworkIpList *list, size_t index);
RT_API void RT_CALL RT_PeerNetworkIpList_free(RT_PeerNetworkIpList *list);

#if defined(__linux__) || defined(__ANDROID__)
typedef struct RT_Runtime RT_Runtime;
typedef struct RT_IpPort RT_IpPort;
typedef struct RT_IpPacket RT_IpPacket;
typedef struct RT_Buffer RT_Buffer;

/* Socket and TUN ownership stay with the host. Runtime controls may block;
 * drive them on a control worker. Enqueue and tryReceive never wait for I/O.
 * Keep handles alive through calls and serialize each free with their callers.
 * The state directory is an absolute UTF-8 path. One node may open it at a time. */
RT_API RT_ResultCode RT_CALL RT_Runtime_new(RT_Bytes state_directory, RT_Runtime **out);
RT_API RT_ResultCode RT_CALL RT_Runtime_requestStop(const RT_Runtime *runtime);
/* Wait may time out without consuming the result. Free waits for teardown. */
RT_API RT_ResultCode RT_CALL RT_Runtime_waitStopped(const RT_Runtime *runtime, uint32_t timeout_ms);
RT_API RT_ResultCode RT_CALL RT_Runtime_free(RT_Runtime *runtime);

/* The host first protects, binds and makes the socket available exclusively
 * for SDK packet I/O. The SDK duplicates it, enables nonblocking mode and
 * retires the previous binding. The nonblocking flag is shared with the
 * caller's descriptor. Malformed arguments are rejected before changing it;
 * later I/O/teardown failures may leave the descriptor nonblocking or the
 * generation installed. Pass fd -1 to publish an offline generation.
 * Generations must increase and be less than RT_FIRST_MOON_STREAM_SOCKET.
 * Endpoints describe the new socket's local port. An empty list uses getsockname. */
RT_API RT_ResultCode RT_CALL RT_Runtime_updateUdp(const RT_Runtime *runtime, int32_t fd, uint64_t generation,
												  const RT_Endpoint *endpoints, size_t count);
RT_API RT_ResultCode RT_CALL RT_Runtime_join(const RT_Runtime *runtime, uint64_t network);
RT_API RT_ResultCode RT_CALL RT_Runtime_leave(const RT_Runtime *runtime, uint64_t network);
RT_API RT_ResultCode RT_CALL RT_Runtime_setNetworkEnabled(const RT_Runtime *runtime, uint64_t network, uint8_t enabled);
RT_API RT_ResultCode RT_CALL RT_Runtime_requestNetworkConfiguration(const RT_Runtime *runtime, uint64_t network);
RT_API RT_ResultCode RT_CALL RT_Runtime_status(const RT_Runtime *runtime, RT_StatusSnapshot **out);
RT_API RT_ResultCode RT_CALL RT_Runtime_network(const RT_Runtime *runtime, uint64_t network, RT_NetworkSnapshot **out);
RT_API RT_ResultCode RT_CALL RT_Runtime_peers(const RT_Runtime *runtime, RT_PeerList **out);
RT_API RT_ResultCode RT_CALL RT_Runtime_peerNetworkIps(const RT_Runtime *runtime, const uint64_t *peers, size_t count,
													   RT_PeerNetworkIpList **out);
/* ABI 1.8. Asynchronously request signed peer credentials. Read
 * RT_Runtime_peerNetworkIps for the resulting controller-certified addresses. */
RT_API RT_ResultCode RT_CALL RT_Runtime_requestPeerNetworkCredentials(const RT_Runtime *runtime, uint64_t peer,
																	  uint64_t network);
/* ABI 1.4. Names are UTF-8, up to 128 bytes. An empty span clears the name.
 * The host persists these preferences and reapplies them after creating a runtime. */
RT_API RT_ResultCode RT_CALL RT_Runtime_setDisplayName(const RT_Runtime *runtime, RT_Bytes name);
RT_API RT_ResultCode RT_CALL RT_Runtime_setPeerAlias(const RT_Runtime *runtime, uint64_t peer, RT_Bytes name);
/* Versioned JSON with displayName and peerAliases. Free buffers with RT_Buffer_free. */
RT_API RT_ResultCode RT_CALL RT_Runtime_peerNameSettings(const RT_Runtime *runtime, RT_Buffer **out);
/* Versioned JSON with named peers and their sources. Starts asynchronous name discovery. */
RT_API RT_ResultCode RT_CALL RT_Runtime_peerDisplayNames(const RT_Runtime *runtime, RT_Buffer **out);
/* Versioned JSON with node status, enabled/paused memberships, peers and Moons.
 * Use this export for diagnostics. Network snapshots can contain login data. */
RT_API RT_ResultCode RT_CALL RT_Runtime_diagnostics(const RT_Runtime *runtime, RT_Buffer **out);

/* Open one IP port on an enabled network. Pass NULL, 0 to use the default
 * neighbor addresses, or a non-null pointer with count zero to start with none. */
RT_API RT_ResultCode RT_CALL RT_Runtime_openIpPort(const RT_Runtime *runtime, uint64_t network,
												   const RT_IpPrefix *addresses, size_t count, RT_IpPort **out);
RT_API RT_ResultCode RT_CALL RT_IpPort_setLocalAddresses(const RT_IpPort *port, const RT_IpPrefix *addresses,
														 size_t count);
/* The entire IP packet is copied on admission. RT_OK means queued for local
 * processing. Pass NULL for an on-link destination, or an IP with port zero. */
RT_API RT_ResultCode RT_CALL RT_IpPort_enqueue(const RT_IpPort *port, RT_Bytes packet, const RT_Endpoint *gateway);
/* Wait for local neighbor resolution and admission to the overlay core.
 * Success is not a remote receipt. Run this on a control worker. */
RT_API RT_ResultCode RT_CALL RT_IpPort_send(const RT_IpPort *port, RT_Bytes packet, const RT_Endpoint *gateway,
											uint32_t timeout_ms);
RT_API RT_ResultCode RT_CALL RT_IpPort_tryReceive(const RT_IpPort *port, RT_IpPacket **out);
RT_API RT_Bytes RT_CALL RT_IpPacket_bytes(const RT_IpPacket *packet);
/* Recheck after waiting for the host's nonblocking TUN writer. */
RT_API uint8_t RT_CALL RT_IpPacket_isDeliverable(const RT_IpPacket *packet);
RT_API void RT_CALL RT_IpPacket_free(RT_IpPacket *packet);
/* Local revision scopes changes to this port. The network view also contains
 * the original controller revision. */
RT_API RT_ResultCode RT_CALL RT_IpPort_configuration(const RT_IpPort *port, uint64_t *local_revision,
													 RT_NetworkSnapshot **out);
RT_API RT_ResultCode RT_CALL RT_IpPort_requestClose(const RT_IpPort *port);
RT_API RT_ResultCode RT_CALL RT_IpPort_waitClosed(const RT_IpPort *port, uint32_t timeout_ms);
RT_API void RT_CALL RT_IpPort_free(RT_IpPort *port);

/* Inspect the file before the host decides whether to trust it. For a new
 * definition supply encoded bytes; for an orbit supply a nonzero seed. */
RT_API RT_ResultCode RT_CALL RT_inspectMoon(RT_Bytes encoded, uint64_t *world);
RT_API RT_ResultCode RT_CALL RT_Runtime_configureMoon(const RT_Runtime *runtime, uint64_t world, uint64_t seed,
													  RT_Bytes name, RT_Bytes encoded);
RT_API RT_ResultCode RT_CALL RT_Runtime_moons(const RT_Runtime *runtime, RT_Buffer **out);
RT_API RT_ResultCode RT_CALL RT_Runtime_deorbit(const RT_Runtime *runtime, uint64_t world);
/* Attach a duplicate of a protected socket connected to the root's TCP port.
 * The caller retains ownership of tcp_fd and can close it after the call.
 * Do not read or write that connection after attaching it. A UDP generation
 * change retires attached streams and clears the candidate list. The call
 * sets the connection to nonblocking. Invoke on a control worker. */
RT_API RT_ResultCode RT_CALL RT_Runtime_attachMoonStream(const RT_Runtime *runtime, uint64_t generation, uint64_t world,
														 uint64_t root, int32_t tcp_fd, int64_t *socket);
/* An I/O disconnect automatically retires the stream and its candidates.
 * Explicit close is idempotent, including after such a disconnect. */
RT_API RT_ResultCode RT_CALL RT_Runtime_closeMoonStream(const RT_Runtime *runtime, int64_t socket);
/* Operate on the current generation. Use attached stream IDs for TCP.
 * Borrow input only until the call returns. NULL and zero clears the list. */
RT_API RT_ResultCode RT_CALL RT_Runtime_replaceMoonEndpoints(const RT_Runtime *runtime, uint64_t generation,
															 const RT_MoonEndpointCandidate *endpoints, size_t count);
RT_API RT_ResultCode RT_CALL RT_Runtime_refreshMoonEndpoint(const RT_Runtime *runtime, uint64_t generation,
															const RT_MoonEndpointCandidate *endpoint);
enum {
	RT_MOON_PROBE_VERIFIED = 1,
	RT_MOON_PROBE_TIMED_OUT = 2,
	RT_MOON_PROBE_UNVERIFIED = 3,
};
typedef struct RT_MoonProbe {
	uint32_t outcome;
	uint64_t elapsed_ms;
} RT_MoonProbe;
/* Resolve on the selected Android Network. Pass tcp_fd -1 for UDP, or a
 * protected socket already connected to remote for Moon stream framing.
 * Both probe variants duplicate tcp_fd and set the shared socket to nonblocking.
 * The caller retains ownership of the original descriptor.
 * Invoke on a probe/control worker. TCP connect and DNS failures belong to the host.
 * This call uses the generation active at entry. Use the explicit-generation
 * variant when DNS or connect might have completed on a previous network. */
RT_API RT_ResultCode RT_CALL RT_Runtime_probeMoonEndpoint(const RT_Runtime *runtime, uint64_t world, uint64_t root,
														  const RT_Endpoint *remote, int32_t tcp_fd,
														  uint32_t timeout_ms, RT_MoonProbe *out);
/* Return RT_ERROR_STALE_GENERATION if generation has been replaced. Pass the
 * generation on which the host resolved the address and opened the socket. */
RT_API RT_ResultCode RT_CALL RT_Runtime_probeMoonEndpointAtGeneration(const RT_Runtime *runtime, uint64_t generation,
																	  uint64_t world, uint64_t root,
																	  const RT_Endpoint *remote, int32_t tcp_fd,
																	  uint32_t timeout_ms, RT_MoonProbe *out);

typedef struct RT_PeerSpeedTest RT_PeerSpeedTest;

enum {
	RT_SPEED_TEST_SUPPORT_UNCONFIRMED = 0,
	RT_SPEED_TEST_SUPPORT_PEER_PATH = 1,
	RT_SPEED_TEST_SUPPORT_MOON_ENDPOINT = 2,
};

/* Read the authenticated responder's supported path flags without transferring
 * bulk data. This bounded query can block. Invoke on a control worker.
 * An unanswered query returns RT_OK with UNCONFIRMED. A Moon endpoint flag
 * confirms protocol support. It carries no physical reachability result. */
RT_API RT_ResultCode RT_CALL RT_Runtime_peerSpeedTestSupport(const RT_Runtime *runtime, uint64_t peer, uint64_t network,
															 uint32_t *out);
/* ABI 1.8. Select the lowest verified shared network ID or the only locally
 * authorized network. RT_ERROR_NOT_FOUND means the caller must select a
 * network explicitly. On failure, a supplied output is set to zero. */
RT_API RT_ResultCode RT_CALL RT_Runtime_selectPeerSpeedTestNetwork(const RT_Runtime *runtime, uint64_t peer,
																   uint64_t *out);

typedef struct RT_PeerSpeedTestOptions {
	uint32_t duration_ms;			  /* Per direction, 250 through 10000. */
	uint32_t max_bytes_per_second;	  /* 16 KiB through 2 MiB. */
	uint32_t max_bytes_per_direction; /* 1 KiB through 8 MiB. */
} RT_PeerSpeedTestOptions;

typedef struct RT_PeerSpeedTestDirection {
	uint64_t bytes_sent;
	uint64_t bytes_received;
	uint64_t duration_us;
} RT_PeerSpeedTestDirection;

typedef struct RT_PeerSpeedTestResult {
	uint64_t peer;
	uint64_t network;
	uint64_t rtt_us;
	RT_PeerSpeedTestDirection upload;
	RT_PeerSpeedTestDirection download;
} RT_PeerSpeedTestResult;

typedef struct RT_MoonSpeedTestTarget {
	uint64_t generation; /* Generation used by the host for DNS and connection setup. */
	uint64_t world;
	uint64_t root;
	uint64_t network; /* Shared network used to authorize both nodes. */
	RT_Endpoint remote;
	int32_t tcp_fd; /* -1 for UDP, otherwise a protected and connected TCP descriptor. */
} RT_MoonSpeedTestTarget;

/* Legacy compatibility entry point. New callers should use
 * RT_Runtime_startPeerMeasurement for client-controlled measurements.
 * Start a bounded test along the current authenticated overlay peer path.
 * Both nodes must have verifiable authorization for network. NULL uses SDK
 * defaults of 2 seconds, 512 KiB/s, and 1 MiB per direction.
 * Limits count application payload without protocol overhead. The caller
 * owns the returned handle. */
RT_API RT_ResultCode RT_CALL RT_Runtime_startPeerSpeedTest(const RT_Runtime *runtime, uint64_t peer, uint64_t network,
														   const RT_PeerSpeedTestOptions *options,
														   RT_PeerSpeedTest **out);
/* Legacy compatibility entry point. New callers should use
 * RT_Runtime_startMoonMeasurement for client-controlled measurements.
 * Test the exact resolved Moon route in both directions. Changing the UDP
 * generation invalidates the test. The SDK duplicates tcp_fd and sets the
 * connection nonblocking. The caller can close its descriptor after start
 * and leaves the connection's I/O to the SDK. Poll, cancel and free the owned
 * handle as for a peer test. */
RT_API RT_ResultCode RT_CALL RT_Runtime_startMoonSpeedTest(const RT_Runtime *runtime,
														   const RT_MoonSpeedTestTarget *target,
														   const RT_PeerSpeedTestOptions *options,
														   RT_PeerSpeedTest **out);
/* Return RT_ERROR_WOULD_BLOCK while active. Read the terminal status repeatedly.
 * After a successful poll, compute bit/s as bytes_received * 8000000 / duration_us.
 * RT_ERROR_NOT_FOUND means the peer did not negotiate the test protocol. */
RT_API RT_ResultCode RT_CALL RT_PeerSpeedTest_poll(const RT_PeerSpeedTest *test, RT_PeerSpeedTestResult *out);
/* Request cancellation. An already completed test retains its result. */
RT_API RT_ResultCode RT_CALL RT_PeerSpeedTest_cancel(const RT_PeerSpeedTest *test);
/* Request cancellation and release the handle. Serialize with other calls on it. */
RT_API void RT_CALL RT_PeerSpeedTest_free(RT_PeerSpeedTest *test);
/* Enable (1) or disable (0) the local responder. Defaults to enabled. */
RT_API RT_ResultCode RT_CALL RT_Runtime_setPeerSpeedTestResponder(const RT_Runtime *runtime, uint8_t enabled);

/* ABI 1.9. Client-selected authenticated path measurements, not ICMP.
 * BOTH measures latency/jitter, then download, then upload. The responder
 * does not choose the order. No automatic fallback to a legacy responder. */
typedef struct RT_PeerMeasurement RT_PeerMeasurement;
enum {
	RT_PEER_MEASUREMENT_BOTH = 0,
	RT_PEER_MEASUREMENT_PING = 1,
	RT_PEER_MEASUREMENT_DOWNLOAD = 2,
	RT_PEER_MEASUREMENT_UPLOAD = 3,
};
typedef struct RT_PeerMeasurementOptions {
	uint32_t struct_size; /* Initialize to sizeof(RT_PeerMeasurementOptions). */
	uint32_t mode;		  /* A RT_PEER_MEASUREMENT_* mode above. */
	/* Zero duration selects 2 seconds per transfer direction. If both traffic
	 * limits are zero, only time limits the transfer. With one positive limit,
	 * the other defaults to 512 KiB/s or 1 MiB per direction. Nonzero values
	 * use the legacy units and bounds. PING requires all three fields zero. */
	uint32_t duration_ms;
	uint32_t max_bytes_per_second;
	uint32_t max_bytes_per_direction;
} RT_PeerMeasurementOptions;

enum {
	RT_PEER_MEASUREMENT_HAS_JITTER = 1u << 0,
	RT_PEER_MEASUREMENT_HAS_DOWNLOAD = 1u << 1,
	RT_PEER_MEASUREMENT_HAS_UPLOAD = 1u << 2,
};
typedef struct RT_PeerMeasurementResult {
	uint64_t peer;
	uint64_t network;
	uint64_t rtt_us;
	uint64_t jitter_us;
	RT_PeerSpeedTestDirection upload;
	RT_PeerSpeedTestDirection download;
	uint32_t available; /* Check HAS_* bits before reading optional fields. */
	uint32_t reserved;	/* Ignore. */
} RT_PeerMeasurementResult;

/* For both start functions below, NULL options select BOTH with 2 seconds per
 * transfer direction and no application rate or byte cap. Set explicit limits
 * on metered links. Both nodes must be authorized for the shared network.
 * The caller owns the returned handle. */
RT_API RT_ResultCode RT_CALL RT_Runtime_startPeerMeasurement(const RT_Runtime *runtime, uint64_t peer, uint64_t network,
															 const RT_PeerMeasurementOptions *options,
															 RT_PeerMeasurement **out);
/* Same exact route, descriptor ownership, and generation requirements as
 * RT_Runtime_startMoonSpeedTest; the route is pinned across the measurement. */
RT_API RT_ResultCode RT_CALL RT_Runtime_startMoonMeasurement(const RT_Runtime *runtime,
															 const RT_MoonSpeedTestTarget *target,
															 const RT_PeerMeasurementOptions *options,
															 RT_PeerMeasurement **out);
/* Same polling and ownership rules as RT_PeerSpeedTest. Only RT_OK supplies
 * a result. RT_ERROR_WOULD_BLOCK clears out and carries no live progress
 * or partial measurements. Terminal results can be read repeatedly.
 * RT_ERROR_MEASUREMENT_UNCONFIRMED means the authenticated peer did not
 * confirm the independent measurement protocol; no legacy retry occurred. */
RT_API RT_ResultCode RT_CALL RT_PeerMeasurement_poll(const RT_PeerMeasurement *test, RT_PeerMeasurementResult *out);
RT_API RT_ResultCode RT_CALL RT_PeerMeasurement_cancel(const RT_PeerMeasurement *test);
RT_API void RT_CALL RT_PeerMeasurement_free(RT_PeerMeasurement *test);
RT_API RT_Bytes RT_CALL RT_Buffer_bytes(const RT_Buffer *buffer);
RT_API void RT_CALL RT_Buffer_free(RT_Buffer *buffer);
#endif

#ifdef __cplusplus
}
#endif
#endif

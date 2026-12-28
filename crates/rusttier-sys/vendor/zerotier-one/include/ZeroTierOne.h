/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 *
 * (c) ZeroTier, Inc.
 * https://www.zerotier.com/
 */

/*
 * This defines the external C API for ZeroTier's core network virtualization
 * engine.
 */

#ifndef ZT_ZEROTIER_API_H
#define ZT_ZEROTIER_API_H

#include <stddef.h>
#include <stdint.h>

// For the struct sockaddr_storage structure
#if defined(_WIN32) || defined(_WIN64)
// clang-format off
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
// clang-format on
#else /* not Windows */
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/types.h>
#endif /* Windows or not */

#if defined(_MSC_VER) && ! defined(ZT_RUSTTIER_STATIC)
#ifdef ZT_EXPORT
#define ZT_SDK_API __declspec(dllexport)
#else
#define ZT_SDK_API __declspec(dllimport)
#if ! defined(ZT_SDK)
#ifdef _DEBUG
#ifdef _WIN64
#pragma comment(lib, "ZeroTierOne_x64d.lib")
#else
#pragma comment(lib, "ZeroTierOne_x86d.lib")
#endif
#else
#ifdef _WIN64
#pragma comment(lib, "ZeroTierOne_x64.lib")
#else
#pragma comment(lib, "ZeroTierOne_x86.lib")
#endif
#endif
#endif
#endif
#else
#define ZT_SDK_API
#endif

#ifdef __cplusplus
extern "C" {
#endif

/****************************************************************************/
/* Core constants                                                           */
/****************************************************************************/

/**
 * Default UDP port for devices running a ZeroTier endpoint
 */
#define ZT_DEFAULT_PORT 9993

/**
 * Minimum MTU, which is the minimum allowed by IPv6 and several specs
 */
#define ZT_MIN_MTU 1280

/**
 * Maximum MTU for ZeroTier virtual networks
 */
#define ZT_MAX_MTU 10000

/**
 * Minimum UDP payload size allowed
 */
#define ZT_MIN_PHYSMTU 510

/**
 * Maximum physical interface name length. This number is gigantic because of Windows.
 */
#define ZT_MAX_PHYSIFNAME 256

/**
 * Default UDP payload size (physical path MTU) not including UDP and IP overhead
 *
 * This is small enough for PPPoE and for Google Cloud's bizarrely tiny MTUs.
 * A 2800 byte payload still fits into two packets, so this should not impact
 * real world throughput at all vs the previous default of 1444.
 */
#define ZT_DEFAULT_PHYSMTU 1432

/**
 * Maximum physical UDP payload
 */
#define ZT_MAX_PHYSPAYLOAD 10100

/**
 * Headroom for max physical MTU
 */
#define ZT_MAX_HEADROOM 224

/**
 * Maximum payload MTU for UDP packets
 */
#define ZT_MAX_PHYSMTU (ZT_MAX_PHYSPAYLOAD + ZT_MAX_HEADROOM)

/**
 * Minimum physical UDP payload for a manually configured bond link
 */
#define ZT_MIN_BOND_MTU 68

/**
 * Maximum size of a remote trace message's serialized Dictionary
 */
#define ZT_MAX_REMOTE_TRACE_SIZE 10000

/**
 * Maximum length of network short name
 */
#define ZT_MAX_NETWORK_SHORT_NAME_LENGTH 127

/**
 * Maximum number of pushed routes on a network
 */
#define ZT_MAX_NETWORK_ROUTES 128

/**
 * Maximum number of statically assigned IP addresses per network endpoint using ZT address management (not DHCP)
 */
#define ZT_MAX_ZT_ASSIGNED_ADDRESSES 32

/**
 * Maximum number of "specialists" on a network -- bridges, relays, etc.
 */
#define ZT_MAX_NETWORK_SPECIALISTS 512

/**
 * Maximum number of multicast group subscriptions per network
 */
#define ZT_MAX_NETWORK_MULTICAST_SUBSCRIPTIONS 4096

/**
 * Rules engine revision ID, which specifies rules engine capabilities
 */
#define ZT_RULES_ENGINE_REVISION 1

/**
 * Maximum number of base (non-capability) network rules
 */
#define ZT_MAX_NETWORK_RULES 1024

/**
 * Maximum number of per-member capabilities per network
 */
#define ZT_MAX_NETWORK_CAPABILITIES 128

/**
 * Maximum number of per-member tags per network
 */
#define ZT_MAX_NETWORK_TAGS 128

/**
 * Maximum number of direct network paths to a given peer
 */
#define ZT_MAX_PEER_NETWORK_PATHS 64

/**
 * Maximum number of path configurations that can be set
 */
#define ZT_MAX_CONFIGURABLE_PATHS 32

/**
 * Maximum number of rules per capability
 */
#define ZT_MAX_CAPABILITY_RULES 64

/**
 * Maximum number of certificates of ownership to assign to a single network member
 */
#define ZT_MAX_CERTIFICATES_OF_OWNERSHIP 4

/**
 * Global maximum length for capability chain of custody (including initial issue)
 */
#define ZT_MAX_CAPABILITY_CUSTODY_CHAIN_LENGTH 7

/**
 * Maximum number of multicast groups a device / network interface can be subscribed to at once
 */
#define ZT_MAX_MULTICAST_SUBSCRIPTIONS 1024

/**
 * Maximum value for link quality (min is 0)
 */
#define ZT_PATH_LINK_QUALITY_MAX 0xff

/**
 * Maximum number of DNS servers per domain
 */
#define ZT_MAX_DNS_SERVERS 4

/**
 * Packet characteristics flag: packet direction, 1 if inbound 0 if outbound
 */
#define ZT_RULE_PACKET_CHARACTERISTICS_INBOUND 0x8000000000000000ULL

/**
 * Packet characteristics flag: multicast or broadcast destination MAC
 */
#define ZT_RULE_PACKET_CHARACTERISTICS_MULTICAST 0x4000000000000000ULL

/**
 * Packet characteristics flag: broadcast destination MAC
 */
#define ZT_RULE_PACKET_CHARACTERISTICS_BROADCAST 0x2000000000000000ULL

/**
 * Packet characteristics flag: sending IP address has a certificate of ownership
 */
#define ZT_RULE_PACKET_CHARACTERISTICS_SENDER_IP_AUTHENTICATED 0x1000000000000000ULL

/**
 * Packet characteristics flag: sending MAC address has a certificate of ownership
 */
#define ZT_RULE_PACKET_CHARACTERISTICS_SENDER_MAC_AUTHENTICATED 0x0800000000000000ULL

/**
 * Packet characteristics flag: TCP left-most reserved bit
 */
#define ZT_RULE_PACKET_CHARACTERISTICS_TCP_RESERVED_0 0x0000000000000800ULL

/**
 * Packet characteristics flag: TCP middle reserved bit
 */
#define ZT_RULE_PACKET_CHARACTERISTICS_TCP_RESERVED_1 0x0000000000000400ULL

/**
 * Packet characteristics flag: TCP right-most reserved bit
 */
#define ZT_RULE_PACKET_CHARACTERISTICS_TCP_RESERVED_2 0x0000000000000200ULL

/**
 * Packet characteristics flag: TCP NS flag
 */
#define ZT_RULE_PACKET_CHARACTERISTICS_TCP_NS 0x0000000000000100ULL

/**
 * Packet characteristics flag: TCP CWR flag
 */
#define ZT_RULE_PACKET_CHARACTERISTICS_TCP_CWR 0x0000000000000080ULL

/**
 * Packet characteristics flag: TCP ECE flag
 */
#define ZT_RULE_PACKET_CHARACTERISTICS_TCP_ECE 0x0000000000000040ULL

/**
 * Packet characteristics flag: TCP URG flag
 */
#define ZT_RULE_PACKET_CHARACTERISTICS_TCP_URG 0x0000000000000020ULL

/**
 * Packet characteristics flag: TCP ACK flag
 */
#define ZT_RULE_PACKET_CHARACTERISTICS_TCP_ACK 0x0000000000000010ULL

/**
 * Packet characteristics flag: TCP PSH flag
 */
#define ZT_RULE_PACKET_CHARACTERISTICS_TCP_PSH 0x0000000000000008ULL

/**
 * Packet characteristics flag: TCP RST flag
 */
#define ZT_RULE_PACKET_CHARACTERISTICS_TCP_RST 0x0000000000000004ULL

/**
 * Packet characteristics flag: TCP SYN flag
 */
#define ZT_RULE_PACKET_CHARACTERISTICS_TCP_SYN 0x0000000000000002ULL

/**
 * Packet characteristics flag: TCP FIN flag
 */
#define ZT_RULE_PACKET_CHARACTERISTICS_TCP_FIN 0x0000000000000001ULL

// Fields in remote trace dictionaries
#define ZT_REMOTE_TRACE_FIELD__EVENT						"event"
#define ZT_REMOTE_TRACE_FIELD__NODE_ID						"nodeId"
#define ZT_REMOTE_TRACE_FIELD__PACKET_ID					"packetId"
#define ZT_REMOTE_TRACE_FIELD__PACKET_VERB					"packetVerb"
#define ZT_REMOTE_TRACE_FIELD__PACKET_TRUSTED_PATH_ID		"packetTrustedPathId"
#define ZT_REMOTE_TRACE_FIELD__PACKET_TRUSTED_PATH_APPROVED "packetTrustedPathApproved"
#define ZT_REMOTE_TRACE_FIELD__PACKET_HOPS					"packetHops"
#define ZT_REMOTE_TRACE_FIELD__REMOTE_ZTADDR				"remoteZtAddr"
#define ZT_REMOTE_TRACE_FIELD__REMOTE_PHYADDR				"remotePhyAddr"
#define ZT_REMOTE_TRACE_FIELD__LOCAL_ZTADDR					"localZtAddr"
#define ZT_REMOTE_TRACE_FIELD__LOCAL_PHYADDR				"localPhyAddr"
#define ZT_REMOTE_TRACE_FIELD__LOCAL_SOCKET					"localSocket"
#define ZT_REMOTE_TRACE_FIELD__IP_SCOPE						"phyAddrIpScope"
#define ZT_REMOTE_TRACE_FIELD__NETWORK_ID					"networkId"
#define ZT_REMOTE_TRACE_FIELD__SOURCE_ZTADDR				"sourceZtAddr"
#define ZT_REMOTE_TRACE_FIELD__DEST_ZTADDR					"destZtAddr"
#define ZT_REMOTE_TRACE_FIELD__SOURCE_MAC					"sourceMac"
#define ZT_REMOTE_TRACE_FIELD__DEST_MAC						"destMac"
#define ZT_REMOTE_TRACE_FIELD__ETHERTYPE					"etherType"
#define ZT_REMOTE_TRACE_FIELD__VLAN_ID						"vlanId"
#define ZT_REMOTE_TRACE_FIELD__FRAME_LENGTH					"frameLength"
#define ZT_REMOTE_TRACE_FIELD__FRAME_DATA					"frameData"
#define ZT_REMOTE_TRACE_FIELD__FILTER_FLAG_NOTEE			"filterNoTee"
#define ZT_REMOTE_TRACE_FIELD__FILTER_FLAG_INBOUND			"filterInbound"
#define ZT_REMOTE_TRACE_FIELD__FILTER_RESULT				"filterResult"
#define ZT_REMOTE_TRACE_FIELD__FILTER_BASE_RULE_LOG			"filterBaseRuleLog"
#define ZT_REMOTE_TRACE_FIELD__FILTER_CAP_RULE_LOG			"filterCapRuleLog"
#define ZT_REMOTE_TRACE_FIELD__FILTER_CAP_ID				"filterMatchingCapId"
#define ZT_REMOTE_TRACE_FIELD__CREDENTIAL_TYPE				"credType"
#define ZT_REMOTE_TRACE_FIELD__CREDENTIAL_ID				"credId"
#define ZT_REMOTE_TRACE_FIELD__CREDENTIAL_TIMESTAMP			"credTs"
#define ZT_REMOTE_TRACE_FIELD__CREDENTIAL_INFO				"credInfo"
#define ZT_REMOTE_TRACE_FIELD__CREDENTIAL_ISSUED_TO			"credIssuedTo"
#define ZT_REMOTE_TRACE_FIELD__CREDENTIAL_REVOCATION_TARGET "credRevocationTarget"
#define ZT_REMOTE_TRACE_FIELD__REASON						"reason"
#define ZT_REMOTE_TRACE_FIELD__NETWORK_CONTROLLER_ID		"networkControllerId"

// Event types in remote traces
#define ZT_REMOTE_TRACE_EVENT__RESETTING_PATHS_IN_SCOPE		  0x1000
#define ZT_REMOTE_TRACE_EVENT__PEER_CONFIRMING_UNKNOWN_PATH	  0x1001
#define ZT_REMOTE_TRACE_EVENT__PEER_LEARNED_NEW_PATH		  0x1002
#define ZT_REMOTE_TRACE_EVENT__PEER_REDIRECTED				  0x1003
#define ZT_REMOTE_TRACE_EVENT__PACKET_MAC_FAILURE			  0x1004
#define ZT_REMOTE_TRACE_EVENT__PACKET_INVALID				  0x1005
#define ZT_REMOTE_TRACE_EVENT__DROPPED_HELLO				  0x1006
#define ZT_REMOTE_TRACE_EVENT__OUTGOING_NETWORK_FRAME_DROPPED 0x2000
#define ZT_REMOTE_TRACE_EVENT__INCOMING_NETWORK_ACCESS_DENIED 0x2001
#define ZT_REMOTE_TRACE_EVENT__INCOMING_NETWORK_FRAME_DROPPED 0x2002
#define ZT_REMOTE_TRACE_EVENT__CREDENTIAL_REJECTED			  0x2003
#define ZT_REMOTE_TRACE_EVENT__CREDENTIAL_ACCEPTED			  0x2004
#define ZT_REMOTE_TRACE_EVENT__NETWORK_CONFIG_REQUEST_SENT	  0x2005
#define ZT_REMOTE_TRACE_EVENT__NETWORK_FILTER_TRACE			  0x2006

// Event types in remote traces in hex string form
#define ZT_REMOTE_TRACE_EVENT__RESETTING_PATHS_IN_SCOPE_S		"1000"
#define ZT_REMOTE_TRACE_EVENT__PEER_CONFIRMING_UNKNOWN_PATH_S	"1001"
#define ZT_REMOTE_TRACE_EVENT__PEER_LEARNED_NEW_PATH_S			"1002"
#define ZT_REMOTE_TRACE_EVENT__PEER_REDIRECTED_S				"1003"
#define ZT_REMOTE_TRACE_EVENT__PACKET_MAC_FAILURE_S				"1004"
#define ZT_REMOTE_TRACE_EVENT__PACKET_INVALID_S					"1005"
#define ZT_REMOTE_TRACE_EVENT__DROPPED_HELLO_S					"1006"
#define ZT_REMOTE_TRACE_EVENT__OUTGOING_NETWORK_FRAME_DROPPED_S "2000"
#define ZT_REMOTE_TRACE_EVENT__INCOMING_NETWORK_ACCESS_DENIED_S "2001"
#define ZT_REMOTE_TRACE_EVENT__INCOMING_NETWORK_FRAME_DROPPED_S "2002"
#define ZT_REMOTE_TRACE_EVENT__CREDENTIAL_REJECTED_S			"2003"
#define ZT_REMOTE_TRACE_EVENT__CREDENTIAL_ACCEPTED_S			"2004"
#define ZT_REMOTE_TRACE_EVENT__NETWORK_CONFIG_REQUEST_SENT_S	"2005"
#define ZT_REMOTE_TRACE_EVENT__NETWORK_FILTER_TRACE_S			"2006"

/****************************************************************************/
/* Structures and other types                                               */
/****************************************************************************/

/**
 * Function return code: OK (0) or error results
 *
 * Use ZT_ResultCode_isFatal() to check for a fatal error. If a fatal error
 * occurs, the node should be considered to not be working correctly. These
 * indicate serious problems like an inaccessible data store or a compile
 * problem.
 */
enum ZT_ResultCode {
	/**
	 * Operation completed normally
	 */
	ZT_RESULT_OK = 0,

	/**
	 * Call produced no error but no action was taken
	 */
	ZT_RESULT_OK_IGNORED = 1,

	// Fatal errors (>=100, <1000)

	/**
	 * Ran out of memory
	 */
	ZT_RESULT_FATAL_ERROR_OUT_OF_MEMORY = 100,

	/**
	 * Data store is not writable or has failed
	 */
	ZT_RESULT_FATAL_ERROR_DATA_STORE_FAILED = 101,

	/**
	 * Internal error (e.g. unexpected exception indicating bug or build problem)
	 */
	ZT_RESULT_FATAL_ERROR_INTERNAL = 102,

	/**
	 * RustTier extension: the saved node identity is invalid or lacks a private key
	 */
	ZT_RUSTTIER_RESULT_FATAL_ERROR_INVALID_IDENTITY = 103,

	// Non-fatal errors (>1000)

	/**
	 * Network ID not valid
	 */
	ZT_RESULT_ERROR_NETWORK_NOT_FOUND = 1000,

	/**
	 * The requested operation is not supported on this version or build
	 */
	ZT_RESULT_ERROR_UNSUPPORTED_OPERATION = 1001,

	/**
	 * The requested operation was given a bad parameter or was called in an invalid state
	 */
	ZT_RESULT_ERROR_BAD_PARAMETER = 1002
};

/**
 * @param x Result code
 * @return True if result code indicates a fatal error
 */
#define ZT_ResultCode_isFatal(x) ((((int)(x)) >= 100) && (((int)(x)) < 1000))

/**
 * Status codes sent to status update callback when things happen
 */
enum ZT_Event {
	/**
	 * Node has been initialized
	 *
	 * This is the first event generated, and is always sent. It may occur
	 * before Node's constructor returns.
	 *
	 * Meta-data: none
	 */
	ZT_EVENT_UP = 0,

	/**
	 * Node is offline -- network does not seem to be reachable by any available strategy
	 *
	 * Meta-data: none
	 */
	ZT_EVENT_OFFLINE = 1,

	/**
	 * Node is online -- at least one upstream node appears reachable
	 *
	 * Meta-data: none
	 */
	ZT_EVENT_ONLINE = 2,

	/**
	 * Node is shutting down
	 *
	 * This is generated within Node's destructor when it is being shut down.
	 * It's done for convenience, since cleaning up other state in the event
	 * handler may appear more idiomatic.
	 *
	 * Meta-data: none
	 */
	ZT_EVENT_DOWN = 3,

	/**
	 * Your identity has collided with another node's ZeroTier address
	 *
	 * This happens if two different public keys both hash (via the algorithm
	 * in Identity::generate()) to the same 40-bit ZeroTier address.
	 *
	 * This is something you should "never" see, where "never" is defined as
	 * once per 2^39 new node initializations / identity creations. If you do
	 * see it, you're going to see it very soon after a node is first
	 * initialized.
	 *
	 * This is reported as an event rather than a return code since it's
	 * detected asynchronously via error messages from authoritative nodes.
	 *
	 * If this occurs, you must shut down and delete the node, delete the
	 * identity.secret record/file from the data store, and restart to generate
	 * a new identity. If you don't do this, you will not be able to communicate
	 * with other nodes.
	 *
	 * We'd automate this process, but we don't think silently deleting
	 * private keys or changing our address without telling the calling code
	 * is good form. It violates the principle of least surprise.
	 *
	 * You can technically get away with not handling this, but we recommend
	 * doing so in a mature reliable application. Besides, handling this
	 * condition is a good way to make sure it never arises. It's like how
	 * umbrellas prevent rain and smoke detectors prevent fires. They do, right?
	 *
	 * Meta-data: none
	 */
	ZT_EVENT_FATAL_ERROR_IDENTITY_COLLISION = 4,

	/**
	 * Trace (debugging) message
	 *
	 * These events are only generated if this is a TRACE-enabled build.
	 *
	 * Meta-data: C string, TRACE message
	 */
	ZT_EVENT_TRACE = 5,

	/**
	 * VERB_USER_MESSAGE received
	 *
	 * These are generated when a VERB_USER_MESSAGE packet is received via
	 * ZeroTier VL1.
	 *
	 * Meta-data: ZT_UserMessage structure
	 */
	ZT_EVENT_USER_MESSAGE = 6,

	/**
	 * Remote trace received
	 *
	 * These are generated when a VERB_REMOTE_TRACE is received. Note
	 * that any node can fling one of these at us. It is your responsibility
	 * to filter and determine if it's worth paying attention to. If it's
	 * not just drop it. Most nodes that are not active controllers ignore
	 * these, and controllers only save them if they pertain to networks
	 * with remote tracing enabled.
	 *
	 * Meta-data: ZT_RemoteTrace structure
	 */
	ZT_EVENT_REMOTE_TRACE = 7,

	/** A key-authenticated direct user message. Meta-data is ZT_RustTier_DirectUserMessage. */
	ZT_EVENT_RUSTTIER_DIRECT_USER_MESSAGE = 8,
	/** Submit an exact underlay datagram. Meta-data is ZT_RustTier_DirectDatagram. */
	ZT_EVENT_RUSTTIER_DIRECT_DATAGRAM = 9
};

/**
 * Payload of REMOTE_TRACE event
 */
typedef struct {
	/**
	 * ZeroTier address of sender
	 */
	uint64_t origin;

	/**
	 * Null-terminated Dictionary containing key/value pairs sent by origin
	 *
	 * This *should* be a dictionary, but the implementation only checks
	 * that it is a valid non-empty C-style null-terminated string. Be very
	 * careful to use a well-tested parser to parse this as it represents
	 * data received from a potentially un-trusted peer on the network.
	 * Invalid payloads should be dropped.
	 *
	 * The contents of data[] may be modified.
	 */
	char* data;

	/**
	 * Length of data[] in bytes, excluding the terminating null
	 */
	unsigned int len;
} ZT_RemoteTrace;

/**
 * User message used with ZT_EVENT_USER_MESSAGE
 *
 * These are direct VL1 P2P messages for application use. Encryption and
 * authentication in the ZeroTier protocol will guarantee the origin
 * address and message content, but you are responsible for any other
 * levels of authentication or access control that are required. Any node
 * in the world can send you a user message! (Unless your network is air
 * gapped.)
 */
typedef struct {
	/**
	 * ZeroTier address of sender (least significant 40 bits)
	 */
	uint64_t origin;

	/**
	 * User message type ID
	 */
	uint64_t typeId;

	/**
	 * User message data (not including type ID)
	 */
	const void* data;

	/**
	 * Length of data in bytes
	 */
	unsigned int length;
} ZT_UserMessage;

#define ZT_RUSTTIER_PEER_SPEED_TYPE_ID	   UINT64_C(0x52545350454544d1)
#define ZT_RUSTTIER_MOON_SPEED_TYPE_ID	   UINT64_C(0x52545350454544d2)
#define ZT_RUSTTIER_MOON_SPEED_MAX_PAYLOAD 1100

/** Owned by the native call for the duration of the callback. */
typedef struct {
	ZT_UserMessage message;
	int64_t socket;
	struct sockaddr_storage address;
} ZT_RustTier_DirectUserMessage;

/** Queue an underlay datagram without relaying it. Set *accepted to 1 if queued. */
typedef struct {
	int64_t socket;
	struct sockaddr_storage address;
	const void* data;
	unsigned int length;
	int* accepted;
} ZT_RustTier_DirectDatagram;

/**
 * Current node status
 */
typedef struct {
	/**
	 * 40-bit ZeroTier address of this node
	 */
	uint64_t address;

	/**
	 * Public identity in string-serialized form (safe to send to others)
	 *
	 * This pointer will remain valid as long as the node exists.
	 */
	const char* publicIdentity;

	/**
	 * Full identity including secret key in string-serialized form
	 *
	 * This pointer will remain valid as long as the node exists.
	 */
	const char* secretIdentity;

	/**
	 * True if some kind of connectivity appears available
	 */
	int online;
} ZT_NodeStatus;

/**
 * Internal node statistics
 *
 * This structure is subject to change between versions.
 */
typedef struct {
	/**
	 * Number of each protocol verb (possible verbs 0..31) received
	 */
	uint64_t inVerbCounts[32];

	/**
	 * Number of bytes for each protocol verb received
	 */
	uint64_t inVerbBytes[32];
} ZT_NodeStatistics;

/**
 * Virtual network status codes
 */
enum ZT_VirtualNetworkStatus {
	/**
	 * Waiting for network configuration (also means revision == 0)
	 */
	ZT_NETWORK_STATUS_REQUESTING_CONFIGURATION = 0,

	/**
	 * Configuration received and we are authorized
	 */
	ZT_NETWORK_STATUS_OK = 1,

	/**
	 * Netconf master told us 'nope'
	 */
	ZT_NETWORK_STATUS_ACCESS_DENIED = 2,

	/**
	 * Netconf master exists, but this virtual network does not
	 */
	ZT_NETWORK_STATUS_NOT_FOUND = 3,

	/**
	 * Initialization of network failed or other internal error
	 */
	ZT_NETWORK_STATUS_PORT_ERROR = 4,

	/**
	 * ZeroTier core version too old
	 */
	ZT_NETWORK_STATUS_CLIENT_TOO_OLD = 5,

	/**
	 * External authentication is required (e.g. SSO)
	 */
	ZT_NETWORK_STATUS_AUTHENTICATION_REQUIRED = 6
};

/**
 * Virtual network type codes
 */
enum ZT_VirtualNetworkType {
	/**
	 * Private networks are authorized via certificates of membership
	 */
	ZT_NETWORK_TYPE_PRIVATE = 0,

	/**
	 * Public networks have no access control -- they'll always be AUTHORIZED
	 */
	ZT_NETWORK_TYPE_PUBLIC = 1
};

/**
 * The type of a virtual network rules table entry
 *
 * These must be from 0 to 63 since the most significant two bits of each
 * rule type are NOT (MSB) and AND/OR.
 *
 * Each rule is composed of zero or more MATCHes followed by an ACTION.
 * An ACTION with no MATCHes is always taken.
 */
enum ZT_VirtualNetworkRuleType {
	// 0 to 15 reserved for actions

	/**
	 * Drop frame
	 */
	ZT_NETWORK_RULE_ACTION_DROP = 0,

	/**
	 * Accept and pass frame
	 */
	ZT_NETWORK_RULE_ACTION_ACCEPT = 1,

	/**
	 * Forward a copy of this frame to an observer (by ZT address)
	 */
	ZT_NETWORK_RULE_ACTION_TEE = 2,

	/**
	 * Exactly like TEE but mandates ACKs from observer
	 */
	ZT_NETWORK_RULE_ACTION_WATCH = 3,

	/**
	 * Drop and redirect this frame to another node (by ZT address)
	 */
	ZT_NETWORK_RULE_ACTION_REDIRECT = 4,

	/**
	 * Stop evaluating rule set (drops unless there are capabilities, etc.)
	 */
	ZT_NETWORK_RULE_ACTION_BREAK = 5,

	/**
	 * Place a matching frame in the specified QoS bucket
	 */
	ZT_NETWORK_RULE_ACTION_PRIORITY = 6,

	/**
	 * Maximum ID for an ACTION, anything higher is a MATCH
	 */
	ZT_NETWORK_RULE_ACTION__MAX_ID = 15,

	// 16 to 63 reserved for match criteria

	ZT_NETWORK_RULE_MATCH_SOURCE_ZEROTIER_ADDRESS = 24,
	ZT_NETWORK_RULE_MATCH_DEST_ZEROTIER_ADDRESS = 25,
	ZT_NETWORK_RULE_MATCH_VLAN_ID = 26,
	ZT_NETWORK_RULE_MATCH_VLAN_PCP = 27,
	ZT_NETWORK_RULE_MATCH_VLAN_DEI = 28,
	ZT_NETWORK_RULE_MATCH_MAC_SOURCE = 29,
	ZT_NETWORK_RULE_MATCH_MAC_DEST = 30,
	ZT_NETWORK_RULE_MATCH_IPV4_SOURCE = 31,
	ZT_NETWORK_RULE_MATCH_IPV4_DEST = 32,
	ZT_NETWORK_RULE_MATCH_IPV6_SOURCE = 33,
	ZT_NETWORK_RULE_MATCH_IPV6_DEST = 34,
	ZT_NETWORK_RULE_MATCH_IP_TOS = 35,
	ZT_NETWORK_RULE_MATCH_IP_PROTOCOL = 36,
	ZT_NETWORK_RULE_MATCH_ETHERTYPE = 37,
	ZT_NETWORK_RULE_MATCH_ICMP = 38,
	ZT_NETWORK_RULE_MATCH_IP_SOURCE_PORT_RANGE = 39,
	ZT_NETWORK_RULE_MATCH_IP_DEST_PORT_RANGE = 40,
	ZT_NETWORK_RULE_MATCH_CHARACTERISTICS = 41,
	ZT_NETWORK_RULE_MATCH_FRAME_SIZE_RANGE = 42,
	ZT_NETWORK_RULE_MATCH_RANDOM = 43,
	ZT_NETWORK_RULE_MATCH_TAGS_DIFFERENCE = 44,
	ZT_NETWORK_RULE_MATCH_TAGS_BITWISE_AND = 45,
	ZT_NETWORK_RULE_MATCH_TAGS_BITWISE_OR = 46,
	ZT_NETWORK_RULE_MATCH_TAGS_BITWISE_XOR = 47,
	ZT_NETWORK_RULE_MATCH_TAGS_EQUAL = 48,
	ZT_NETWORK_RULE_MATCH_TAG_SENDER = 49,
	ZT_NETWORK_RULE_MATCH_TAG_RECEIVER = 50,
	ZT_NETWORK_RULE_MATCH_INTEGER_RANGE = 51,

	/**
	 * Maximum ID allowed for a MATCH entry in the rules table
	 */
	ZT_NETWORK_RULE_MATCH__MAX_ID = 63
};

/**
 * Network flow rule
 *
 * Rules are stored in a table in which one or more match entries is followed
 * by an action. If more than one match precedes an action, the rule is
 * the AND of all matches. An action with no match is always taken since it
 * matches anything. If nothing matches, the default action is DROP.
 *
 * This is designed to be a more memory-efficient way of storing rules than
 * a wide table, yet still fast and simple to access in code.
 */
typedef struct {
	/**
	 * Type and flags
	 *
	 * Bits are: NOTTTTTT
	 *
	 * N - If true, sense of match is inverted (no effect on actions)
	 * O - If true, result is ORed with previous instead of ANDed (no effect on actions)
	 * T - Rule or action type
	 *
	 * AND with 0x3f to get type, 0x80 to get NOT bit, and 0x40 to get OR bit.
	 */
	uint8_t t;

	/**
	 * Union containing the value of this rule -- which field is used depends on 't'
	 */
	union {
		/**
		 * IPv6 address in big-endian / network byte order and netmask bits
		 */
		struct {
			uint8_t ip[16];
			uint8_t mask;
		} ipv6;

		/**
		 * IPv4 address in big-endian / network byte order
		 */
		struct {
			uint32_t ip;
			uint8_t mask;
		} ipv4;

		/**
		 * Integer range match in packet payload
		 *
		 * This allows matching of ranges of integers up to 64 bits wide where
		 * the range is +/- INT32_MAX. It's packed this way so it fits in 16
		 * bytes and doesn't enlarge the overall size of this union.
		 */
		struct {
			uint64_t start;	  // integer range start
			uint32_t end;	  // end of integer range (relative to start, inclusive, 0 for equality w/start)
			uint16_t idx;	  // index in packet of integer
			uint8_t format;	  // bits in integer (range 1-64, ((format&63)+1)) and endianness (MSB 1 for little, 0 for big)
		} intRange;

		/**
		 * Packet characteristic flags being matched
		 */
		uint64_t characteristics;

		/**
		 * IP port range -- start-end inclusive -- host byte order
		 */
		uint16_t port[2];

		/**
		 * 40-bit ZeroTier address (in least significant bits, host byte order)
		 */
		uint64_t zt;

		/**
		 * 0 = never, UINT32_MAX = always
		 */
		uint32_t randomProbability;

		/**
		 * 48-bit Ethernet MAC address in big-endian order
		 */
		uint8_t mac[6];

		/**
		 * VLAN ID in host byte order
		 */
		uint16_t vlanId;

		/**
		 * VLAN PCP (least significant 3 bits)
		 */
		uint8_t vlanPcp;

		/**
		 * VLAN DEI (single bit / boolean)
		 */
		uint8_t vlanDei;

		/**
		 * Ethernet type in host byte order
		 */
		uint16_t etherType;

		/**
		 * IP protocol
		 */
		uint8_t ipProtocol;

		/**
		 * IP type of service a.k.a. DSCP field
		 */
		struct {
			uint8_t mask;
			uint8_t value[2];
		} ipTos;

		/**
		 * Ethernet packet size in host byte order (start-end, inclusive)
		 */
		uint16_t frameSize[2];

		/**
		 * ICMP type and code
		 */
		struct {
			uint8_t type;	 // ICMP type, always matched
			uint8_t code;	 // ICMP code if matched
			uint8_t flags;	 // flag 0x01 means also match code, otherwise only match type
		} icmp;

		/**
		 * For tag-related rules
		 */
		struct {
			uint32_t id;
			uint32_t value;
		} tag;

		/**
		 * Destinations for TEE and REDIRECT
		 */
		struct {
			uint64_t address;
			uint32_t flags;
			uint16_t length;
		} fwd;

		/**
		 * Quality of Service (QoS) bucket we want a frame to be placed in
		 */
		uint8_t qosBucket;
	} v;
} ZT_VirtualNetworkRule;

/**
 * A route to be pushed on a virtual network
 */
typedef struct {
	/**
	 * Target network / netmask bits (in port field) or NULL or 0.0.0.0/0 for default
	 */
	struct sockaddr_storage target;

	/**
	 * Gateway IP address (port ignored) or NULL (family == 0) for LAN-local (no gateway)
	 */
	struct sockaddr_storage via;

	/**
	 * Route flags
	 */
	uint16_t flags;

	/**
	 * Route metric (not currently used)
	 */
	uint16_t metric;
} ZT_VirtualNetworkRoute;

/**
 * DNS configuration to be pushed on a virtual network
 */
typedef struct {
	char domain[128];
	struct sockaddr_storage server_addr[ZT_MAX_DNS_SERVERS];
} ZT_VirtualNetworkDNS;

/**
 * An Ethernet multicast group
 */
typedef struct {
	/**
	 * MAC address (least significant 48 bits)
	 */
	uint64_t mac;

	/**
	 * Additional distinguishing information (usually zero)
	 */
	unsigned long adi;
} ZT_MulticastGroup;

/**
 * Virtual network configuration update type
 */
enum ZT_VirtualNetworkConfigOperation {
	/**
	 * Network is coming up (either for the first time or after service restart)
	 */
	ZT_VIRTUAL_NETWORK_CONFIG_OPERATION_UP = 1,

	/**
	 * Network configuration has been updated
	 */
	ZT_VIRTUAL_NETWORK_CONFIG_OPERATION_CONFIG_UPDATE = 2,

	/**
	 * Network is going down (not permanently)
	 */
	ZT_VIRTUAL_NETWORK_CONFIG_OPERATION_DOWN = 3,

	/**
	 * Network is going down permanently (leave/delete)
	 */
	ZT_VIRTUAL_NETWORK_CONFIG_OPERATION_DESTROY = 4
};

/**
 * What trust hierarchy role does this peer have?
 */
enum ZT_PeerRole {
	ZT_PEER_ROLE_LEAF = 0,	  // ordinary node
	ZT_PEER_ROLE_MOON = 1,	  // moon root
	ZT_PEER_ROLE_PLANET = 2	  // planetary root
};

/**
 * Vendor ID
 */
enum ZT_Vendor { ZT_VENDOR_UNSPECIFIED = 0, ZT_VENDOR_ZEROTIER = 1 };

/**
 * Platform type
 */
enum ZT_Platform {
	ZT_PLATFORM_UNSPECIFIED = 0,
	ZT_PLATFORM_LINUX = 1,
	ZT_PLATFORM_WINDOWS = 2,
	ZT_PLATFORM_MACOS = 3,
	ZT_PLATFORM_ANDROID = 4,
	ZT_PLATFORM_IOS = 5,
	ZT_PLATFORM_SOLARIS_SMARTOS = 6,
	ZT_PLATFORM_FREEBSD = 7,
	ZT_PLATFORM_NETBSD = 8,
	ZT_PLATFORM_OPENBSD = 9,
	ZT_PLATFORM_RISCOS = 10,
	ZT_PLATFORM_VXWORKS = 11,
	ZT_PLATFORM_FREERTOS = 12,
	ZT_PLATFORM_SYSBIOS = 13,
	ZT_PLATFORM_HURD = 14,
	ZT_PLATFORM_WEB = 15
};

/**
 * Architecture type
 */
enum ZT_Architecture {
	ZT_ARCHITECTURE_UNSPECIFIED = 0,
	ZT_ARCHITECTURE_X86 = 1,
	ZT_ARCHITECTURE_X64 = 2,
	ZT_ARCHITECTURE_ARM32 = 3,
	ZT_ARCHITECTURE_ARM64 = 4,
	ZT_ARCHITECTURE_MIPS32 = 5,
	ZT_ARCHITECTURE_MIPS64 = 6,
	ZT_ARCHITECTURE_POWER32 = 7,
	ZT_ARCHITECTURE_POWER64 = 8,
	ZT_ARCHITECTURE_OPENRISC32 = 9,
	ZT_ARCHITECTURE_OPENRISC64 = 10,
	ZT_ARCHITECTURE_SPARC32 = 11,
	ZT_ARCHITECTURE_SPARC64 = 12,
	ZT_ARCHITECTURE_DOTNET_CLR = 13,
	ZT_ARCHITECTURE_JAVA_JVM = 14,
	ZT_ARCHITECTURE_WEB = 15,
	ZT_ARCHITECTURE_S390X = 16,
	ZT_ARCHITECTURE_LOONGARCH64 = 17
};

/**
 * Virtual network configuration
 */
typedef struct {
	/**
	 * 64-bit ZeroTier network ID
	 */
	uint64_t nwid;

	/**
	 * Ethernet MAC (48 bits) that should be assigned to port
	 */
	uint64_t mac;

	/**
	 * Network name (from network configuration master)
	 */
	char name[ZT_MAX_NETWORK_SHORT_NAME_LENGTH + 1];

	/**
	 * Network configuration request status
	 */
	enum ZT_VirtualNetworkStatus status;

	/**
	 * Network type
	 */
	enum ZT_VirtualNetworkType type;

	/**
	 * Maximum interface MTU
	 */
	unsigned int mtu;

	/**
	 * If nonzero, the network this port belongs to indicates DHCP availability
	 *
	 * This is a suggestion. The underlying implementation is free to ignore it
	 * for security or other reasons. This is simply a netconf parameter that
	 * means 'DHCP is available on this network.'
	 */
	int dhcp;

	/**
	 * If nonzero, this port is allowed to bridge to other networks
	 *
	 * This is informational. If this is false (0), bridged packets will simply
	 * be dropped and bridging won't work.
	 */
	int bridge;

	/**
	 * If nonzero, this network supports and allows broadcast (ff:ff:ff:ff:ff:ff) traffic
	 */
	int broadcastEnabled;

	/**
	 * If the network is in PORT_ERROR state, this is the (negative) error code most recently reported
	 */
	int portError;

	/**
	 * Revision number as reported by controller or 0 if still waiting for config
	 */
	unsigned long netconfRevision;

	/**
	 * Number of assigned addresses
	 */
	unsigned int assignedAddressCount;

	/**
	 * ZeroTier-assigned addresses (in sockaddr_storage structures)
	 *
	 * For IP, the port number of the sockaddr_XX structure contains the number
	 * of bits in the address netmask. Only the IP address and port are used.
	 * Other fields like interface number can be ignored.
	 *
	 * This is only used for ZeroTier-managed address assignments sent by the
	 * virtual network's configuration master.
	 */
	struct sockaddr_storage assignedAddresses[ZT_MAX_ZT_ASSIGNED_ADDRESSES];

	/**
	 * Number of ZT-pushed routes
	 */
	unsigned int routeCount;

	/**
	 * Routes (excluding those implied by assigned addresses and their masks)
	 */
	ZT_VirtualNetworkRoute routes[ZT_MAX_NETWORK_ROUTES];

	/**
	 * Number of multicast groups subscribed
	 */
	unsigned int multicastSubscriptionCount;

	/**
	 * Multicast groups to which this network's device is subscribed
	 */
	struct {
		uint64_t mac; /* MAC in lower 48 bits */
		uint32_t adi; /* Additional distinguishing information, usually zero except for IPv4 ARP groups */
	} multicastSubscriptions[ZT_MAX_MULTICAST_SUBSCRIPTIONS];

	/**
	 * Network specific DNS configuration
	 */
	ZT_VirtualNetworkDNS dns;

	/**
	 * sso enabled
	 */
	bool ssoEnabled;

	/**
	 * SSO version
	 */
	uint64_t ssoVersion;

	/**
	 * If the status us AUTHENTICATION_REQUIRED, this may contain a URL for authentication.
	 */
	char authenticationURL[2048];

	/**
	 * Time that current authentication expires. only valid if ssoEnabled is true
	 */
	uint64_t authenticationExpiryTime;

	/**
	 * OIDC issuer URL.
	 */
	char issuerURL[2048];

	/**
	 * central base URL.
	 */
	char centralAuthURL[2048];

	/**
	 * sso nonce
	 */
	char ssoNonce[128];

	/**
	 * sso state
	 */
	char ssoState[256];

	/**
	 * oidc client id
	 */
	char ssoClientID[256];

	/**
	 * sso provider
	 **/
	char ssoProvider[64];
} ZT_VirtualNetworkConfig;

/**
 * A list of networks
 */
typedef struct {
	ZT_VirtualNetworkConfig* networks;
	unsigned long networkCount;
} ZT_VirtualNetworkList;

/**
 * Physical path configuration
 */
typedef struct {
	/**
	 * If non-zero set this physical network path to be trusted to disable encryption and authentication
	 */
	uint64_t trustedPathId;

	/**
	 * Physical path MTU from ZT_MIN_PHYSMTU and ZT_MAX_PHYSMTU or <= 0 to use default
	 */
	int mtu;
} ZT_PhysicalPathConfiguration;

/**
 * Physical network path to a peer
 */
typedef struct {
	/**
	 * Address of endpoint
	 */
	struct sockaddr_storage address;

	/**
	 * Time of last send in milliseconds or 0 for never
	 */
	uint64_t lastSend;

	/**
	 * Time of last receive in milliseconds or 0 for never
	 */
	uint64_t lastReceive;

	/**
	 * Is this a trusted path? If so this will be its nonzero ID.
	 */
	uint64_t trustedPathId;

	/**
	 * Mean latency
	 */
	float latencyMean;

	/**
	 * Maximum observed latency
	 */
	float latencyMax;

	/**
	 * Variance of latency
	 */
	float latencyVariance;

	/**
	 * Packet loss ratio
	 */
	float packetLossRatio;

	/**
	 * Packet error ratio
	 */
	float packetErrorRatio;

	/**
	 * Number of flows assigned to this path
	 */
	uint16_t assignedFlowCount;

	/**
	 * Address scope
	 */
	uint8_t scope;

	/**
	 * Relative quality value
	 */
	float relativeQuality;

	/**
	 * Name of physical interface this path resides on
	 */
	char ifname[ZT_MAX_PHYSIFNAME];

	/**
	 * Pointer to PhySocket object for this path
	 */
	uint64_t localSocket;

	/**
	 * Local port corresponding to this path's localSocket
	 */
	uint16_t localPort;

	/**
	 * Is path expired?
	 */
	int expired;

	/**
	 * Whether this path is currently included in the bond
	 */
	uint8_t bonded;

	/**
	 * Whether this path is currently eligible to be used in a bond
	 */
	uint8_t eligible;

	/**
	 * The capacity of this link (as given to bonding layer)
	 */
	uint32_t linkSpeed;

	/**
	 * Is path preferred?
	 */
	int preferred;
} ZT_PeerPhysicalPath;

/**
 * Peer status result buffer
 */
typedef struct {
	/**
	 * ZeroTier address (40 bits)
	 */
	uint64_t address;

	/**
	 * Remote major version or -1 if not known
	 */
	int versionMajor;

	/**
	 * Remote minor version or -1 if not known
	 */
	int versionMinor;

	/**
	 * Remote revision or -1 if not known
	 */
	int versionRev;

	/**
	 * Last measured latency in milliseconds or -1 if unknown
	 */
	int latency;

	/**
	 * What trust hierarchy role does this device have?
	 */
	enum ZT_PeerRole role;

	/**
	 * Whether a multi-link bond has formed
	 */
	bool isBonded;

	/**
	 * The bonding policy used to bond to this peer
	 */
	int bondingPolicy;

	/**
	 * The number of links that comprise the bond to this peer that are considered alive
	 */
	int numAliveLinks;

	/**
	 * The number of links that comprise the bond to this peer
	 */
	int numTotalLinks;

	/**
	 * The user-specified bond template name
	 */
	char customBondName[32];

	/**
	 * Number of paths (size of paths[])
	 */
	unsigned int pathCount;

	/**
	 * Known network paths to peer
	 */
	ZT_PeerPhysicalPath paths[ZT_MAX_PEER_NETWORK_PATHS];
} ZT_Peer;

/**
 * List of peers
 */
typedef struct {
	ZT_Peer* peers;
	unsigned long peerCount;
} ZT_PeerList;

/**
 * ZeroTier core state objects
 */
enum ZT_StateObjectType {
	/**
	 * Null object -- ignored
	 */
	ZT_STATE_OBJECT_NULL = 0,

	/**
	 * Public address and public key
	 *
	 * Object ID: this node's address if known, or 0 if unknown (first query)
	 * Canonical path: `<HOME>/identity.public`
	 * Persistence: required
	 */
	ZT_STATE_OBJECT_IDENTITY_PUBLIC = 1,

	/**
	 * Full identity with secret key
	 *
	 * Object ID: this node's address if known, or 0 if unknown (first query)
	 * Canonical path: `<HOME>/identity.secret`
	 * Persistence: required, should be stored with restricted permissions e.g. mode 0600 on *nix
	 */
	ZT_STATE_OBJECT_IDENTITY_SECRET = 2,

	/**
	 * The planet (there is only one per... well... planet!)
	 *
	 * Object ID: world ID of planet, or 0 if unknown (first query)
	 * Canonical path: `<HOME>/planet`
	 * Persistence: recommended
	 */
	ZT_STATE_OBJECT_PLANET = 3,

	/**
	 * A moon (federated root set)
	 *
	 * Object ID: world ID of moon
	 * Canonical path: `<HOME>/moons.d/<ID>.moon` (16-digit hex ID)
	 * Persistence: required if moon memberships should persist
	 */
	ZT_STATE_OBJECT_MOON = 4,

	/**
	 * Peer and related state
	 *
	 * Object ID: peer address
	 * Canonical path: `<HOME>/peers.d/<ID>` (10-digit address)
	 * Persistence: optional, can be cleared at any time
	 */
	ZT_STATE_OBJECT_PEER = 5,

	/**
	 * Network configuration
	 *
	 * Object ID: peer address
	 * Canonical path: `<HOME>/networks.d/<NETWORKID>.conf` (16-digit hex ID)
	 * Persistence: required if network memberships should persist
	 */
	ZT_STATE_OBJECT_NETWORK_CONFIG = 6
};

/**
 * An instance of a ZeroTier One node (opaque)
 */
typedef void ZT_Node;

/****************************************************************************/
/* Callbacks used by Node API                                               */
/****************************************************************************/

/**
 * Callback called to update virtual network port configuration
 *
 * This can be called at any time to update the configuration of a virtual
 * network port. The parameter after the network ID specifies whether this
 * port is being brought up, updated, brought down, or permanently deleted.
 *
 * This in turn should be used by the underlying implementation to create
 * and configure tap devices at the OS (or virtual network stack) layer.
 *
 * The supplied config pointer is not guaranteed to remain valid, so make
 * a copy if you want one.
 * Read-only status and network snapshot queries may be made from this callback.
 *
 * This should not call multicastSubscribe() or other network-modifying
 * methods, as this could cause a deadlock in multithreaded or interrupt
 * driven environments.
 *
 * This must return 0 on success. It can return any OS-dependent error code
 * on failure, and this results in the network being placed into the
 * PORT_ERROR state.
 */
typedef int (*ZT_VirtualNetworkConfigFunction)(
	ZT_Node*,							   /* Node */
	void*,								   /* User ptr */
	void*,								   /* Thread ptr */
	uint64_t,							   /* Network ID */
	void**,								   /* Modifiable network user PTR */
	enum ZT_VirtualNetworkConfigOperation, /* Config operation */
	const ZT_VirtualNetworkConfig*);	   /* Network configuration */

/**
 * Function to send a frame out to a virtual network port
 *
 * Frame callbacks serialize with port reconfiguration and destruction for the
 * same network. They can make read-only node queries. Defer operations that
 * change the same port until after the callback returns.
 *
 * Parameters: (1) node, (2) user ptr, (3) network ID, (4) source MAC,
 * (5) destination MAC, (6) ethertype, (7) VLAN ID, (8) frame data,
 * (9) frame length.
 */
typedef void (*ZT_VirtualNetworkFrameFunction)(
	ZT_Node*,	   /* Node */
	void*,		   /* User ptr */
	void*,		   /* Thread ptr */
	uint64_t,	   /* Network ID */
	void**,		   /* Modifiable network user PTR */
	uint64_t,	   /* Source MAC */
	uint64_t,	   /* Destination MAC */
	unsigned int,  /* Ethernet type */
	unsigned int,  /* VLAN ID (0 for none) */
	const void*,   /* Frame data */
	unsigned int); /* Frame length */

/**
 * Callback for events
 *
 * Events are generated when the node's status changes in a significant way
 * and on certain non-fatal errors and events of interest. The final void
 * parameter points to event meta-data. The type of event meta-data (and
 * whether it is present at all) is event type dependent. See the comments
 * in the definition of ZT_Event.
 */
typedef void (*ZT_EventCallback)(
	ZT_Node*,	   /* Node */
	void*,		   /* User ptr */
	void*,		   /* Thread ptr */
	enum ZT_Event, /* Event type */
	const void*);  /* Event payload (if applicable) */

/**
 * Callback for storing and/or publishing state information
 *
 * See ZT_StateObjectType docs for information about each state object type
 * and when and if it needs to be persisted.
 *
 * An object of length -1 is sent to indicate that an object should be
 * deleted.
 */
typedef void (*ZT_StatePutFunction)(
	ZT_Node*,				 /* Node */
	void*,					 /* User ptr */
	void*,					 /* Thread ptr */
	enum ZT_StateObjectType, /* State object type */
	const uint64_t[2],		 /* State object ID (if applicable) */
	const void*,			 /* State object data */
	int);					 /* Length of data or -1 to delete */

/**
 * Callback for retrieving stored state information
 *
 * This function should return the number of bytes actually stored to the
 * buffer or -1 if the state object was not found or the buffer was too
 * small to store it.
 */
typedef int (*ZT_StateGetFunction)(
	ZT_Node*,				 /* Node */
	void*,					 /* User ptr */
	void*,					 /* Thread ptr */
	enum ZT_StateObjectType, /* State object type */
	const uint64_t[2],		 /* State object ID (if applicable) */
	void*,					 /* Buffer to store state object data */
	unsigned int);			 /* Length of data buffer in bytes */

/**
 * Function to send a ZeroTier packet out over the physical wire (L2/L3)
 *
 * Parameters:
 *  (1) Node
 *  (2) User pointer
 *  (3) Local socket or -1 for "all" or "any"
 *  (4) Remote address
 *  (5) Packet data
 *  (6) Packet length
 *  (7) Desired IP TTL or 0 to use default
 *
 * If there is only one local socket, the local socket can be ignored.
 * If the local socket is -1, the packet should be sent out from all
 * bound local sockets or a random bound local socket.
 *
 * If TTL is nonzero, packets should have their IP TTL value set to this
 * value if possible. If this is not possible it is acceptable to ignore
 * this value and send anyway with normal or default TTL.
 *
 * The function must return zero on success and may return any error code
 * on failure. Note that success does not (of course) guarantee packet
 * delivery. It only means that the packet appears to have been sent.
 */
typedef int (*ZT_WirePacketSendFunction)(
	ZT_Node*,						/* Node */
	void*,							/* User ptr */
	void*,							/* Thread ptr */
	int64_t,						/* Local socket */
	const struct sockaddr_storage*, /* Remote address */
	const void*,					/* Packet data */
	unsigned int,					/* Packet length */
	unsigned int);					/* TTL or 0 to use default */

/**
 * Function to check whether a path should be used for ZeroTier traffic
 *
 * Parameters:
 *  (1) Node
 *  (2) User pointer
 *  (3) ZeroTier address or 0 for none/any
 *  (4) Local socket or -1 if unknown
 *  (5) Remote address
 *
 * This function must return nonzero (true) if the path should be used.
 *
 * If no path check function is specified, ZeroTier will still exclude paths
 * that overlap with ZeroTier-assigned and managed IP address blocks. But the
 * use of a path check function is recommended to ensure that recursion does
 * not occur in cases where addresses are assigned by the OS or managed by
 * an out of band mechanism like DHCP. The path check function should examine
 * all configured ZeroTier interfaces and check to ensure that the supplied
 * addresses will not result in ZeroTier traffic being sent over a ZeroTier
 * interface (recursion).
 */
typedef int (*ZT_PathCheckFunction)(
	ZT_Node*,						 /* Node */
	void*,							 /* User ptr */
	void*,							 /* Thread ptr */
	uint64_t,						 /* ZeroTier address */
	int64_t,						 /* Local socket or -1 if unknown */
	const struct sockaddr_storage*); /* Remote address */

/**
 * Function to get physical addresses for ZeroTier peers
 *
 * Parameters:
 *  (1) Node
 *  (2) User pointer
 *  (3) ZeroTier address (least significant 40 bits)
 *  (4) Desired address family or -1 for any
 *  (5) Buffer to fill with result
 *
 * If provided this function will be occasionally called to get physical
 * addresses that might be tried to reach a ZeroTier address. It must
 * return a nonzero (true) value if the result buffer has been filled
 * with an address.
 */
typedef int (*ZT_PathLookupFunction)(
	ZT_Node*,				   /* Node */
	void*,					   /* User ptr */
	void*,					   /* Thread ptr */
	uint64_t,				   /* ZeroTier address (40 bits) */
	int,					   /* Desired ss_family or -1 for any */
	struct sockaddr_storage*); /* Result buffer */

/****************************************************************************/
/* C Node API                                                               */
/****************************************************************************/

/**
 * Structure for configuring ZeroTier core callback functions
 */
struct ZT_Node_Callbacks {
	/**
	 * Struct version -- must currently be 0
	 */
	long version;

	/**
	 * REQUIRED: Function to store and/or replicate state objects
	 */
	ZT_StatePutFunction statePutFunction;

	/**
	 * REQUIRED: Function to retrieve state objects from an object store
	 */
	ZT_StateGetFunction stateGetFunction;

	/**
	 * REQUIRED: Function to send packets over the physical wire
	 */
	ZT_WirePacketSendFunction wirePacketSendFunction;

	/**
	 * REQUIRED: Function to inject frames into a virtual network's TAP
	 */
	ZT_VirtualNetworkFrameFunction virtualNetworkFrameFunction;

	/**
	 * REQUIRED: Function to be called when virtual networks are configured or changed
	 */
	ZT_VirtualNetworkConfigFunction virtualNetworkConfigFunction;

	/**
	 * REQUIRED: Function to be called to notify external code of important events
	 */
	ZT_EventCallback eventCallback;

	/**
	 * OPTIONAL: Function to check whether a given physical path should be used
	 */
	ZT_PathCheckFunction pathCheckFunction;

	/**
	 * OPTIONAL: Function to get hints to physical paths to ZeroTier addresses
	 */
	ZT_PathLookupFunction pathLookupFunction;
};

/**
 * Node configuration options
 */
struct ZT_Node_Config {
	/**
	 * If non-zero enable encrypted HELLO packets.
	 *
	 * This attaches an ephemeral key to HELLO packets and encrypts them. It
	 * increases CPU usage slightly, which can matter at scale for nodes that
	 * handle huge numbers of clients like controllers. HELLO packets only
	 * contain keys and a small amount of meta-data like node version, never
	 * user data or information about things like network membership, so the
	 * security impact of this is negligable. ZT1 does not and never has
	 * guaranteed meta-data privacy, only data privacy. Enable only if you
	 * need it for compliance reasons.
	 */
	int enableEncryptedHello;

	/**
	 * If non-zero enable low bandwidth mode.
	 *
	 * This reduces keepalive and path sensing traffic, which can slow fail-
	 * over but reduces idle bandwidth. Enable in low bandwidth environments.
	 */
	int lowBandwidthMode;
};

/**
 * Create a new ZeroTier node
 *
 * This will attempt to load its identity via the state get function in the
 * callback struct. If that fails it will generate a new identity and store
 * it. Identity generation can take anywhere from a few hundred milliseconds
 * to a few seconds depending on your CPU speed.
 *
 * @param node Result: pointer is set to new node instance on success
 * @param config Node-wide configuration options set on startup
 * @param uptr User pointer to pass to functions/callbacks
 * @param tptr Thread pointer to pass to functions/callbacks resulting from this call
 * @param callbacks Callback function configuration
 * @param now Current clock in milliseconds
 * @return OK (0) or error code if a fatal error condition has occurred
 */
ZT_SDK_API enum ZT_ResultCode ZT_Node_new(ZT_Node** node, const struct ZT_Node_Config* config, void* uptr, void* tptr, const struct ZT_Node_Callbacks* callbacks, int64_t now);

/**
 * Delete a node and free all resources it consumes
 *
 * If you are using multiple threads, all other threads must be shut down
 * first. This can crash if processXXX() methods are in progress.
 *
 * @param node Node to delete
 */
ZT_SDK_API void ZT_Node_delete(ZT_Node* node);

/**
 * Process a packet received from the physical wire
 *
 * @param node Node instance
 * @param tptr Thread pointer to pass to functions/callbacks resulting from this call
 * @param now Current clock in milliseconds
 * @param localSocket Local socket (you can use 0 if only one local socket is bound and ignore this)
 * @param remoteAddress Origin of packet
 * @param packetData Packet data
 * @param packetLength Packet length
 * @param nextBackgroundTaskDeadline Value/result: set to deadline for next call to processBackgroundTasks()
 * @return OK (0) or error code if a fatal error condition has occurred
 */
ZT_SDK_API enum ZT_ResultCode
ZT_Node_processWirePacket(ZT_Node* node, void* tptr, int64_t now, int64_t localSocket, const struct sockaddr_storage* remoteAddress, const void* packetData, unsigned int packetLength, volatile int64_t* nextBackgroundTaskDeadline);

/**
 * Process a frame from a virtual network port (tap)
 *
 * @param node Node instance
 * @param tptr Thread pointer to pass to functions/callbacks resulting from this call
 * @param now Current clock in milliseconds
 * @param nwid ZeroTier 64-bit virtual network ID
 * @param sourceMac Source MAC address (least significant 48 bits)
 * @param destMac Destination MAC address (least significant 48 bits)
 * @param etherType 16-bit Ethernet frame type
 * @param vlanId 10-bit VLAN ID or 0 if none
 * @param frameData Frame payload data
 * @param frameLength Frame payload length
 * @param nextBackgroundTaskDeadline Value/result: set to deadline for next call to processBackgroundTasks()
 * @return OK (0) or error code if a fatal error condition has occurred
 */
ZT_SDK_API enum ZT_ResultCode ZT_Node_processVirtualNetworkFrame(
	ZT_Node* node,
	void* tptr,
	int64_t now,
	uint64_t nwid,
	uint64_t sourceMac,
	uint64_t destMac,
	unsigned int etherType,
	unsigned int vlanId,
	const void* frameData,
	unsigned int frameLength,
	volatile int64_t* nextBackgroundTaskDeadline);

/**
 * Perform periodic background operations
 *
 * @param node Node instance
 * @param tptr Thread pointer to pass to functions/callbacks resulting from this call
 * @param now Current clock in milliseconds
 * @param nextBackgroundTaskDeadline Value/result: set to deadline for next call to processBackgroundTasks()
 * @return OK (0) or error code if a fatal error condition has occurred
 */
ZT_SDK_API enum ZT_ResultCode ZT_Node_processBackgroundTasks(ZT_Node* node, void* tptr, int64_t now, volatile int64_t* nextBackgroundTaskDeadline);

/**
 * Join a network
 *
 * This may generate calls to the port config callback before it returns,
 * or these may be differed if a netconf is not available yet.
 *
 * If we are already a member of the network, nothing is done and OK is
 * returned.
 *
 * @param node Node instance
 * @param nwid 64-bit ZeroTier network ID
 * @param uptr An arbitrary pointer to associate with this network (default: NULL)
 * @return OK (0) or error code if a fatal error condition has occurred
 */
ZT_SDK_API enum ZT_ResultCode ZT_Node_join(ZT_Node* node, uint64_t nwid, void* uptr, void* tptr);

/**
 * Leave a network
 *
 * If a port has been configured for this network this will generate a call
 * to the port config callback with a NULL second parameter to indicate that
 * the port is now deleted.
 *
 * The uptr parameter is optional and is NULL by default. If it is not NULL,
 * the pointer it points to is set to this network's uptr on success.
 *
 * @param node Node instance
 * @param nwid 64-bit network ID
 * @param uptr Target pointer is set to uptr (if not NULL)
 * @return OK (0) or error code if a fatal error condition has occurred
 */
ZT_SDK_API enum ZT_ResultCode ZT_Node_leave(ZT_Node* node, uint64_t nwid, void** uptr, void* tptr);

/**
 * Subscribe to an Ethernet multicast group
 *
 * ADI stands for additional distinguishing information. This defaults to zero
 * and is rarely used. Right now its only use is to enable IPv4 ARP to scale,
 * and this must be done.
 *
 * For IPv4 ARP, the implementation must subscribe to 0xffffffffffff (the
 * broadcast address) but with an ADI equal to each IPv4 address in host
 * byte order. This converts ARP from a non-scalable broadcast protocol to
 * a scalable multicast protocol with perfect address specificity.
 *
 * If this is not done, ARP will not work reliably.
 *
 * Multiple calls to subscribe to the same multicast address will have no
 * effect. It is perfectly safe to do this.
 *
 * This does not generate an update call to networkConfigCallback().
 *
 * @param node Node instance
 * @param tptr Thread pointer to pass to functions/callbacks resulting from this call
 * @param nwid 64-bit network ID
 * @param multicastGroup Ethernet multicast or broadcast MAC (least significant 48 bits)
 * @param multicastAdi Multicast ADI (least significant 32 bits only, use 0 if not needed)
 * @return OK (0) or error code if a fatal error condition has occurred
 */
ZT_SDK_API enum ZT_ResultCode ZT_Node_multicastSubscribe(ZT_Node* node, void* tptr, uint64_t nwid, uint64_t multicastGroup, unsigned long multicastAdi);

/**
 * Unsubscribe from an Ethernet multicast group (or all groups)
 *
 * If multicastGroup is zero (0), this will unsubscribe from all groups. If
 * you are not subscribed to a group this has no effect.
 *
 * This does not generate an update call to networkConfigCallback().
 *
 * @param node Node instance
 * @param nwid 64-bit network ID
 * @param multicastGroup Ethernet multicast or broadcast MAC (least significant 48 bits)
 * @param multicastAdi Multicast ADI (least significant 32 bits only, use 0 if not needed)
 * @return OK (0) or error code if a fatal error condition has occurred
 */
ZT_SDK_API enum ZT_ResultCode ZT_Node_multicastUnsubscribe(ZT_Node* node, uint64_t nwid, uint64_t multicastGroup, unsigned long multicastAdi);

/**
 * Add or update a moon
 *
 * Moons are persisted in the data store in moons.d/, so this can persist
 * across invocations if the contents of moon.d are scanned and orbit is
 * called for each on startup.
 *
 * @param node Node instance
 * @param tptr Thread pointer to pass to functions/callbacks resulting from this call
 * @param moonWorldId Moon's world ID
 * @param moonSeed If non-zero, the ZeroTier address of any member of the moon to query for moon definition
 * @param len Length of moonWorld in bytes
 * @return Error if moon was invalid or failed to be added
 */
ZT_SDK_API enum ZT_ResultCode ZT_Node_orbit(ZT_Node* node, void* tptr, uint64_t moonWorldId, uint64_t moonSeed);

/**
 * Remove a moon (does nothing if not present)
 *
 * @param node Node instance
 * @param tptr Thread pointer to pass to functions/callbacks resulting from this call
 * @param moonWorldId World ID of moon to remove
 * @return Error if anything bad happened
 */
ZT_SDK_API enum ZT_ResultCode ZT_Node_deorbit(ZT_Node* node, void* tptr, uint64_t moonWorldId);

/** RustTier extension for querying signed Moon definitions held by the node. */
typedef struct {
	const char* publicIdentity;
	const struct sockaddr_storage* stableEndpoints;
	unsigned int stableEndpointCount;
} ZT_MoonRootSnapshot;

typedef struct {
	uint64_t id;
	uint64_t timestamp;
	const uint8_t* signature;
	unsigned int signatureLength;
	const uint8_t* updatesMustBeSignedBy;
	unsigned int updatesMustBeSignedByLength;
	const ZT_MoonRootSnapshot* roots;
	unsigned int rootCount;
	const uint8_t* endpointAttachment;
	size_t endpointAttachmentLength;
} ZT_MoonSnapshot;

/** Return nonzero to continue. Snapshot pointers are valid only during this callback. */
typedef int (*ZT_MoonSnapshotFunction)(void* user, const ZT_MoonSnapshot* snapshot);

ZT_SDK_API enum ZT_ResultCode ZT_RustTier_queryMoons(ZT_Node* node, void* user, ZT_MoonSnapshotFunction visitor);

/** An additional endpoint for a root of a locally loaded Moon. */
typedef struct {
	uint64_t world;
	uint64_t root;
	int64_t socket; /* -1 selects UDP; other values identify a host-managed stream. */
	struct sockaddr_storage address;
	uint8_t preferred; /* Prefer this path while it receives authenticated traffic. */
} ZT_RustTier_MoonEndpoint;

#define ZT_RUSTTIER_MAX_MOON_ENDPOINTS	256
#define ZT_RUSTTIER_FIRST_STREAM_SOCKET INT64_C(4611686018427387904)

/** Apply the native path rules to a physical Moon endpoint, including its port. */
ZT_SDK_API int ZT_RustTier_isMoonEndpointAddress(const struct sockaddr_storage* address);

/** Visit loaded Moon roots if the caller's revision changed. Pass zero for the initial snapshot.
 * The visitor runs under the topology lock and must not call back into the node. */
typedef void (*ZT_RustTier_MoonRootFunction)(void* user, uint64_t world, uint64_t root);
ZT_SDK_API uint64_t ZT_RustTier_queryMoonRoots(ZT_Node* node, uint64_t previousRevision, void* user, ZT_RustTier_MoonRootFunction visitor);

/** Replace the host's resolved Moon endpoint candidates. */
ZT_SDK_API enum ZT_ResultCode ZT_RustTier_replaceMoonEndpoints(ZT_Node* node, const ZT_RustTier_MoonEndpoint* endpoints, size_t count);

/** Probe a locally configured Moon endpoint on its assigned transport. */
ZT_SDK_API enum ZT_ResultCode ZT_RustTier_probeMoonEndpoint(ZT_Node* node, const ZT_RustTier_MoonEndpoint* endpoint);
ZT_SDK_API uint64_t ZT_RustTier_startMoonProbe(ZT_Node* node, const ZT_RustTier_MoonEndpoint* endpoint);
ZT_SDK_API int64_t ZT_RustTier_moonProbeLatency(ZT_Node* node, uint64_t packetId);
/** Send a Moon speed packet exactly to address and socket. Nonzero world requires
 * the named root of a loaded Moon. Zero world requires a recent authenticated
 * packet from the specified peer on the same path. A negative socket is allowed
 * only for initial UDP sends to a loaded root. The host must reserve direct I/O. */
ZT_SDK_API int ZT_RustTier_sendMoonSpeedMessage(ZT_Node* node, uint64_t world, uint64_t peer, int64_t socket, const struct sockaddr_storage* address, const void* data, unsigned int length);
/** Internal detailed result: 1 accepted, 0 declined, -1 exceeds the physical MTU. */
ZT_SDK_API int ZT_RustTier_sendMoonSpeedMessageStatus(ZT_Node* node, uint64_t world, uint64_t peer, int64_t socket, const struct sockaddr_storage* address, const void* data, unsigned int length);
/** Back off a path MTU estimate after the underlay reports EMSGSIZE for failedPacketSize. */
ZT_SDK_API void ZT_RustTier_notePathMtuExceeded(ZT_Node* node, int64_t socket, const struct sockaddr_storage* address, unsigned int failedPacketSize);
ZT_SDK_API void ZT_RustTier_refreshMoons(ZT_Node* node);
ZT_SDK_API enum ZT_ResultCode ZT_RustTier_applyMoon(ZT_Node* node, uint64_t world, const void* data, size_t length);

/** Discover the current planet and the public endpoints observed by peers. */
typedef struct {
	uint64_t planetWorldId;
	uint64_t planetWorldTimestamp;
	const struct sockaddr_storage* surfaceAddresses;
	unsigned int surfaceAddressCount;
} ZT_RustTier_TopologySnapshot;

/** Snapshot pointers are valid only during the callback. */
typedef void (*ZT_RustTier_TopologySnapshotFunction)(void* user, const ZT_RustTier_TopologySnapshot* snapshot);
ZT_SDK_API enum ZT_ResultCode ZT_RustTier_queryTopology(ZT_Node* node, void* user, ZT_RustTier_TopologySnapshotFunction visitor);

/** Ask the controller of a joined network for updated configuration. */
ZT_SDK_API enum ZT_ResultCode ZT_RustTier_requestNetworkConfiguration(ZT_Node* node, uint64_t networkId);

typedef struct {
	struct sockaddr_storage network;
	ZT_PhysicalPathConfiguration configuration;
} ZT_RustTier_PhysicalPath;

/** Replace the host's physical path table and update the node options on its owner thread. */
ZT_SDK_API enum ZT_ResultCode ZT_RustTier_configureLocal(ZT_Node* node, const struct ZT_Node_Config* options, const ZT_RustTier_PhysicalPath* paths, size_t pathCount);

/** Forget paths using closed host sockets and probe their peers from the current sockets. */
ZT_SDK_API enum ZT_ResultCode ZT_RustTier_retireLocalSockets(ZT_Node* node, const int64_t* sockets, size_t count, int64_t now);

/** Retire paths on closed sockets or denied by the host, and retry them when allowed and reachable. */
ZT_SDK_API enum ZT_ResultCode ZT_RustTier_refreshWirePaths(ZT_Node* node, const int64_t* sockets, size_t count, int hasIpv4, int hasIpv6, int64_t now);

/** Owned node identity. Release an identity with ZT_RustTier_deleteIdentity. */
typedef struct ZT_RustTier_Identity ZT_RustTier_Identity;

/** Byte slices are valid only during the visitor call. */
typedef void (*ZT_RustTier_BytesFunction)(void* user, const uint8_t* data, size_t length);

ZT_SDK_API enum ZT_ResultCode ZT_RustTier_generateIdentity(uint64_t prefix, uint8_t bits, ZT_RustTier_Identity** identity);
ZT_SDK_API enum ZT_ResultCode ZT_RustTier_parseIdentity(const char* text, ZT_RustTier_Identity** identity);
ZT_SDK_API void ZT_RustTier_deleteIdentity(ZT_RustTier_Identity* identity);
ZT_SDK_API uint64_t ZT_RustTier_identityAddress(const ZT_RustTier_Identity* identity);
ZT_SDK_API bool ZT_RustTier_identityHasPrivate(const ZT_RustTier_Identity* identity);
ZT_SDK_API enum ZT_ResultCode ZT_RustTier_validateIdentity(const ZT_RustTier_Identity* identity);
ZT_SDK_API enum ZT_ResultCode ZT_RustTier_serializeIdentity(const ZT_RustTier_Identity* identity, bool includePrivate, void* user, ZT_RustTier_BytesFunction visitor);
ZT_SDK_API enum ZT_ResultCode ZT_RustTier_signWithIdentity(const ZT_RustTier_Identity* identity, const void* data, size_t length, void* user, ZT_RustTier_BytesFunction visitor);
ZT_SDK_API enum ZT_ResultCode ZT_RustTier_verifyIdentitySignature(const ZT_RustTier_Identity* identity, const void* data, size_t length, const void* signature, size_t signatureLength);

#define ZT_RUSTTIER_WORLD_KEY_SIZE 64
#define ZT_RUSTTIER_WORLD_MAX_SIZE 8480
#define ZT_RUSTTIER_WORLD_PLANET   1
#define ZT_RUSTTIER_WORLD_MOON	   127

typedef struct {
	uint8_t publicKey[ZT_RUSTTIER_WORLD_KEY_SIZE];
	uint8_t privateKey[ZT_RUSTTIER_WORLD_KEY_SIZE];
} ZT_RustTier_WorldKeyPair;

typedef struct {
	const char* identity;
	const struct sockaddr_storage* endpoints;
	size_t endpointCount;
} ZT_RustTier_WorldRoot;

typedef struct {
	uint8_t type;
	uint64_t id;
	uint64_t timestamp;
	uint8_t nextSigningKey[ZT_RUSTTIER_WORLD_KEY_SIZE];
	const ZT_RustTier_WorldRoot* roots;
	size_t rootCount;
} ZT_RustTier_WorldDefinition;

ZT_SDK_API enum ZT_ResultCode ZT_RustTier_generateWorldKeyPair(ZT_RustTier_WorldKeyPair* output);
/** Signs the definition using the supplied key pair and visits the serialized result. */
ZT_SDK_API enum ZT_ResultCode ZT_RustTier_signWorld(const ZT_RustTier_WorldDefinition* definition, const ZT_RustTier_WorldKeyPair* keys, void* user, ZT_RustTier_BytesFunction visitor);
ZT_SDK_API enum ZT_ResultCode ZT_RustTier_signWorldWithEndpoints(const ZT_RustTier_WorldDefinition* definition, const ZT_RustTier_WorldKeyPair* keys, const void* endpoints, size_t length, void* user, ZT_RustTier_BytesFunction visitor);
/** Validates the format and public root identities of a Moon trust anchor. */
ZT_SDK_API enum ZT_ResultCode ZT_RustTier_moonId(const void* data, size_t length, uint64_t* id);

/** Underlay bytes counted by the caller that owns the UDP and TCP sockets. */
typedef struct {
	uint64_t udpReceived;
	uint64_t udpSent;
	uint64_t tcpReceived;
	uint64_t tcpSent;
} ZT_RustTier_TransportMetrics;

/** Prometheus text is valid only during the callback. Core counters cover the entire process. */
typedef void (*ZT_RustTier_MetricsFunction)(void* user, const uint8_t* text, size_t length);
ZT_SDK_API enum ZT_ResultCode ZT_RustTier_exportMetrics(const ZT_RustTier_TransportMetrics* transport, void* user, ZT_RustTier_MetricsFunction visitor);

/** Returns whether an underlay address has global scope according to the core. */
ZT_SDK_API int ZT_RustTier_isGlobalAddress(const struct sockaddr_storage* address);

/** Address scopes used by the core for path selection and managed networks. */
enum ZT_RustTier_AddressScope {
	ZT_RUSTTIER_ADDRESS_SCOPE_NONE = 0,
	ZT_RUSTTIER_ADDRESS_SCOPE_MULTICAST = 1,
	ZT_RUSTTIER_ADDRESS_SCOPE_LOOPBACK = 2,
	ZT_RUSTTIER_ADDRESS_SCOPE_PSEUDOPRIVATE = 3,
	ZT_RUSTTIER_ADDRESS_SCOPE_GLOBAL = 4,
	ZT_RUSTTIER_ADDRESS_SCOPE_LINK_LOCAL = 5,
	ZT_RUSTTIER_ADDRESS_SCOPE_SHARED = 6,
	ZT_RUSTTIER_ADDRESS_SCOPE_PRIVATE = 7
};

ZT_SDK_API enum ZT_RustTier_AddressScope ZT_RustTier_addressScope(const struct sockaddr_storage* address);

/* Bulk replacement retains the old list on error. Set requireAll to reject unsupported endpoints. */
ZT_SDK_API enum ZT_ResultCode ZT_RustTier_replaceLocalInterfaceAddresses(ZT_Node* node, const struct sockaddr_storage* addresses, size_t count, int requireAll);

/** Resolve a host-owned socket to a NUL-terminated interface name and local port. */
typedef int (*ZT_RustTier_SocketInfoFunction)(void*, uint64_t, char[ZT_MAX_PHYSIFNAME], uint16_t*);

/** Set the standard bonding policy for new peers on this node, from 0 (none) to 5. */
ZT_SDK_API enum ZT_ResultCode ZT_RustTier_setBondingPolicy(ZT_Node* node, uint8_t policy, ZT_RustTier_SocketInfoFunction socketInfo);

typedef struct {
	const char* name;
	const char* failoverTo;
	uint32_t capacity;
	uint16_t mtu;
	uint8_t ipvPreference;
	bool enabled;
	bool spare;
} ZT_RustTier_BondLink;

typedef struct {
	const char* name;
	const ZT_RustTier_BondLink* links;
	unsigned int linkCount;
	const float* quality; /**< Eight ZeroTier link quality parameters, or NULL for defaults. */
	uint32_t failoverInterval;
	uint16_t upDelay;
	uint16_t downDelay;
	int packetsPerLink; /**< -1 for the native default. */
	uint8_t basePolicy;
	uint8_t linkSelectMethod;
	bool hasFailoverInterval;
} ZT_RustTier_BondProfile;

typedef struct {
	uint64_t peer;
	const char* policy;
} ZT_RustTier_BondAssignment;

typedef struct {
	const char* defaultPolicy;
	const ZT_RustTier_BondProfile* profiles;
	const ZT_RustTier_BondAssignment* assignments;
	unsigned int profileCount;
	unsigned int assignmentCount;
} ZT_RustTier_BondConfig;

/** Copy a complete bonding configuration before this node establishes bonds. */
ZT_SDK_API enum ZT_ResultCode ZT_RustTier_configureBonding(ZT_Node* node, const ZT_RustTier_BondConfig* config, ZT_RustTier_SocketInfoFunction socketInfo);

typedef struct {
	uint32_t failoverInterval;
	uint16_t upDelay;
	uint16_t downDelay;
	int packetsPerLink;
	uint8_t linkSelectMethod;
} ZT_RustTier_BondDetails;

/** Query or modify a bond on the node's owning thread. OK_IGNORED means no match or unsupported policy. */
ZT_SDK_API enum ZT_ResultCode ZT_RustTier_bondDetails(ZT_Node* node, uint64_t peer, ZT_RustTier_BondDetails* details);
ZT_SDK_API enum ZT_ResultCode ZT_RustTier_rotateBond(ZT_Node* node, uint64_t peer);
ZT_SDK_API enum ZT_ResultCode ZT_RustTier_setBondMtu(ZT_Node* node, uint16_t mtu, const char* interfaceName, const struct sockaddr_storage* remote);

/** Immutable metadata describing an authenticated IPv4 packet admitted by owned-IP ingress. */
typedef struct {
	uint64_t network;
	uint64_t controller;
	uint64_t member;
	uint64_t receiver;
	uint8_t source[4];
	uint8_t destination[4];
} ZT_RustTier_OwnedIpMetadata;

/** Synchronous callback invoked on the node thread for owned-IP ingress admission. Return nonzero if claimed. */
typedef int (*ZT_RustTier_OwnedIpIngressFunction)(void* user, const void* permit, const ZT_RustTier_OwnedIpMetadata* metadata, const uint8_t* data, unsigned int length);

/** Register or clear the hosted owned-IP ingress callback for this node. */
ZT_SDK_API void ZT_RustTier_setOwnedIpIngress(ZT_Node* node, ZT_RustTier_OwnedIpIngressFunction handler);
/** Retain an owned-IP permit handle across callbacks. Release with ZT_RustTier_dropOwnedIpIngress. */
ZT_SDK_API void* ZT_RustTier_retainOwnedIpIngress(const void* permit);
/** Acquire a shared nonblocking write lease for an ingress permit. Release with ZT_RustTier_releaseOwnedIpIngress. */
ZT_SDK_API int ZT_RustTier_acquireOwnedIpIngress(const void* permit);
/** Acquire a shared nonblocking write lease for a retained service flow permit. Release with ZT_RustTier_releaseOwnedIpIngress. */
ZT_SDK_API int ZT_RustTier_acquireOwnedIpFlow(const void* permit);
/** Release a shared lease acquired by ZT_RustTier_acquireOwnedIpIngress or ZT_RustTier_acquireOwnedIpFlow. */
ZT_SDK_API void ZT_RustTier_releaseOwnedIpIngress(const void* permit);
/** Drop a retained owned-IP permit reference. */
ZT_SDK_API void ZT_RustTier_dropOwnedIpIngress(void* permit);
/** Return nonzero when the permit's authenticated source was authorized via a managed route gateway. */
ZT_SDK_API int ZT_RustTier_ownedIpUsesManagedRoute(const void* permit);
/** Submit a reverse-mapped IPv4 reply packet pinned to an authenticated service-flow permit. */
ZT_SDK_API int ZT_RustTier_sendServiceReply(ZT_Node* node, const void* authority, const uint8_t* data, uint32_t length);

/**
 * Get this node's 40-bit ZeroTier address
 *
 * @param node Node instance
 * @return ZeroTier address (least significant 40 bits of 64-bit int)
 */
ZT_SDK_API uint64_t ZT_Node_address(ZT_Node* node);

/**
 * Get the status of this node
 *
 * @param node Node instance
 * @param status Buffer to fill with current node status
 */
ZT_SDK_API void ZT_Node_status(ZT_Node* node, ZT_NodeStatus* status);

/**
 * Get a list of known peer nodes
 *
 * The pointer returned here must be freed with freeQueryResult()
 * when you are done with it.
 *
 * @param node Node instance
 * @return List of known peers or NULL on failure
 */
ZT_SDK_API ZT_PeerList* ZT_Node_peers(ZT_Node* node);

/** Copy one in-memory peer. Returns OK_IGNORED with no match. */
ZT_SDK_API enum ZT_ResultCode ZT_RustTier_queryPeer(ZT_Node* node, uint64_t address, ZT_Peer* output);

/** Visit controller-certified IP addresses on locally authorized networks.
 * The callback runs under the network lock and must not reenter the node. */
typedef void (*ZT_RustTier_PeerIpFunction)(void* user, uint64_t peer, uint64_t network, const struct sockaddr_storage* address);
ZT_SDK_API enum ZT_ResultCode ZT_RustTier_queryPeerIps(ZT_Node* node, const uint64_t* peers, size_t count, void* user, ZT_RustTier_PeerIpFunction visitor);

/** Check current shared-network credentials for an authenticated peer. */
ZT_SDK_API int ZT_RustTier_peerHasNetworkCredentials(ZT_Node* node, uint64_t peer, uint64_t network);
/** Refresh membership proofs for a known peer before a lightweight speed capability check. */
ZT_SDK_API int ZT_RustTier_preparePeerSpeedTest(ZT_Node* node, void* thread, uint64_t peer, uint64_t network);
/** Ask a known peer for signed credentials on one active local network. */
ZT_SDK_API int ZT_RustTier_requestPeerNetworkCredentials(ZT_Node* node, void* thread, uint64_t peer, uint64_t network);

/**
 * Get the status of a virtual network
 *
 * The pointer returned here must be freed with freeQueryResult()
 * when you are done with it.
 *
 * @param node Node instance
 * @param nwid 64-bit network ID
 * @return Network configuration or NULL if we are not a member of this network
 */
ZT_SDK_API ZT_VirtualNetworkConfig* ZT_Node_networkConfig(ZT_Node* node, uint64_t nwid);

/** Return the current snapshot revision, or zero if the network is absent. */
ZT_SDK_API uint64_t ZT_RustTier_networkSnapshotRevision(ZT_Node* node, uint64_t nwid);

/**
 * Enumerate and get status of all networks
 *
 * @param node Node instance
 * @return List of networks or NULL on failure
 */
ZT_SDK_API ZT_VirtualNetworkList* ZT_Node_networks(ZT_Node* node);

/**
 * Free a query result buffer
 *
 * Use this to free the return values of listNetworks(), listPeers(), etc.
 *
 * @param node Node instance
 * @param qr Query result buffer
 */
ZT_SDK_API void ZT_Node_freeQueryResult(ZT_Node* node, void* qr);

/**
 * Add a local interface address
 *
 * This is used to make ZeroTier aware of those local interface addresses
 * that you wish to use for ZeroTier communication. This is optional, and if
 * it is not used ZeroTier will rely upon upstream peers (and roots) to
 * perform empirical address discovery and NAT traversal. But the use of this
 * method is recommended as it improves peer discovery when both peers are
 * on the same LAN.
 *
 * It is the responsibility of the caller to take care that these are never
 * ZeroTier interface addresses, whether these are assigned by ZeroTier or
 * are otherwise assigned to an interface managed by this ZeroTier instance.
 * This can cause recursion or other undesirable behavior.
 *
 * This returns a boolean indicating whether or not the address was
 * accepted. ZeroTier will only communicate over certain address types
 * and (for IP) address classes.
 *
 * @param addr Local interface address
 * @return Boolean: non-zero if address was accepted and added
 */
ZT_SDK_API int ZT_Node_addLocalInterfaceAddress(ZT_Node* node, const struct sockaddr_storage* addr);

/**
 * Clear local interface addresses
 */
ZT_SDK_API void ZT_Node_clearLocalInterfaceAddresses(ZT_Node* node);

/**
 * Send a VERB_USER_MESSAGE to another ZeroTier node
 *
 * There is no delivery guarantee here. Failure can occur if the message is
 * too large or if dest is not a valid ZeroTier address.
 *
 * @param node Node instance
 * @param tptr Thread pointer to pass to functions/callbacks resulting from this call
 * @param dest Destination ZeroTier address
 * @param typeId VERB_USER_MESSAGE type ID
 * @param data Payload data to attach to user message
 * @param len Length of data in bytes
 * @return Boolean: non-zero on success, zero on failure
 */
ZT_SDK_API int ZT_Node_sendUserMessage(ZT_Node* node, void* tptr, uint64_t dest, uint64_t typeId, const void* data, unsigned int len);

/**
 * Set a network configuration master instance for this node
 *
 * Normal nodes should not need to use this. This is for nodes with
 * special compiled-in support for acting as network configuration
 * masters / controllers.
 *
 * The supplied instance must be a C++ object that inherits from the
 * NetworkConfigMaster base class in node/. No type checking is performed,
 * so a pointer to anything else will result in a crash.
 *
 * @param node ZeroTier One node
 * @param networkConfigMasterInstance Instance of NetworkConfigMaster C++ class or NULL to disable
 * @return OK (0) or error code if a fatal error condition has occurred
 */
ZT_SDK_API void ZT_Node_setNetconfMaster(ZT_Node* node, void* networkConfigMasterInstance);

/**
 * Set configuration for a given physical path
 *
 * @param node Node instance
 * @param pathNetwork Network/CIDR of path or NULL to clear the cache and reset all paths to default
 * @param pathConfig Path configuration or NULL to erase this entry and therefore reset it to NULL
 * @return OK or error code
 */
ZT_SDK_API enum ZT_ResultCode ZT_Node_setPhysicalPathConfiguration(ZT_Node* node, const struct sockaddr_storage* pathNetwork, const ZT_PhysicalPathConfiguration* pathConfig);

/**
 * Get ZeroTier One version
 *
 * @param major Result: major version
 * @param minor Result: minor version
 * @param revision Result: revision
 */
ZT_SDK_API void ZT_version(int* major, int* minor, int* revision);

#ifdef __cplusplus
}
#endif

#endif

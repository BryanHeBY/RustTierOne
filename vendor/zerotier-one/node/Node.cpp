/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 *
 * (c) ZeroTier, Inc.
 * https://www.zerotier.com/
 */

#include "Node.hpp"

#include "../version.h"
#include "Address.hpp"
#include "Constants.hpp"
#include "ECC.hpp"
#include "Identity.hpp"
#include "Metrics.hpp"
#include "Multicaster.hpp"
#include "Network.hpp"
#include "NetworkController.hpp"
#include "Packet.hpp"
#include "PacketMultiplexer.hpp"
#include "RuntimeEnvironment.hpp"
#include "SelfAwareness.hpp"
#include "SharedPtr.hpp"
#include "Switch.hpp"
#include "Topology.hpp"
#include "Trace.hpp"

#include <algorithm>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <memory>
#include <set>

// FIXME: remove this suppression and actually fix warnings
#ifdef __GNUC__
#pragma GCC diagnostic ignored "-Wsign-compare"
#endif

namespace ZeroTier {

/****************************************************************************/
/* Public Node interface (C++, exposed via CAPI bindings)                   */
/****************************************************************************/

Node::Node(void* uptr, void* tptr, const struct ZT_Node_Config* config, const struct ZT_Node_Callbacks* callbacks, int64_t now, ZT_ResultCode& result)
	: _RR(this)
	, RR(&_RR)
	, _uPtr(uptr)
	, _networks(8)
	, _now(now)
	, _lastPingCheck(0)
	, _lastGratuitousPingCheck(0)
	, _lastHousekeepingRun(0)
	, _lastMemoizedTraceSettings(0)
{
	if (callbacks->version != 0) {
		result = ZT_RESULT_FATAL_ERROR_INTERNAL;
		return;
	}
	memcpy(&_cb, callbacks, sizeof(ZT_Node_Callbacks));
	memcpy(&_config, config, sizeof(ZT_Node_Config));

	// Initialize non-cryptographic PRNG from a good random source
	Utils::getSecureRandom((void*)_prngState, sizeof(_prngState));

	_online = false;

	memset(_expectingRepliesToBucketPtr, 0, sizeof(_expectingRepliesToBucketPtr));
	memset(_expectingRepliesTo, 0, sizeof(_expectingRepliesTo));
	memset(_lastIdentityVerification, 0, sizeof(_lastIdentityVerification));
	memset((void*)(&_stats), 0, sizeof(_stats));

	uint64_t idtmp[2];
	idtmp[0] = 0;
	idtmp[1] = 0;
	char tmp[2048];
	int n = stateObjectGet(tptr, ZT_STATE_OBJECT_IDENTITY_SECRET, idtmp, tmp, sizeof(tmp) - 1);
	if (n == -1) {
		RR->identity.generate();
		RR->identity.toString(false, RR->publicIdentityStr);
		RR->identity.toString(true, RR->secretIdentityStr);
		idtmp[0] = RR->identity.address().toInt();
		idtmp[1] = 0;
		stateObjectPut(tptr, ZT_STATE_OBJECT_IDENTITY_SECRET, idtmp, RR->secretIdentityStr, (unsigned int)strlen(RR->secretIdentityStr));
		stateObjectPut(tptr, ZT_STATE_OBJECT_IDENTITY_PUBLIC, idtmp, RR->publicIdentityStr, (unsigned int)strlen(RR->publicIdentityStr));
	}
	else {
		if (n <= 0 || n >= (int)sizeof(tmp)) {
			result = ZT_RUSTTIER_RESULT_FATAL_ERROR_INVALID_IDENTITY;
			return;
		}
		tmp[n] = (char)0;
		if (! RR->identity.fromString(tmp) || ! RR->identity.hasPrivate() || ! RR->identity.locallyValidate()) {
			result = ZT_RUSTTIER_RESULT_FATAL_ERROR_INVALID_IDENTITY;
			return;
		}
		RR->identity.toString(false, RR->publicIdentityStr);
		RR->identity.toString(true, RR->secretIdentityStr);
		idtmp[0] = RR->identity.address().toInt();
		idtmp[1] = 0;
		n = stateObjectGet(tptr, ZT_STATE_OBJECT_IDENTITY_PUBLIC, idtmp, tmp, sizeof(tmp) - 1);
		const unsigned int publicIdentityLength = (unsigned int)strlen(RR->publicIdentityStr);
		if (n != (int)publicIdentityLength || memcmp(tmp, RR->publicIdentityStr, publicIdentityLength) != 0) {
			stateObjectPut(tptr, ZT_STATE_OBJECT_IDENTITY_PUBLIC, idtmp, RR->publicIdentityStr, publicIdentityLength);
		}
	}

	try {
		const unsigned long ts = sizeof(Trace) + (((sizeof(Trace) & 0xf) != 0) ? (16 - (sizeof(Trace) & 0xf)) : 0);
		const unsigned long sws = sizeof(Switch) + (((sizeof(Switch) & 0xf) != 0) ? (16 - (sizeof(Switch) & 0xf)) : 0);
		const unsigned long mcs = sizeof(Multicaster) + (((sizeof(Multicaster) & 0xf) != 0) ? (16 - (sizeof(Multicaster) & 0xf)) : 0);
		const unsigned long topologys = sizeof(Topology) + (((sizeof(Topology) & 0xf) != 0) ? (16 - (sizeof(Topology) & 0xf)) : 0);
		const unsigned long sas = sizeof(SelfAwareness) + (((sizeof(SelfAwareness) & 0xf) != 0) ? (16 - (sizeof(SelfAwareness) & 0xf)) : 0);
		const unsigned long bcs = sizeof(Bond) + (((sizeof(Bond) & 0xf) != 0) ? (16 - (sizeof(Bond) & 0xf)) : 0);
		const unsigned long pms = sizeof(PacketMultiplexer) + (((sizeof(PacketMultiplexer) & 0xf) != 0) ? (16 - (sizeof(PacketMultiplexer) & 0xf)) : 0);

		char* m = reinterpret_cast<char*>(::malloc(16 + ts + sws + mcs + topologys + sas + bcs + pms));
		if (! m) {
			throw std::bad_alloc();
		}
		RR->rtmem = m;
		while (((uintptr_t)m & 0xf) != 0) {
			++m;
		}

		RR->t = new (m) Trace(RR);
		m += ts;
		RR->sw = new (m) Switch(RR);
		m += sws;
		RR->mc = new (m) Multicaster(RR);
		m += mcs;
		RR->topology = new (m) Topology(RR, tptr);
		m += topologys;
		RR->sa = new (m) SelfAwareness(RR);
		m += sas;
		RR->bc = new (m) Bond(RR);
		m += bcs;
		RR->pm = new (m) PacketMultiplexer(RR);

		postEvent(tptr, ZT_EVENT_UP);
	}
	catch (...) {
		_destroyRuntimeComponents();
		throw;
	}

	result = ZT_RESULT_OK;
}

Node::~Node()
{
	_alive->store(false, std::memory_order_release);
	if (RR->bc) {
		RR->bc->clearBonds();
	}
	Hashtable<uint64_t, SharedPtr<Network>>::Iterator entries(_networks);
	for (;;) {
		SharedPtr<Network> network;
		{
			Mutex::Lock lock(_networks_m);
			uint64_t* id = nullptr;
			SharedPtr<Network>* entry = nullptr;
			if (! entries.next(id, entry)) {
				break;
			}
			network = *entry;
			const auto key = *id;
			_networks.erase(key);
		}
		if (network && network->ownedIpGate()) {
			network->ownedIpGate()->invalidate(false);
		}
	}
	_destroyRuntimeComponents();
}

void Node::_destroyRuntimeComponents()
{
	// Only fully constructed objects have pointers. Release them in reverse order.
	if (RR->pm) {
		RR->pm->~PacketMultiplexer();
	}
	if (RR->bc) {
		RR->bc->~Bond();
	}
	if (RR->sa) {
		RR->sa->~SelfAwareness();
	}
	if (RR->topology) {
		RR->topology->~Topology();
	}
	if (RR->mc) {
		RR->mc->~Multicaster();
	}
	if (RR->sw) {
		RR->sw->~Switch();
	}
	if (RR->t) {
		RR->t->~Trace();
	}
	::free(RR->rtmem);
}

ZT_ResultCode Node::processWirePacket(void* tptr, int64_t now, int64_t localSocket, const struct sockaddr_storage* remoteAddress, const void* packetData, unsigned int packetLength, volatile int64_t* nextBackgroundTaskDeadline)
{
	_now = now;
	RR->sw->onRemotePacket(tptr, localSocket, *(reinterpret_cast<const InetAddress*>(remoteAddress)), packetData, packetLength);
	return ZT_RESULT_OK;
}

ZT_ResultCode Node::processVirtualNetworkFrame(
	void* tptr,
	int64_t now,
	uint64_t nwid,
	uint64_t sourceMac,
	uint64_t destMac,
	unsigned int etherType,
	unsigned int vlanId,
	const void* frameData,
	unsigned int frameLength,
	volatile int64_t* nextBackgroundTaskDeadline)
{
	if (frameLength > ZT_MAX_VIRTUAL_FRAME_PAYLOAD || (frameLength && ! frameData)) {
		return ZT_RESULT_ERROR_BAD_PARAMETER;
	}
	_now = now;
	SharedPtr<Network> nw(this->network(nwid));
	if (nw) {
		const MAC source(sourceMac), dest(destMac);
		Switch::LocalFrameReply reply;
		const auto authorization = nw->frameAuthorization();
		RR->sw->onLocalEthernet(tptr, nw, source, dest, etherType, vlanId, frameData, frameLength, authorization, reply);
		// Deliver locally generated frames after switch processing, while the
		// frame payload and the host's callback context are still valid.
		if (reply.neighborSource) {
			nw->deliverFrame(tptr, authorization, reply.neighborSource, source, ZT_ETHERTYPE_IPV6, 0, reply.neighborAdvertisement, sizeof(reply.neighborAdvertisement));
		}
		else if (reply.loopback) {
			nw->deliverFrame(tptr, authorization, source, dest, etherType, vlanId, frameData, frameLength);
		}
		return ZT_RESULT_OK;
	}
	else {
		return ZT_RESULT_ERROR_NETWORK_NOT_FOUND;
	}
}

void Node::initMultithreading(unsigned int concurrency, bool cpuPinningEnabled)
{
	RR->pm->setUpPostDecodeReceiveThreads(concurrency, cpuPinningEnabled);
}

// Closure used to ping upstream and active/online peers
class _PingPeersThatNeedPing {
  public:
	_PingPeersThatNeedPing(const RuntimeEnvironment* renv, void* tPtr, Hashtable<Address, std::vector<InetAddress> >& alwaysContact, int64_t now)
		: RR(renv)
		, _tPtr(tPtr)
		, _alwaysContact(alwaysContact)
		, _now(now)
		, _bestCurrentUpstream(RR->topology->getUpstreamPeer(0))
	{
	}

	inline void operator()(Topology& t, const SharedPtr<Peer>& p)
	{
		const std::vector<InetAddress>* const alwaysContactEndpoints = _alwaysContact.get(p->address());
		if (alwaysContactEndpoints) {
			ZT_PeerRole role = RR->topology->role(p->address());

			// Contact upstream peers as infrequently as possible
			int roleBasedTimerScale = (role == ZT_PEER_ROLE_LEAF) ? 2 : 16;

			// Unless we don't any have paths to the roots, then we shouldn't wait a long time to contact them
			bool hasPaths = ! p->paths().empty();
			roleBasedTimerScale = (role != ZT_PEER_ROLE_LEAF && ! hasPaths) ? 0 : roleBasedTimerScale;

			if ((RR->node->now() - p->lastSentFullHello()) <= (ZT_PATH_HEARTBEAT_PERIOD * roleBasedTimerScale)) {
				return;
			}

			const unsigned int sent = p->doPingAndKeepalive(_tPtr, _now);
			bool contacted = (sent != 0);

			if ((sent & 0x1) == 0) {   // bit 0x1 == IPv4 sent
				for (unsigned long k = 0, ptr = (unsigned long)RR->node->prng(); k < (unsigned long)alwaysContactEndpoints->size(); ++k) {
					const InetAddress& addr = (*alwaysContactEndpoints)[ptr++ % alwaysContactEndpoints->size()];
					if (addr.ss_family == AF_INET) {
						p->sendHELLO(_tPtr, -1, addr, _now);
						contacted = true;
						break;
					}
				}
			}

			if ((sent & 0x2) == 0) {   // bit 0x2 == IPv6 sent
				for (unsigned long k = 0, ptr = (unsigned long)RR->node->prng(); k < (unsigned long)alwaysContactEndpoints->size(); ++k) {
					const InetAddress& addr = (*alwaysContactEndpoints)[ptr++ % alwaysContactEndpoints->size()];
					if (addr.ss_family == AF_INET6) {
						p->sendHELLO(_tPtr, -1, addr, _now);
						contacted = true;
						break;
					}
				}
			}

			if ((! contacted) && (_bestCurrentUpstream)) {
				const SharedPtr<Path> up(_bestCurrentUpstream->getAppropriatePath(_now, true));
				if (up) {
					p->sendHELLO(_tPtr, up->localSocket(), up->address(), _now);
				}
			}

			_alwaysContact.erase(p->address());	  // after this we'll WHOIS all upstreams that remain
		}
		else if (p->isActive(_now)) {
			p->doPingAndKeepalive(_tPtr, _now);
		}
	}

  private:
	const RuntimeEnvironment* RR;
	void* _tPtr;
	Hashtable<Address, std::vector<InetAddress> >& _alwaysContact;
	const int64_t _now;
	const SharedPtr<Peer> _bestCurrentUpstream;
};

ZT_ResultCode Node::processBackgroundTasks(void* tptr, int64_t now, volatile int64_t* nextBackgroundTaskDeadline)
{
	_now = now;
	Mutex::Lock bl(_backgroundTasksLock);
	const bool lowBandwidth = lowBandwidthModeEnabled();

	// Process background bond tasks
	unsigned long bondCheckInterval = ZT_PING_CHECK_INTERVAL;
	if (RR->bc->inUse()) {
		bondCheckInterval = std::max(RR->bc->minReqMonitorInterval(), ZT_CORE_TIMER_TASK_GRANULARITY);
		if ((now - _lastGratuitousPingCheck) >= ZT_CORE_TIMER_TASK_GRANULARITY) {
			_lastGratuitousPingCheck = now;
			RR->bc->processBackgroundTasks(tptr, now);
		}
	}

	unsigned long timeUntilNextPingCheck = lowBandwidth ? (ZT_PING_CHECK_INTERVAL * 5) : ZT_PING_CHECK_INTERVAL;
	const int64_t timeSinceLastPingCheck = now - _lastPingCheck;
	if (timeSinceLastPingCheck >= timeUntilNextPingCheck) {
		try {
			_lastPingCheck = now;

			// Get designated VL1 upstreams (roots)
			Hashtable<Address, std::vector<InetAddress> > alwaysContact;
			RR->topology->getRootsToContact(alwaysContact);

			// Uncomment to dump stats
			/*
			for(unsigned int i=0;i<32;i++) {
				if (_stats.inVerbCounts[i] > 0)
					printf("%.2x\t%12lld %lld\n",i,(unsigned long long)_stats.inVerbCounts[i],(unsigned long long)_stats.inVerbBytes[i]);
			}
			printf("\n");
			*/

			// Check last receive time on designated upstreams to see if we seem to be online
			int64_t lastReceivedFromUpstream = 0;
			{
				Hashtable<Address, std::vector<InetAddress> >::Iterator i(alwaysContact);
				Address* upstreamAddress = (Address*)0;
				std::vector<InetAddress>* upstreamStableEndpoints = (std::vector<InetAddress>*)0;
				while (i.next(upstreamAddress, upstreamStableEndpoints)) {
					SharedPtr<Peer> p(RR->topology->getPeerNoCache(*upstreamAddress));
					if (p) {
						lastReceivedFromUpstream = std::max(p->lastReceive(), lastReceivedFromUpstream);
					}
				}
			}

			// Clean up any old local controller auth memorizations.
			{
				Mutex::Lock lock(_localControllerAuthorizations_m);
				Hashtable<_LocalControllerAuth, int64_t>::Iterator i(_localControllerAuthorizations);
				_LocalControllerAuth* k = (_LocalControllerAuth*)0;
				int64_t* v = (int64_t*)0;
				while (i.next(k, v)) {
					if ((now - *v) >= (ZT_NETWORK_AUTOCONF_DELAY * 3)) {
						_localControllerAuthorizations.erase(*k);
					}
				}
			}

			// Get peers we should stay connected to according to network configs
			// Also get networks and whether they need config so we only have to do one pass over networks
			int timerScale = lowBandwidth ? 64 : 1;
			std::vector<std::pair<SharedPtr<Network>, bool> > networkConfigNeeded;
			{
				Mutex::Lock l(_networks_m);
				Hashtable<uint64_t, SharedPtr<Network> >::Iterator i(_networks);
				uint64_t* nwid = (uint64_t*)0;
				SharedPtr<Network>* network = (SharedPtr<Network>*)0;
				while (i.next(nwid, network)) {
					const auto config = (*network)->config();
					config->alwaysContactAddresses(alwaysContact);
					networkConfigNeeded.emplace_back(*network, now - (*network)->lastConfigUpdate() >= ZT_NETWORK_AUTOCONF_DELAY * timerScale || ! *config);
				}
			}

			// Ping active peers, upstreams, and others that we should always contact
			_PingPeersThatNeedPing pfunc(RR, tptr, alwaysContact, now);
			RR->topology->eachPeer<_PingPeersThatNeedPing&>(pfunc);

			// Run WHOIS to create Peer for alwaysContact addresses that could not be contacted
			{
				Hashtable<Address, std::vector<InetAddress> >::Iterator i(alwaysContact);
				Address* upstreamAddress = (Address*)0;
				std::vector<InetAddress>* upstreamStableEndpoints = (std::vector<InetAddress>*)0;
				while (i.next(upstreamAddress, upstreamStableEndpoints)) {
					RR->sw->requestWhois(tptr, now, *upstreamAddress);
				}
			}

			// Refresh network config or broadcast network updates to members as needed
			for (std::vector<std::pair<SharedPtr<Network>, bool> >::const_iterator n(networkConfigNeeded.begin()); n != networkConfigNeeded.end(); ++n) {
				n->first->_retryPort(tptr, now);
				if (n->second) {
					n->first->requestConfiguration(tptr);
				}
				if (! lowBandwidth) {
					n->first->sendUpdatesToMembers(tptr);
				}
			}

			// Update online status, post status change as event
			const bool oldOnline = _online;
			_online = (((now - lastReceivedFromUpstream) < ZT_PEER_ACTIVITY_TIMEOUT) || (RR->topology->amUpstream()));
			if (oldOnline != _online) {
				postEvent(tptr, _online ? ZT_EVENT_ONLINE : ZT_EVENT_OFFLINE);
			}
		}
		catch (...) {
			return ZT_RESULT_FATAL_ERROR_INTERNAL;
		}
	}
	else {
		timeUntilNextPingCheck -= (unsigned long)timeSinceLastPingCheck;
	}

	if ((now - _lastMemoizedTraceSettings) >= (ZT_HOUSEKEEPING_PERIOD / 4)) {
		_lastMemoizedTraceSettings = now;
		RR->t->updateMemoizedSettings();
	}

	if ((now - _lastHousekeepingRun) >= ZT_HOUSEKEEPING_PERIOD) {
		_lastHousekeepingRun = now;
		try {
			RR->topology->doPeriodicTasks(tptr, now);
			RR->sa->clean(now);
			RR->mc->clean(now);
		}
		catch (...) {
			return ZT_RESULT_FATAL_ERROR_INTERNAL;
		}
	}

	try {
		// Keep timer values by value. MSVC can generate an invalid reference
		// when the switch call is nested in the min/max expression here.
		const unsigned long switchInterval = RR->sw->doTimerTasks(tptr, now);
		const unsigned long interval = std::min({ bondCheckInterval, timeUntilNextPingCheck, switchInterval });
		const unsigned long delay = interval < ZT_CORE_TIMER_TASK_GRANULARITY ? ZT_CORE_TIMER_TASK_GRANULARITY : interval;
		*nextBackgroundTaskDeadline = now + (int64_t)delay;
	}
	catch (...) {
		return ZT_RESULT_FATAL_ERROR_INTERNAL;
	}

	return ZT_RESULT_OK;
}

std::shared_ptr<Mutex> Node::_membershipGate(uint64_t id)
{
	Mutex::Lock lock(_membershipGatesLock);
	const auto existing = _membershipGates.find(id);
	if (existing != _membershipGates.end()) {
		return existing->second;
	}
	auto gate = std::make_shared<Mutex>();
	_membershipGates.emplace(id, gate);
	return gate;
}

Node::MembershipOperation::MembershipOperation(Node& node, uint64_t id) : _node(node), _id(id), _gate(node._membershipGate(id))
{
	_gate->lock();
}

Node::MembershipOperation::~MembershipOperation()
{
	// No caller can acquire or retire the map reference while this check
	// runs. A waiting caller has its own strong reference to the same gate.
	Mutex::Lock lock(_node._membershipGatesLock);
	_gate->unlock();
	if (_gate.use_count() == 2) {
		_node._membershipGates.erase(_id);
	}
	_gate.reset();
}

ZT_ResultCode Node::join(uint64_t nwid, void* uptr, void* tptr)
{
	MembershipOperation lifecycle(*this, nwid);
	if (this->network(nwid)) {
		return ZT_RESULT_OK;
	}
	// The per-ID gate protects construction without holding the table lock
	// across the host's storage callbacks.
	SharedPtr<Network> network(new Network(RR, tptr, nwid, uptr));
	{
		Mutex::Lock lock(_networks_m);
		_networks[nwid] = network;
	}
	network->start(tptr);
	return ZT_RESULT_OK;
}

ZT_ResultCode Node::leave(uint64_t nwid, void** uptr, void* tptr)
{
	MembershipOperation lifecycle(*this, nwid);
	if (uptr) {
		*uptr = nullptr;
	}
	SharedPtr<Network> network(this->network(nwid));
	RR->sw->removeNetworkQoSControlBlock(nwid);
	if (! network) {
		return ZT_RESULT_OK;
	}
	// Wait for this instance's callbacks before taking the map lock. A
	// configuration callback can query the same network synchronously.
	Mutex::Lock dispatch(network->_portDispatch);
	ZT_VirtualNetworkConfig ctmp;
	network->externalConfig(&ctmp);
	if (uptr) {
		*uptr = *network->userPtr();
	}
	network->destroy();
	{
		Mutex::Lock lock(_networks_m);
		_networks.erase(nwid);
	}
	const uint64_t id[2] = { nwid, 0 };
	stateObjectDelete(tptr, ZT_STATE_OBJECT_NETWORK_CONFIG, id);
	if (network->_portInitialized) {
		configureVirtualNetworkPort(tptr, nwid, network->userPtr(), ZT_VIRTUAL_NETWORK_CONFIG_OPERATION_DESTROY, &ctmp);
	}

	return ZT_RESULT_OK;
}

ZT_ResultCode Node::multicastSubscribe(void* tptr, uint64_t nwid, uint64_t multicastGroup, unsigned long multicastAdi)
{
	SharedPtr<Network> nw(this->network(nwid));
	if (nw) {
		nw->multicastSubscribe(tptr, MulticastGroup(MAC(multicastGroup), (uint32_t)(multicastAdi & 0xffffffff)));
		return ZT_RESULT_OK;
	}
	else {
		return ZT_RESULT_ERROR_NETWORK_NOT_FOUND;
	}
}

ZT_ResultCode Node::multicastUnsubscribe(uint64_t nwid, uint64_t multicastGroup, unsigned long multicastAdi)
{
	SharedPtr<Network> nw(this->network(nwid));
	if (nw) {
		nw->multicastUnsubscribe(MulticastGroup(MAC(multicastGroup), (uint32_t)(multicastAdi & 0xffffffff)));
		return ZT_RESULT_OK;
	}
	else {
		return ZT_RESULT_ERROR_NETWORK_NOT_FOUND;
	}
}

ZT_ResultCode Node::orbit(void* tptr, uint64_t moonWorldId, uint64_t moonSeed)
{
	RR->topology->addMoon(tptr, moonWorldId, Address(moonSeed));
	return ZT_RESULT_OK;
}

ZT_ResultCode Node::deorbit(void* tptr, uint64_t moonWorldId)
{
	RR->topology->removeMoon(tptr, moonWorldId);
	return ZT_RESULT_OK;
}

uint64_t Node::address() const
{
	return RR->identity.address().toInt();
}

void Node::status(ZT_NodeStatus* status) const
{
	status->address = RR->identity.address().toInt();
	status->publicIdentity = RR->publicIdentityStr;
	status->secretIdentity = RR->secretIdentityStr;
	status->online = _online ? 1 : 0;
}

void Node::visitPeerIps(const uint64_t* peers, size_t count, void* user, ZT_RustTier_PeerIpFunction visitor) const
{
	const auto networks = allNetworks();
	for (size_t index = 0; index < count; ++index) {
		if (! peers[index] || peers[index] > 0xffffffffffULL) {
			continue;
		}
		const auto peer = RR->topology->getPeerNoCache(Address(peers[index]));
		if (peer) {
			for (const auto& network : networks) {
				network->visitPeerIps(*peer, user, visitor);
			}
		}
	}
}

bool Node::peerHasNetworkCredentials(uint64_t peer, uint64_t networkId) const
{
	const auto joined = network(networkId);
	const auto known = RR->topology->getPeerNoCache(Address(peer));
	return joined && known && joined->peerHasNetworkCredentials(*known);
}

bool Node::preparePeerSpeedTest(void* tPtr, uint64_t peer, uint64_t networkId)
{
	const auto joined = network(networkId);
	const auto known = RR->topology->getPeerNoCache(Address(peer));
	if (! joined || ! known || ! joined->permitsFrames()) {
		return false;
	}
	const auto time = now();
	if (joined->peerHasNetworkCredentials(*known)) {
		joined->peerRequestedCredentials(tPtr, known->address(), time);
		return true;
	}
	return requestPeerNetworkCredentials(tPtr, peer, networkId);
}

bool Node::requestPeerNetworkCredentials(void* tPtr, uint64_t peer, uint64_t networkId)
{
	const auto joined = network(networkId);
	const auto known = RR->topology->getPeerNoCache(Address(peer));
	if (! joined || ! known || ! joined->permitsFrames() || ! joined->config()->com) {
		return false;
	}
	if (known->rateGateRequestCredentials(now())) {
		// Use the existing credential request used by the normal frame path.
		// This message carries the network ID and no local credentials.
		Packet request(known->address(), RR->identity.address(), Packet::VERB_ERROR);
		request.append(static_cast<uint8_t>(Packet::VERB_USER_MESSAGE));
		request.append(static_cast<uint64_t>(0));
		request.append(static_cast<uint8_t>(Packet::ERROR_NEED_MEMBERSHIP_CERTIFICATE));
		request.append(networkId);
		RR->sw->send(tPtr, request, true, 0, ZT_QOS_NO_FLOW);
	}
	return true;
}

ZT_PeerList* Node::peers() const
{
	std::vector<std::pair<Address, SharedPtr<Peer> > > peers(RR->topology->allPeers());
	std::sort(peers.begin(), peers.end());

	// Fields for inactive paths and bonds must also be initialized for C ABI readers.
	std::unique_ptr<char, decltype(&::free)> buffer((char*)::calloc(1, sizeof(ZT_PeerList) + (sizeof(ZT_Peer) * peers.size())), &::free);
	char* buf = buffer.get();
	if (! buf) {
		return (ZT_PeerList*)0;
	}
	ZT_PeerList* pl = (ZT_PeerList*)buf;
	pl->peers = (ZT_Peer*)(buf + sizeof(ZT_PeerList));

	pl->peerCount = 0;
	for (std::vector<std::pair<Address, SharedPtr<Peer> > >::iterator pi(peers.begin()); pi != peers.end(); ++pi) {
		ZT_Peer* p = &(pl->peers[pl->peerCount++]);
		_fillPeer(pi->second, p);
	}

	buffer.release();
	return pl;
}

bool Node::peer(uint64_t address, ZT_Peer* output) const
{
	const auto peer = RR->topology->getPeerNoCache(Address(address));
	if (! peer) {
		return false;
	}
	memset(output, 0, sizeof(*output));
	_fillPeer(peer, output);
	return true;
}

void Node::_fillPeer(const SharedPtr<Peer>& peer, ZT_Peer* p) const
{
	p->address = peer->address().toInt();
	p->isBonded = 0;
	if (peer->remoteVersionKnown()) {
		p->versionMajor = peer->remoteVersionMajor();
		p->versionMinor = peer->remoteVersionMinor();
		p->versionRev = peer->remoteVersionRevision();
	}
	else {
		p->versionMajor = -1;
		p->versionMinor = -1;
		p->versionRev = -1;
	}
	p->latency = peer->latency(_now);
	if (p->latency >= 0xffff) {
		p->latency = -1;
	}
	p->role = RR->topology->role(peer->identity().address());

	const auto paths = peer->paths();
	SharedPtr<Path> bestp(peer->getAppropriatePath(_now, false, ZT_QOS_NO_FLOW, false));
	p->pathCount = 0;
	for (const auto& [path, lastReceive, selectionTime] : paths) {
		if (path->valid()) {
			memcpy(&(p->paths[p->pathCount].address), &(path->address()), sizeof(struct sockaddr_storage));
			p->paths[p->pathCount].localSocket = path->localSocket();
			p->paths[p->pathCount].localPort = path->localPort();
			p->paths[p->pathCount].lastSend = path->lastOut();
			p->paths[p->pathCount].lastReceive = lastReceive;
			p->paths[p->pathCount].trustedPathId = RR->topology->getOutboundPathTrust(path->address());
			p->paths[p->pathCount].expired = (_now - selectionTime) >= ZT_PEER_PATH_EXPIRATION;
			p->paths[p->pathCount].preferred = (path == bestp) ? 1 : 0;
			p->paths[p->pathCount].scope = path->ipScope();
			if (peer->bond()) {
				p->paths[p->pathCount].latencyMean = path->latencyMean();
				p->paths[p->pathCount].latencyVariance = path->latencyVariance();
				p->paths[p->pathCount].packetLossRatio = path->packetLossRatio();
				p->paths[p->pathCount].packetErrorRatio = path->packetErrorRatio();
				p->paths[p->pathCount].assignedFlowCount = path->assignedFlowCount();
				p->paths[p->pathCount].relativeQuality = path->relativeQuality();
				p->paths[p->pathCount].linkSpeed = path->givenLinkSpeed();
				p->paths[p->pathCount].bonded = path->bonded();
				p->paths[p->pathCount].eligible = path->eligible();
				std::string ifname = std::string(path->ifname());
				memset(p->paths[p->pathCount].ifname, 0x0, std::min((int)ifname.length() + 1, ZT_MAX_PHYSIFNAME));
				memcpy(p->paths[p->pathCount].ifname, ifname.c_str(), std::min((int)ifname.length(), ZT_MAX_PHYSIFNAME));
			}
			++p->pathCount;
		}
	}
	if (peer->bond()) {
		p->isBonded = peer->bond();
		p->bondingPolicy = peer->bondingPolicy();
		p->numAliveLinks = peer->getNumAliveLinks();
		p->numTotalLinks = peer->getNumTotalLinks();
	}
}

ZT_VirtualNetworkConfig* Node::networkConfig(uint64_t nwid) const
{
	const auto nw = network(nwid);
	if (nw) {
		std::unique_ptr<ZT_VirtualNetworkConfig, decltype(&::free)> nc((ZT_VirtualNetworkConfig*)::malloc(sizeof(ZT_VirtualNetworkConfig)), &::free);
		if (nc) {
			nw->externalConfig(nc.get());
		}
		return nc.release();
	}
	return (ZT_VirtualNetworkConfig*)0;
}

ZT_VirtualNetworkList* Node::networks() const
{
	const auto networks = allNetworks();
	std::unique_ptr<char, decltype(&::free)> buffer((char*)::malloc(sizeof(ZT_VirtualNetworkList) + (sizeof(ZT_VirtualNetworkConfig) * networks.size())), &::free);
	char* buf = buffer.get();
	if (! buf) {
		return (ZT_VirtualNetworkList*)0;
	}
	ZT_VirtualNetworkList* nl = (ZT_VirtualNetworkList*)buf;
	nl->networks = (ZT_VirtualNetworkConfig*)(buf + sizeof(ZT_VirtualNetworkList));

	nl->networkCount = 0;
	for (const auto& network : networks) {
		network->externalConfig(&(nl->networks[nl->networkCount++]));
	}

	buffer.release();
	return nl;
}

void Node::freeQueryResult(void* qr)
{
	if (qr) {
		::free(qr);
	}
}

int Node::addLocalInterfaceAddress(const struct sockaddr_storage* addr)
{
	if (Path::isAddressValidForPath(*(reinterpret_cast<const InetAddress*>(addr)))) {
		Mutex::Lock _l(_directPaths_m);
		if (std::find(_directPaths.begin(), _directPaths.end(), *(reinterpret_cast<const InetAddress*>(addr))) == _directPaths.end()) {
			_directPaths.push_back(*(reinterpret_cast<const InetAddress*>(addr)));
			return 1;
		}
	}
	return 0;
}

void Node::clearLocalInterfaceAddresses()
{
	Mutex::Lock _l(_directPaths_m);
	_directPaths.clear();
}

ZT_ResultCode Node::replaceLocalInterfaceAddresses(const struct sockaddr_storage* addresses, size_t count, bool requireAll)
{
	std::vector<InetAddress> next;
	next.reserve(count);
	for (size_t i = 0; i < count; ++i) {
		const InetAddress address(addresses[i]);
		if (! address.port() || ! Path::isAddressValidForPath(address)) {
			if (requireAll) {
				return ZT_RESULT_ERROR_BAD_PARAMETER;
			}
			continue;
		}
		if (std::find(next.begin(), next.end(), address) == next.end()) {
			next.push_back(address);
		}
	}
	Mutex::Lock _l(_directPaths_m);
	_directPaths.swap(next);
	return ZT_RESULT_OK;
}

int Node::sendUserMessage(void* tptr, uint64_t dest, uint64_t typeId, const void* data, unsigned int len)
{
	const Address recipient(dest);
	constexpr unsigned int maxPayload = ZT_PROTO_MAX_PACKET_LENGTH - ZT_PACKET_IDX_PAYLOAD - sizeof(typeId);
	if (recipient.toInt() != dest || recipient.isReserved() || recipient == RR->identity.address() || len > maxPayload || (len && ! data) || typeId == ZT_RUSTTIER_MOON_SPEED_TYPE_ID) {
		return 0;
	}
	try {
		Packet outp(recipient, RR->identity.address(), Packet::VERB_USER_MESSAGE);
		outp.append(typeId);
		if (len) {
			outp.append(data, len);
		}
		// Leave the speed-test type readable until the switch applies key-based armor.
		if (typeId != ZT_RUSTTIER_PEER_SPEED_TYPE_ID) {
			outp.compress();
		}
		RR->sw->send(tptr, outp, true, 0, ZT_QOS_NO_FLOW);
		return 1;
	}
	catch (...) {
	}
	return 0;
}

void Node::setNetconfMaster(void* networkControllerInstance)
{
	RR->localNetworkController = reinterpret_cast<NetworkController*>(networkControllerInstance);
	if (networkControllerInstance) {
		RR->localNetworkController->init(RR->identity, this);
	}
}

/****************************************************************************/
/* Node methods used only within node/                                      */
/****************************************************************************/

bool Node::shouldUsePathForZeroTierTraffic(void* tPtr, const Address& ztaddr, const int64_t localSocket, const InetAddress& remoteAddress, bool enforceRootEndpoints)
{
	if (! Path::isAddressValidForPath(remoteAddress)) {
		return false;
	}

	if (enforceRootEndpoints && RR->topology->isProhibitedEndpoint(ztaddr, remoteAddress, localSocket)) {
		return false;
	}

	{
		Mutex::Lock _l(_networks_m);
		Hashtable<uint64_t, SharedPtr<Network> >::Iterator i(_networks);
		uint64_t* k = (uint64_t*)0;
		SharedPtr<Network>* v = (SharedPtr<Network>*)0;
		while (i.next(k, v)) {
			const auto config = (*v)->config();
			if (*config) {
				for (unsigned int k = 0; k < config->staticIpCount; ++k) {
					if (config->staticIps[k].containsAddress(remoteAddress)) {
						return false;
					}
				}
			}
		}
	}

	return hostAllowsPath(tPtr, ztaddr, localSocket, remoteAddress);
}

bool Node::hostAllowsPath(void* tPtr, const Address& ztaddr, const int64_t localSocket, const InetAddress& remoteAddress)
{
	return ((! _cb.pathCheckFunction) || (_cb.pathCheckFunction(reinterpret_cast<ZT_Node*>(this), _uPtr, tPtr, ztaddr.toInt(), localSocket, reinterpret_cast<const struct sockaddr_storage*>(&remoteAddress)) != 0));
}

ZT_ResultCode Node::setBondingPolicy(uint8_t policy, ZT_RustTier_SocketInfoFunction socketInfo)
{
	return RR->bc->configure(policy, _uPtr, socketInfo) ? ZT_RESULT_OK : ZT_RESULT_ERROR_BAD_PARAMETER;
}

ZT_ResultCode Node::configureBonding(const ZT_RustTier_BondConfig& config, ZT_RustTier_SocketInfoFunction socketInfo)
{
	return RR->bc->configure(config, _uPtr, socketInfo) ? ZT_RESULT_OK : ZT_RESULT_ERROR_BAD_PARAMETER;
}

uint64_t Node::prng()
{
	// https://en.wikipedia.org/wiki/Xorshift#xorshift.2B
	uint64_t x = _prngState[0];
	const uint64_t y = _prngState[1];
	_prngState[0] = y;
	x ^= x << 23;
	const uint64_t z = x ^ y ^ (x >> 17) ^ (y >> 26);
	_prngState[1] = z;
	return z + y;
}

ZT_ResultCode Node::setPhysicalPathConfiguration(const struct sockaddr_storage* pathNetwork, const ZT_PhysicalPathConfiguration* pathConfig)
{
	RR->topology->setPhysicalPathConfiguration(pathNetwork, pathConfig);
	return ZT_RESULT_OK;
}

ZT_ResultCode Node::configureLocal(const ZT_Node_Config& options, const ZT_RustTier_PhysicalPath* paths, size_t count)
{
	if (! RR->topology->replacePhysicalPaths(paths, count)) {
		return ZT_RESULT_ERROR_BAD_PARAMETER;
	}
	setEncryptedHelloEnabled(options.enableEncryptedHello != 0);
	setLowBandwidthMode(options.lowBandwidthMode != 0);
	return ZT_RESULT_OK;
}

void Node::refreshWirePaths(const int64_t* sockets, size_t count, bool hasIpv4, bool hasIpv6, int64_t now)
{
	_now = now;
	for (const auto& entry : RR->topology->allPeers()) {
		entry.second->refreshWirePaths(sockets, count, hasIpv4, hasIpv6, now);
	}
}

ZT_ResultCode Node::replaceMoonEndpoints(const ZT_RustTier_MoonEndpoint* endpoints, size_t count)
{
	for (size_t i = 0; i < count; ++i) {
		const auto& e = endpoints[i];
		if (! e.world || ! e.root || e.root > UINT64_C(0xffffffffff) || ! ZT_RustTier_isMoonEndpointAddress(&e.address) || (e.socket != -1 && e.socket < ZT_RUSTTIER_FIRST_STREAM_SOCKET)) {
			return ZT_RESULT_ERROR_BAD_PARAMETER;
		}
	}
	RR->topology->replaceMoonEndpoints(endpoints, count);
	return ZT_RESULT_OK;
}

ZT_ResultCode Node::probeMoonEndpoint(const ZT_RustTier_MoonEndpoint& endpoint)
{
	const Address root(endpoint.root);
	const InetAddress address(endpoint.address);
	if (! RR->topology->hasMoonEndpoint(endpoint.world, root, address, endpoint.socket) || ! shouldUsePathForZeroTierTraffic(nullptr, root, endpoint.socket, address)) {
		return ZT_RESULT_OK_IGNORED;
	}
	const SharedPtr<Peer> peer = RR->topology->getPeer(nullptr, root);
	if (peer) {
		peer->sendHELLO(nullptr, endpoint.socket, address, now());
	}
	return ZT_RESULT_OK;
}

uint64_t Node::startMoonProbe(const ZT_RustTier_MoonEndpoint& endpoint)
{
	const Address root(endpoint.root);
	const InetAddress destination(endpoint.address);
	const auto peer = RR->topology->getPeer(nullptr, root);
	if (! peer || ! RR->topology->isMoonRootIdentity(endpoint.world, peer->identity()) || ! shouldUsePathForZeroTierTraffic(nullptr, root, endpoint.socket, destination, false)) {
		return 0;
	}
	Mutex::Lock lock(_moonProbeLock);
	const auto started = now();
	for (auto i = _moonProbes.begin(); i != _moonProbes.end();) {
		i = started - i->second.started >= 5000 ? _moonProbes.erase(i) : std::next(i);
	}
	if (_moonProbes.size() >= 64) {
		return 0;
	}
	uint64_t id = 0;
	peer->sendHELLO(nullptr, endpoint.socket, destination, started, &id);
	if (id) {
		_moonProbes.emplace(id, MoonProbe { root, destination, endpoint.socket, started });
	}
	return id;
}

int64_t Node::moonProbeLatency(uint64_t packetId)
{
	Mutex::Lock lock(_moonProbeLock);
	const auto entry = _moonProbes.find(packetId);
	if (entry == _moonProbes.end() || entry->second.latency < 0) {
		return -1;
	}
	const auto latency = entry->second.latency;
	_moonProbes.erase(entry);
	return latency;
}

bool Node::receiveMoonProbe(uint64_t packetId, const Address& root, const Path& path, bool authenticatedDirectly)
{
	Mutex::Lock lock(_moonProbeLock);
	const auto entry = _moonProbes.find(packetId);
	if (entry == _moonProbes.end()) {
		return false;
	}
	auto& probe = entry->second;
	const auto elapsed = now() - probe.started;
	if (authenticatedDirectly && probe.latency < 0 && elapsed >= 0 && elapsed < 5000 && root == probe.root && path.address() == probe.address
		&& (probe.socket == -1 ? path.localSocket() >= 0 && ! path.isStream() : path.localSocket() == probe.socket)) {
		probe.latency = elapsed;
	}
	return true;
}

void Node::reportDirectUserMessage(void* tPtr, const ZT_UserMessage& message, const Path& path)
{
	{
		Mutex::Lock lock(_directMessageRoutesLock);
		auto match =
			std::find_if(_directMessageRoutes.begin(), _directMessageRoutes.end(), [&](const DirectMessageRoute& route) { return route.origin == message.origin && route.socket == path.localSocket() && route.address == path.address(); });
		if (match != _directMessageRoutes.end()) {
			match->observed = now();
		}
		else {
			DirectMessageRoute route { message.origin, path.localSocket(), path.address(), now() };
			if (_directMessageRoutes.size() < 128) {
				_directMessageRoutes.push_back(route);
			}
			else {
				*std::min_element(_directMessageRoutes.begin(), _directMessageRoutes.end(), [](const DirectMessageRoute& a, const DirectMessageRoute& b) { return a.observed < b.observed; }) = route;
			}
		}
	}
	const ZT_RustTier_DirectUserMessage event { message, path.localSocket(), path.address() };
	postEvent(tPtr, ZT_EVENT_RUSTTIER_DIRECT_USER_MESSAGE, &event);
}

int Node::sendMoonSpeedMessage(uint64_t world, uint64_t recipient, int64_t socket, const InetAddress& address, const void* data, unsigned int length)
{
	const Address destination(recipient);
	if (destination.toInt() != recipient || destination.isReserved() || destination == RR->identity.address() || ! data || ! length || length > ZT_RUSTTIER_MOON_SPEED_MAX_PAYLOAD || socket < -1
		|| ! ZT_RustTier_isMoonEndpointAddress(&address) || ! shouldUsePathForZeroTierTraffic(nullptr, destination, socket, address, false)) {
		return 0;
	}
	const auto peer = RR->topology->getPeer(nullptr, destination);
	if (! peer) {
		return 0;
	}
	if (world) {
		if (! RR->topology->isMoonRootIdentity(world, peer->identity())) {
			return 0;
		}
	}
	else {
		// A responder only uses a physical route recently seen from this identity.
		Mutex::Lock lock(_directMessageRoutesLock);
		const auto time = now();
		const bool observed = std::any_of(_directMessageRoutes.begin(), _directMessageRoutes.end(), [&](const DirectMessageRoute& route) {
			return route.origin == recipient && route.socket == socket && route.address == address && route.observed <= time && time - route.observed < 30000;
		});
		if (! observed) {
			return 0;
		}
	}

	Packet packet(destination, RR->identity.address(), Packet::VERB_USER_MESSAGE);
	packet.append(static_cast<uint64_t>(ZT_RUSTTIER_MOON_SPEED_TYPE_ID));
	packet.append(data, length);
	packet.armor(peer->key(), true, false, peer->aesKeysIfSupported(), peer->identity());
	const auto mtu = RR->topology->getOutboundPathMtu(address, RR->topology->knownPathMtu(socket, address));
	if (packet.size() > mtu) {
		return -1;
	}
	return putDirectPacketStatus(nullptr, socket, address, packet.data(), packet.size());
}

void Node::notePathMtuExceeded(int64_t socket, const InetAddress& address, unsigned int failedPacketSize)
{
	if (failedPacketSize == 0 || ! address) {
		return;
	}
	uint16_t nextMtu = 1232;
	if (failedPacketSize > 1400) {
		nextMtu = 1400;
	}
	else if (failedPacketSize > 1280) {
		nextMtu = 1280;
	}
	RR->topology->clampPathMtu(socket, address, nextMtu);
}

int Node::putDirectPacketStatus(void* tPtr, int64_t socket, const InetAddress& address, const void* data, unsigned int length)
{
	int accepted = 0;
	const ZT_RustTier_DirectDatagram event { socket, address, data, length, &accepted };
	postEvent(tPtr, ZT_EVENT_RUSTTIER_DIRECT_DATAGRAM, &event);
	return accepted;
}

bool Node::putDirectPacket(void* tPtr, int64_t socket, const InetAddress& address, const void* data, unsigned int length)
{
	return putDirectPacketStatus(tPtr, socket, address, data, length) > 0;
}

World Node::planet() const
{
	return RR->topology->planet();
}

std::vector<World> Node::moons() const
{
	return RR->topology->moons();
}

uint64_t Node::queryMoonRoots(uint64_t previousRevision, void* user, ZT_RustTier_MoonRootFunction visitor) const
{
	return RR->topology->queryMoonRoots(previousRevision, user, visitor);
}

void Node::ncSendConfig(uint64_t nwid, uint64_t requestPacketId, const Address& destination, const NetworkConfig& nc, bool sendLegacyFormatConfig)
{
	{
		Mutex::Lock lock(_localControllerAuthorizations_m);
		_localControllerAuthorizations[_LocalControllerAuth(nwid, destination)] = now();
	}

	if (destination == RR->identity.address()) {
		SharedPtr<Network> n(network(nwid));
		if (! n) {
			return;
		}
		n->setConfiguration((void*)0, nc, true);
	}
	else {
		Dictionary<ZT_NETWORKCONFIG_DICT_CAPACITY>* dconf = new Dictionary<ZT_NETWORKCONFIG_DICT_CAPACITY>();
		try {
			if (nc.toDictionary(*dconf, sendLegacyFormatConfig)) {
				uint64_t configUpdateId = prng();
				if (! configUpdateId) {
					++configUpdateId;
				}

				const unsigned int totalSize = dconf->sizeBytes();
				unsigned int chunkIndex = 0;
				while (chunkIndex < totalSize) {
					const unsigned int chunkLen = std::min(totalSize - chunkIndex, (unsigned int)(ZT_PROTO_MAX_PACKET_LENGTH - (ZT_PACKET_IDX_PAYLOAD + 256)));
					Packet outp(destination, RR->identity.address(), (requestPacketId) ? Packet::VERB_OK : Packet::VERB_NETWORK_CONFIG);
					if (requestPacketId) {
						outp.append((unsigned char)Packet::VERB_NETWORK_CONFIG_REQUEST);
						outp.append(requestPacketId);
					}

					const unsigned int sigStart = outp.size();
					outp.append(nwid);
					outp.append((uint16_t)chunkLen);
					outp.append((const void*)(dconf->data() + chunkIndex), chunkLen);

					outp.append((uint8_t)0);   // no flags
					outp.append((uint64_t)configUpdateId);
					outp.append((uint32_t)totalSize);
					outp.append((uint32_t)chunkIndex);

					ECC::Signature sig(RR->identity.sign(reinterpret_cast<const uint8_t*>(outp.data()) + sigStart, outp.size() - sigStart));
					outp.append((uint8_t)1);
					outp.append((uint16_t)ZT_ECC_SIGNATURE_LEN);
					outp.append(sig.data, ZT_ECC_SIGNATURE_LEN);

					outp.compress();
					RR->sw->send((void*)0, outp, true, nwid, ZT_QOS_NO_FLOW);
					chunkIndex += chunkLen;
				}
			}
			delete dconf;
		}
		catch (...) {
			delete dconf;
			throw;
		}
	}
}

void Node::ncSendRevocation(const Address& destination, const Revocation& rev)
{
	if (destination == RR->identity.address()) {
		SharedPtr<Network> n(network(rev.networkId()));
		if (! n) {
			return;
		}
		n->addCredential((void*)0, RR->identity.address(), rev);
	}
	else {
		Packet outp(destination, RR->identity.address(), Packet::VERB_NETWORK_CREDENTIALS);
		outp.append((uint8_t)0x00);
		outp.append((uint16_t)0);
		outp.append((uint16_t)0);
		outp.append((uint16_t)1);
		rev.serialize(outp);
		outp.append((uint16_t)0);
		RR->sw->send((void*)0, outp, true, rev.networkId(), ZT_QOS_NO_FLOW);
	}
}

void Node::ncSendError(uint64_t nwid, uint64_t requestPacketId, const Address& destination, NetworkController::ErrorCode errorCode, const void* errorData, unsigned int errorDataSize)
{
	if (destination == RR->identity.address()) {
		SharedPtr<Network> n(network(nwid));
		if (! n) {
			return;
		}
		switch (errorCode) {
			case NetworkController::NC_ERROR_OBJECT_NOT_FOUND:
			case NetworkController::NC_ERROR_INTERNAL_SERVER_ERROR:
				n->setNotFound(nullptr);
				break;
			case NetworkController::NC_ERROR_ACCESS_DENIED:
				n->setAccessDenied(nullptr);
				break;
			case NetworkController::NC_ERROR_AUTHENTICATION_REQUIRED: {
				// fprintf(stderr, "\n\nGot auth required\n\n");
				break;
			}

			default:
				break;
		}
	}
	else if (requestPacketId) {
		Packet outp(destination, RR->identity.address(), Packet::VERB_ERROR);
		outp.append((unsigned char)Packet::VERB_NETWORK_CONFIG_REQUEST);
		outp.append(requestPacketId);
		switch (errorCode) {
			// case NetworkController::NC_ERROR_OBJECT_NOT_FOUND:
			// case NetworkController::NC_ERROR_INTERNAL_SERVER_ERROR:
			default:
				outp.append((unsigned char)Packet::ERROR_OBJ_NOT_FOUND);
				Metrics::pkt_error_obj_not_found_out++;
				break;
			case NetworkController::NC_ERROR_ACCESS_DENIED:
				outp.append((unsigned char)Packet::ERROR_NETWORK_ACCESS_DENIED_);
				Metrics::pkt_error_network_access_denied_out++;
				break;
			case NetworkController::NC_ERROR_AUTHENTICATION_REQUIRED:
				outp.append((unsigned char)Packet::ERROR_NETWORK_AUTHENTICATION_REQUIRED);
				Metrics::pkt_error_authentication_required_out++;
				break;
		}

		outp.append(nwid);

		if ((errorData) && (errorDataSize > 0) && (errorDataSize <= 0xffff)) {
			outp.append((uint16_t)errorDataSize);
			outp.append(errorData, errorDataSize);
		}

		RR->sw->send((void*)0, outp, true, nwid, ZT_QOS_NO_FLOW);
	}	// else we can't send an ERROR() in response to nothing, so discard
}

}	// namespace ZeroTier

/****************************************************************************/
/* CAPI bindings                                                            */
/****************************************************************************/

extern "C" {

enum ZT_ResultCode ZT_Node_new(ZT_Node** node, const struct ZT_Node_Config* config, void* uptr, void* tptr, const struct ZT_Node_Callbacks* callbacks, int64_t now)
{
	*node = (ZT_Node*)0;
	try {
		ZT_ResultCode result = ZT_RESULT_FATAL_ERROR_INTERNAL;
		auto* created = new ZeroTier::Node(uptr, tptr, config, callbacks, now, result);
		if (result != ZT_RESULT_OK) {
			delete created;
			return result;
		}
		*node = reinterpret_cast<ZT_Node*>(created);
		return result;
	}
	catch (std::bad_alloc& exc) {
		return ZT_RESULT_FATAL_ERROR_OUT_OF_MEMORY;
	}
	catch (std::runtime_error& exc) {
		return ZT_RESULT_FATAL_ERROR_DATA_STORE_FAILED;
	}
	catch (...) {
		return ZT_RESULT_FATAL_ERROR_INTERNAL;
	}
}

void ZT_Node_delete(ZT_Node* node)
{
	try {
		delete (reinterpret_cast<ZeroTier::Node*>(node));
	}
	catch (...) {
	}
}

enum ZT_ResultCode
ZT_Node_processWirePacket(ZT_Node* node, void* tptr, int64_t now, int64_t localSocket, const struct sockaddr_storage* remoteAddress, const void* packetData, unsigned int packetLength, volatile int64_t* nextBackgroundTaskDeadline)
{
	try {
		return reinterpret_cast<ZeroTier::Node*>(node)->processWirePacket(tptr, now, localSocket, remoteAddress, packetData, packetLength, nextBackgroundTaskDeadline);
	}
	catch (std::bad_alloc& exc) {
		return ZT_RESULT_FATAL_ERROR_OUT_OF_MEMORY;
	}
	catch (...) {
		return ZT_RESULT_OK;   // "OK" since invalid packets are simply dropped, but the system is still up
	}
}

enum ZT_ResultCode ZT_Node_processVirtualNetworkFrame(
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
	volatile int64_t* nextBackgroundTaskDeadline)
{
	try {
		return reinterpret_cast<ZeroTier::Node*>(node)->processVirtualNetworkFrame(tptr, now, nwid, sourceMac, destMac, etherType, vlanId, frameData, frameLength, nextBackgroundTaskDeadline);
	}
	catch (std::bad_alloc& exc) {
		return ZT_RESULT_FATAL_ERROR_OUT_OF_MEMORY;
	}
	catch (...) {
		return ZT_RESULT_FATAL_ERROR_INTERNAL;
	}
}

enum ZT_ResultCode ZT_Node_processBackgroundTasks(ZT_Node* node, void* tptr, int64_t now, volatile int64_t* nextBackgroundTaskDeadline)
{
	try {
		return reinterpret_cast<ZeroTier::Node*>(node)->processBackgroundTasks(tptr, now, nextBackgroundTaskDeadline);
	}
	catch (std::bad_alloc& exc) {
		return ZT_RESULT_FATAL_ERROR_OUT_OF_MEMORY;
	}
	catch (...) {
		return ZT_RESULT_FATAL_ERROR_INTERNAL;
	}
}

enum ZT_ResultCode ZT_Node_join(ZT_Node* node, uint64_t nwid, void* uptr, void* tptr)
{
	try {
		return reinterpret_cast<ZeroTier::Node*>(node)->join(nwid, uptr, tptr);
	}
	catch (std::bad_alloc& exc) {
		return ZT_RESULT_FATAL_ERROR_OUT_OF_MEMORY;
	}
	catch (...) {
		return ZT_RESULT_FATAL_ERROR_INTERNAL;
	}
}

enum ZT_ResultCode ZT_Node_leave(ZT_Node* node, uint64_t nwid, void** uptr, void* tptr)
{
	try {
		return reinterpret_cast<ZeroTier::Node*>(node)->leave(nwid, uptr, tptr);
	}
	catch (std::bad_alloc& exc) {
		return ZT_RESULT_FATAL_ERROR_OUT_OF_MEMORY;
	}
	catch (...) {
		return ZT_RESULT_FATAL_ERROR_INTERNAL;
	}
}

enum ZT_ResultCode ZT_Node_multicastSubscribe(ZT_Node* node, void* tptr, uint64_t nwid, uint64_t multicastGroup, unsigned long multicastAdi)
{
	try {
		return reinterpret_cast<ZeroTier::Node*>(node)->multicastSubscribe(tptr, nwid, multicastGroup, multicastAdi);
	}
	catch (std::bad_alloc& exc) {
		return ZT_RESULT_FATAL_ERROR_OUT_OF_MEMORY;
	}
	catch (...) {
		return ZT_RESULT_FATAL_ERROR_INTERNAL;
	}
}

enum ZT_ResultCode ZT_Node_multicastUnsubscribe(ZT_Node* node, uint64_t nwid, uint64_t multicastGroup, unsigned long multicastAdi)
{
	try {
		return reinterpret_cast<ZeroTier::Node*>(node)->multicastUnsubscribe(nwid, multicastGroup, multicastAdi);
	}
	catch (std::bad_alloc& exc) {
		return ZT_RESULT_FATAL_ERROR_OUT_OF_MEMORY;
	}
	catch (...) {
		return ZT_RESULT_FATAL_ERROR_INTERNAL;
	}
}

enum ZT_ResultCode ZT_Node_orbit(ZT_Node* node, void* tptr, uint64_t moonWorldId, uint64_t moonSeed)
{
	try {
		return reinterpret_cast<ZeroTier::Node*>(node)->orbit(tptr, moonWorldId, moonSeed);
	}
	catch (...) {
		return ZT_RESULT_FATAL_ERROR_INTERNAL;
	}
}

enum ZT_ResultCode ZT_Node_deorbit(ZT_Node* node, void* tptr, uint64_t moonWorldId)
{
	try {
		return reinterpret_cast<ZeroTier::Node*>(node)->deorbit(tptr, moonWorldId);
	}
	catch (...) {
		return ZT_RESULT_FATAL_ERROR_INTERNAL;
	}
}

int ZT_RustTier_isGlobalAddress(const struct sockaddr_storage* address)
{
	return ZT_RustTier_addressScope(address) == ZT_RUSTTIER_ADDRESS_SCOPE_GLOBAL;
}

enum ZT_RustTier_AddressScope ZT_RustTier_addressScope(const struct sockaddr_storage* address)
{
	using ZeroTier::InetAddress;
	static_assert((int)InetAddress::IP_SCOPE_NONE == (int)ZT_RUSTTIER_ADDRESS_SCOPE_NONE);
	static_assert((int)InetAddress::IP_SCOPE_MULTICAST == (int)ZT_RUSTTIER_ADDRESS_SCOPE_MULTICAST);
	static_assert((int)InetAddress::IP_SCOPE_LOOPBACK == (int)ZT_RUSTTIER_ADDRESS_SCOPE_LOOPBACK);
	static_assert((int)InetAddress::IP_SCOPE_PSEUDOPRIVATE == (int)ZT_RUSTTIER_ADDRESS_SCOPE_PSEUDOPRIVATE);
	static_assert((int)InetAddress::IP_SCOPE_GLOBAL == (int)ZT_RUSTTIER_ADDRESS_SCOPE_GLOBAL);
	static_assert((int)InetAddress::IP_SCOPE_LINK_LOCAL == (int)ZT_RUSTTIER_ADDRESS_SCOPE_LINK_LOCAL);
	static_assert((int)InetAddress::IP_SCOPE_SHARED == (int)ZT_RUSTTIER_ADDRESS_SCOPE_SHARED);
	static_assert((int)InetAddress::IP_SCOPE_PRIVATE == (int)ZT_RUSTTIER_ADDRESS_SCOPE_PRIVATE);

	return address ? static_cast<ZT_RustTier_AddressScope>(InetAddress(address).ipScope()) : ZT_RUSTTIER_ADDRESS_SCOPE_NONE;
}

enum ZT_ResultCode ZT_RustTier_replaceLocalInterfaceAddresses(ZT_Node* node, const struct sockaddr_storage* addresses, size_t count, int requireAll)
{
	if (! node || (count && ! addresses)) {
		return ZT_RESULT_ERROR_BAD_PARAMETER;
	}
	try {
		return reinterpret_cast<ZeroTier::Node*>(node)->replaceLocalInterfaceAddresses(addresses, count, requireAll != 0);
	}
	catch (const std::bad_alloc&) {
		return ZT_RESULT_FATAL_ERROR_OUT_OF_MEMORY;
	}
	catch (...) {
		return ZT_RESULT_FATAL_ERROR_INTERNAL;
	}
}

enum ZT_ResultCode ZT_RustTier_setBondingPolicy(ZT_Node* node, uint8_t policy, ZT_RustTier_SocketInfoFunction socketInfo)
{
	if (! node) {
		return ZT_RESULT_ERROR_BAD_PARAMETER;
	}
	try {
		return reinterpret_cast<ZeroTier::Node*>(node)->setBondingPolicy(policy, socketInfo);
	}
	catch (...) {
		return ZT_RESULT_FATAL_ERROR_INTERNAL;
	}
}

enum ZT_ResultCode ZT_RustTier_configureBonding(ZT_Node* node, const ZT_RustTier_BondConfig* config, ZT_RustTier_SocketInfoFunction socketInfo)
{
	if (! node || ! config) {
		return ZT_RESULT_ERROR_BAD_PARAMETER;
	}
	try {
		return reinterpret_cast<ZeroTier::Node*>(node)->configureBonding(*config, socketInfo);
	}
	catch (...) {
		return ZT_RESULT_FATAL_ERROR_INTERNAL;
	}
}

enum ZT_ResultCode ZT_RustTier_bondDetails(ZT_Node* node, uint64_t peer, ZT_RustTier_BondDetails* details)
{
	if (! node || ! details) {
		return ZT_RESULT_ERROR_BAD_PARAMETER;
	}
	try {
		const auto bond = reinterpret_cast<ZeroTier::Node*>(node)->bondController()->getBondByPeerId(peer);
		if (! bond) {
			return ZT_RESULT_OK_IGNORED;
		}
		*details = { bond->getFailoverInterval(), bond->getUpDelay(), bond->getDownDelay(), bond->getPacketsPerLink(), bond->getLinkSelectMethod() };
		return ZT_RESULT_OK;
	}
	catch (...) {
		return ZT_RESULT_FATAL_ERROR_INTERNAL;
	}
}

enum ZT_ResultCode ZT_RustTier_rotateBond(ZT_Node* node, uint64_t peer)
{
	if (! node) {
		return ZT_RESULT_ERROR_BAD_PARAMETER;
	}
	try {
		const auto bond = reinterpret_cast<ZeroTier::Node*>(node)->bondController()->getBondByPeerId(peer);
		return bond && bond->abForciblyRotateLink() ? ZT_RESULT_OK : ZT_RESULT_OK_IGNORED;
	}
	catch (...) {
		return ZT_RESULT_FATAL_ERROR_INTERNAL;
	}
}

enum ZT_ResultCode ZT_RustTier_setBondMtu(ZT_Node* node, uint16_t mtu, const char* interfaceName, const struct sockaddr_storage* remote)
{
	if (! node || mtu < ZT_MIN_BOND_MTU || mtu > ZT_MAX_PHYSMTU || ! interfaceName || ! *interfaceName || ! remote || (remote->ss_family != AF_INET && remote->ss_family != AF_INET6)) {
		return ZT_RESULT_ERROR_BAD_PARAMETER;
	}
	try {
		const bool found = reinterpret_cast<ZeroTier::Node*>(node)->bondController()->setAllMtuByTuple(mtu, interfaceName, ZeroTier::InetAddress(remote));
		return found ? ZT_RESULT_OK : ZT_RESULT_OK_IGNORED;
	}
	catch (...) {
		return ZT_RESULT_FATAL_ERROR_INTERNAL;
	}
}

enum ZT_ResultCode ZT_RustTier_queryTopology(ZT_Node* node, void* user, ZT_RustTier_TopologySnapshotFunction visitor)
{
	if (! node || ! visitor) {
		return ZT_RESULT_ERROR_BAD_PARAMETER;
	}
	try {
		const auto native = reinterpret_cast<ZeroTier::Node*>(node);
		const auto planet = native->planet();
		const auto addresses = native->SurfaceAddresses();
		const std::vector<sockaddr_storage> surface(addresses.begin(), addresses.end());
		const ZT_RustTier_TopologySnapshot snapshot = { planet.id(), planet.timestamp(), surface.data(), static_cast<unsigned int>(surface.size()) };
		visitor(user, &snapshot);
		return ZT_RESULT_OK;
	}
	catch (...) {
		return ZT_RESULT_FATAL_ERROR_INTERNAL;
	}
}

enum ZT_ResultCode ZT_RustTier_requestNetworkConfiguration(ZT_Node* node, uint64_t networkId)
{
	if (! node) {
		return ZT_RESULT_ERROR_BAD_PARAMETER;
	}
	try {
		const auto network = reinterpret_cast<ZeroTier::Node*>(node)->network(networkId);
		if (! network) {
			return ZT_RESULT_ERROR_NETWORK_NOT_FOUND;
		}
		network->requestConfiguration(nullptr);
		return ZT_RESULT_OK;
	}
	catch (const std::bad_alloc&) {
		return ZT_RESULT_FATAL_ERROR_OUT_OF_MEMORY;
	}
	catch (...) {
		return ZT_RESULT_FATAL_ERROR_INTERNAL;
	}
}

enum ZT_ResultCode ZT_RustTier_configureLocal(ZT_Node* node, const ZT_Node_Config* options, const ZT_RustTier_PhysicalPath* paths, size_t count)
{
	if ((! node) || (! options) || (count > ZT_MAX_CONFIGURABLE_PATHS) || ((count != 0) && (! paths))) {
		return ZT_RESULT_ERROR_BAD_PARAMETER;
	}
	try {
		return reinterpret_cast<ZeroTier::Node*>(node)->configureLocal(*options, paths, count);
	}
	catch (const std::bad_alloc&) {
		return ZT_RESULT_FATAL_ERROR_OUT_OF_MEMORY;
	}
	catch (...) {
		return ZT_RESULT_FATAL_ERROR_INTERNAL;
	}
}

enum ZT_ResultCode ZT_RustTier_retireLocalSockets(ZT_Node* node, const int64_t* sockets, size_t count, int64_t now)
{
	if (node && count == 0) {
		return ZT_RESULT_OK;
	}
	return ZT_RustTier_refreshWirePaths(node, sockets, count, 1, 1, now);
}

enum ZT_ResultCode ZT_RustTier_refreshWirePaths(ZT_Node* node, const int64_t* sockets, size_t count, int hasIpv4, int hasIpv6, int64_t now)
{
	if (! node || (! sockets && count != 0)) {
		return ZT_RESULT_ERROR_BAD_PARAMETER;
	}
	try {
		reinterpret_cast<ZeroTier::Node*>(node)->refreshWirePaths(sockets, count, hasIpv4 != 0, hasIpv6 != 0, now);
		return ZT_RESULT_OK;
	}
	catch (const std::bad_alloc&) {
		return ZT_RESULT_FATAL_ERROR_OUT_OF_MEMORY;
	}
	catch (...) {
		return ZT_RESULT_FATAL_ERROR_INTERNAL;
	}
}

int ZT_RustTier_isMoonEndpointAddress(const struct sockaddr_storage* address)
{
	if (! address) {
		return 0;
	}
	const ZeroTier::InetAddress ip(*address);
	return ip.port() && ZeroTier::Path::isAddressValidForPath(ip);
}

uint64_t ZT_RustTier_queryMoonRoots(ZT_Node* node, uint64_t previousRevision, void* user, ZT_RustTier_MoonRootFunction visitor)
{
	if (! node || ! visitor) {
		return 0;
	}
	return reinterpret_cast<ZeroTier::Node*>(node)->queryMoonRoots(previousRevision, user, visitor);
}

enum ZT_ResultCode ZT_RustTier_replaceMoonEndpoints(ZT_Node* node, const ZT_RustTier_MoonEndpoint* endpoints, size_t count)
{
	if (! node || (! endpoints && count != 0) || count > ZT_RUSTTIER_MAX_MOON_ENDPOINTS) {
		return ZT_RESULT_ERROR_BAD_PARAMETER;
	}
	try {
		return reinterpret_cast<ZeroTier::Node*>(node)->replaceMoonEndpoints(endpoints, count);
	}
	catch (const std::bad_alloc&) {
		return ZT_RESULT_FATAL_ERROR_OUT_OF_MEMORY;
	}
	catch (...) {
		return ZT_RESULT_FATAL_ERROR_INTERNAL;
	}
}

enum ZT_ResultCode ZT_RustTier_probeMoonEndpoint(ZT_Node* node, const ZT_RustTier_MoonEndpoint* endpoint)
{
	if (! node || ! endpoint || ! endpoint->root || endpoint->root > UINT64_C(0xffffffffff)) {
		return ZT_RESULT_ERROR_BAD_PARAMETER;
	}
	try {
		return reinterpret_cast<ZeroTier::Node*>(node)->probeMoonEndpoint(*endpoint);
	}
	catch (const std::bad_alloc&) {
		return ZT_RESULT_FATAL_ERROR_OUT_OF_MEMORY;
	}
	catch (...) {
		return ZT_RESULT_FATAL_ERROR_INTERNAL;
	}
}

uint64_t ZT_RustTier_startMoonProbe(ZT_Node* node, const ZT_RustTier_MoonEndpoint* endpoint)
{
	if (! node || ! endpoint || ! endpoint->root || endpoint->root > UINT64_C(0xffffffffff) || endpoint->socket < -1) {
		return 0;
	}
	try {
		return reinterpret_cast<ZeroTier::Node*>(node)->startMoonProbe(*endpoint);
	}
	catch (...) {
		return 0;
	}
}

int64_t ZT_RustTier_moonProbeLatency(ZT_Node* node, uint64_t packetId)
{
	return node ? reinterpret_cast<ZeroTier::Node*>(node)->moonProbeLatency(packetId) : -1;
}

int ZT_RustTier_sendMoonSpeedMessageStatus(ZT_Node* node, uint64_t world, uint64_t peer, int64_t socket, const struct sockaddr_storage* address, const void* data, unsigned int length)
{
	try {
		return node && address ? reinterpret_cast<ZeroTier::Node*>(node)->sendMoonSpeedMessage(world, peer, socket, ZeroTier::InetAddress(address), data, length) : 0;
	}
	catch (...) {
		return 0;
	}
}

int ZT_RustTier_sendMoonSpeedMessage(ZT_Node* node, uint64_t world, uint64_t peer, int64_t socket, const struct sockaddr_storage* address, const void* data, unsigned int length)
{
	return ZT_RustTier_sendMoonSpeedMessageStatus(node, world, peer, socket, address, data, length) == 1;
}

void ZT_RustTier_notePathMtuExceeded(ZT_Node* node, int64_t socket, const struct sockaddr_storage* address, unsigned int failedPacketSize)
{
	try {
		if (node && address) {
			ZeroTier::InetAddress remote;
			remote = address;
			reinterpret_cast<ZeroTier::Node*>(node)->notePathMtuExceeded(socket, remote, failedPacketSize);
		}
	}
	catch (...) {
	}
}

void ZT_RustTier_refreshMoons(ZT_Node* node)
{
	if (! node) {
		return;
	}
	try {
		const auto native = reinterpret_cast<ZeroTier::Node*>(node);
		if (native->lowBandwidthModeEnabled()) {
			return;
		}
		std::set<uint64_t> asked;
		for (const auto& moon : native->moons()) {
			for (const auto& root : moon.roots()) {
				const auto id = root.identity.address();
				if (! asked.insert(id.toInt()).second || id.toInt() == native->address()) {
					continue;
				}
				const auto peer = native->RR->topology->getPeer(nullptr, id);
				if (! peer || peer->identity() != root.identity) {
					continue;
				}
				const auto path = peer->getAppropriatePath(native->now(), false, ZT_QOS_NO_FLOW, false);
				if (path && native->shouldUsePathForZeroTierTraffic(nullptr, id, path->localSocket(), path->address())) {
					peer->sendHELLO(nullptr, path->localSocket(), path->address(), native->now());
				}
			}
		}
	}
	catch (...) {
	}
}

enum ZT_ResultCode ZT_RustTier_applyMoon(ZT_Node* node, uint64_t world, const void* data, size_t length)
{
	uint64_t id = 0;
	if (! node || ZT_RustTier_moonId(data, length, &id) != ZT_RESULT_OK || world != id) {
		return ZT_RESULT_ERROR_BAD_PARAMETER;
	}
	try {
		ZeroTier::World moon;
		moon.deserialize(ZeroTier::Buffer<ZT_WORLD_MAX_SERIALIZED_LENGTH>(data, static_cast<unsigned int>(length)));
		const auto native = reinterpret_cast<ZeroTier::Node*>(node);
		if (native->RR->topology->addWorld(nullptr, moon, true)) {
			return ZT_RESULT_OK;
		}
		for (const auto& existing : native->moons()) {
			if (existing == moon && (moon.moonEndpoints().empty() || existing.moonEndpoints() == moon.moonEndpoints())) {
				return ZT_RESULT_OK_IGNORED;
			}
		}
		return ZT_RESULT_ERROR_BAD_PARAMETER;
	}
	catch (...) {
		return ZT_RESULT_FATAL_ERROR_INTERNAL;
	}
}

enum ZT_ResultCode ZT_RustTier_queryMoons(ZT_Node* node, void* user, ZT_MoonSnapshotFunction visitor)
{
	if (! node || ! visitor) {
		return ZT_RESULT_ERROR_BAD_PARAMETER;
	}
	try {
		const auto moons = reinterpret_cast<ZeroTier::Node*>(node)->moons();
		for (const auto& moon : moons) {
			ZT_MoonRootSnapshot roots[ZT_WORLD_MAX_ROOTS];
			char identities[ZT_WORLD_MAX_ROOTS][ZT_IDENTITY_STRING_BUFFER_LENGTH];
			struct sockaddr_storage addresses[ZT_WORLD_MAX_ROOTS][ZT_WORLD_MAX_STABLE_ENDPOINTS_PER_ROOT];
			if (moon.roots().size() > ZT_WORLD_MAX_ROOTS) {
				return ZT_RESULT_FATAL_ERROR_INTERNAL;
			}
			unsigned int rootCount = 0;
			for (const auto& root : moon.roots()) {
				if (root.stableEndpoints.size() > ZT_WORLD_MAX_STABLE_ENDPOINTS_PER_ROOT) {
					return ZT_RESULT_FATAL_ERROR_INTERNAL;
				}
				root.identity.toString(false, identities[rootCount]);
				unsigned int addressCount = 0;
				for (const auto& address : root.stableEndpoints) {
					addresses[rootCount][addressCount++] = address;
				}
				roots[rootCount] = { identities[rootCount], addresses[rootCount], addressCount };
				++rootCount;
			}
			const ZT_MoonSnapshot snapshot = { moon.id(), moon.timestamp(), moon.signature().data,		 sizeof(moon.signature().data), moon.updatesMustBeSignedBy().data, sizeof(moon.updatesMustBeSignedBy().data),
											   roots,	  rootCount,		moon.moonEndpoints().data(), moon.moonEndpoints().size() };
			if (! visitor(user, &snapshot)) {
				return ZT_RESULT_FATAL_ERROR_INTERNAL;
			}
		}
		return ZT_RESULT_OK;
	}
	catch (const std::bad_alloc&) {
		return ZT_RESULT_FATAL_ERROR_OUT_OF_MEMORY;
	}
	catch (...) {
		return ZT_RESULT_FATAL_ERROR_INTERNAL;
	}
}

uint64_t ZT_Node_address(ZT_Node* node)
{
	return reinterpret_cast<ZeroTier::Node*>(node)->address();
}

void ZT_Node_status(ZT_Node* node, ZT_NodeStatus* status)
{
	try {
		reinterpret_cast<ZeroTier::Node*>(node)->status(status);
	}
	catch (...) {
	}
}

ZT_PeerList* ZT_Node_peers(ZT_Node* node)
{
	try {
		return reinterpret_cast<ZeroTier::Node*>(node)->peers();
	}
	catch (...) {
		return (ZT_PeerList*)0;
	}
}

enum ZT_ResultCode ZT_RustTier_queryPeer(ZT_Node* node, uint64_t address, ZT_Peer* output)
{
	if (! node || ! output || address > 0xffffffffffULL) {
		return ZT_RESULT_ERROR_BAD_PARAMETER;
	}
	try {
		return reinterpret_cast<ZeroTier::Node*>(node)->peer(address, output) ? ZT_RESULT_OK : ZT_RESULT_OK_IGNORED;
	}
	catch (const std::bad_alloc&) {
		return ZT_RESULT_FATAL_ERROR_OUT_OF_MEMORY;
	}
	catch (...) {
		return ZT_RESULT_FATAL_ERROR_INTERNAL;
	}
}

enum ZT_ResultCode ZT_RustTier_queryPeerIps(ZT_Node* node, const uint64_t* peers, size_t count, void* user, ZT_RustTier_PeerIpFunction visitor)
{
	if (! node || (count && ! peers) || ! visitor) {
		return ZT_RESULT_ERROR_BAD_PARAMETER;
	}
	try {
		reinterpret_cast<ZeroTier::Node*>(node)->visitPeerIps(peers, count, user, visitor);
		return ZT_RESULT_OK;
	}
	catch (const std::bad_alloc&) {
		return ZT_RESULT_FATAL_ERROR_OUT_OF_MEMORY;
	}
	catch (...) {
		return ZT_RESULT_FATAL_ERROR_INTERNAL;
	}
}

int ZT_RustTier_peerHasNetworkCredentials(ZT_Node* node, uint64_t peer, uint64_t network)
{
	if (! node || ! peer || peer > 0xffffffffffULL || ! network) {
		return 0;
	}
	try {
		return reinterpret_cast<ZeroTier::Node*>(node)->peerHasNetworkCredentials(peer, network) ? 1 : 0;
	}
	catch (...) {
		return 0;
	}
}

int ZT_RustTier_preparePeerSpeedTest(ZT_Node* node, void* thread, uint64_t peer, uint64_t network)
{
	if (! node || ! peer || peer > 0xffffffffffULL || ! network) {
		return 0;
	}
	try {
		return reinterpret_cast<ZeroTier::Node*>(node)->preparePeerSpeedTest(thread, peer, network) ? 1 : 0;
	}
	catch (...) {
		return 0;
	}
}

int ZT_RustTier_requestPeerNetworkCredentials(ZT_Node* node, void* thread, uint64_t peer, uint64_t network)
{
	if (! node || ! peer || peer > 0xffffffffffULL || ! network) {
		return 0;
	}
	try {
		return reinterpret_cast<ZeroTier::Node*>(node)->requestPeerNetworkCredentials(thread, peer, network) ? 1 : 0;
	}
	catch (...) {
		return 0;
	}
}

ZT_VirtualNetworkConfig* ZT_Node_networkConfig(ZT_Node* node, uint64_t nwid)
{
	try {
		return reinterpret_cast<ZeroTier::Node*>(node)->networkConfig(nwid);
	}
	catch (...) {
		return (ZT_VirtualNetworkConfig*)0;
	}
}

uint64_t ZT_RustTier_networkSnapshotRevision(ZT_Node* node, uint64_t nwid)
{
	if (! node) {
		return 0;
	}
	const auto network = reinterpret_cast<ZeroTier::Node*>(node)->network(nwid);
	return network ? network->snapshotRevision() : 0;
}

ZT_VirtualNetworkList* ZT_Node_networks(ZT_Node* node)
{
	try {
		return reinterpret_cast<ZeroTier::Node*>(node)->networks();
	}
	catch (...) {
		return (ZT_VirtualNetworkList*)0;
	}
}

void ZT_Node_freeQueryResult(ZT_Node* node, void* qr)
{
	try {
		reinterpret_cast<ZeroTier::Node*>(node)->freeQueryResult(qr);
	}
	catch (...) {
	}
}

int ZT_Node_addLocalInterfaceAddress(ZT_Node* node, const struct sockaddr_storage* addr)
{
	try {
		return reinterpret_cast<ZeroTier::Node*>(node)->addLocalInterfaceAddress(addr);
	}
	catch (...) {
		return 0;
	}
}

void ZT_Node_clearLocalInterfaceAddresses(ZT_Node* node)
{
	try {
		reinterpret_cast<ZeroTier::Node*>(node)->clearLocalInterfaceAddresses();
	}
	catch (...) {
	}
}

int ZT_Node_sendUserMessage(ZT_Node* node, void* tptr, uint64_t dest, uint64_t typeId, const void* data, unsigned int len)
{
	try {
		return reinterpret_cast<ZeroTier::Node*>(node)->sendUserMessage(tptr, dest, typeId, data, len);
	}
	catch (...) {
		return 0;
	}
}

void ZT_Node_setNetconfMaster(ZT_Node* node, void* networkControllerInstance)
{
	try {
		reinterpret_cast<ZeroTier::Node*>(node)->setNetconfMaster(networkControllerInstance);
	}
	catch (...) {
	}
}

enum ZT_ResultCode ZT_Node_setPhysicalPathConfiguration(ZT_Node* node, const struct sockaddr_storage* pathNetwork, const ZT_PhysicalPathConfiguration* pathConfig)
{
	try {
		return reinterpret_cast<ZeroTier::Node*>(node)->setPhysicalPathConfiguration(pathNetwork, pathConfig);
	}
	catch (...) {
		return ZT_RESULT_FATAL_ERROR_INTERNAL;
	}
}

void ZT_version(int* major, int* minor, int* revision)
{
	if (major) {
		*major = ZEROTIER_ONE_VERSION_MAJOR;
	}
	if (minor) {
		*minor = ZEROTIER_ONE_VERSION_MINOR;
	}
	if (revision) {
		*revision = ZEROTIER_ONE_VERSION_REVISION;
	}
}

void ZT_RustTier_setOwnedIpIngress(ZT_Node* node, ZT_RustTier_OwnedIpIngressFunction handler)
{
	if (node) {
		reinterpret_cast<ZeroTier::Node*>(node)->setOwnedIpIngress(handler);
	}
}

void* ZT_RustTier_retainOwnedIpIngress(const void* permit)
{
	if (! permit) {
		return nullptr;
	}
	return const_cast<ZeroTier::OwnedIpPermit*>(reinterpret_cast<const ZeroTier::OwnedIpPermit*>(permit))->retain();
}

int ZT_RustTier_acquireOwnedIpIngress(const void* permit)
{
	return (permit && reinterpret_cast<const ZeroTier::OwnedIpPermit*>(permit)->acquireIngress()) ? 1 : 0;
}

int ZT_RustTier_acquireOwnedIpFlow(const void* permit)
{
	return (permit && reinterpret_cast<const ZeroTier::OwnedIpPermit*>(permit)->acquireFlow()) ? 1 : 0;
}

void ZT_RustTier_releaseOwnedIpIngress(const void* permit)
{
	if (permit) {
		reinterpret_cast<const ZeroTier::OwnedIpPermit*>(permit)->release();
	}
}

void ZT_RustTier_dropOwnedIpIngress(void* permit)
{
	if (permit) {
		reinterpret_cast<ZeroTier::OwnedIpPermit*>(permit)->drop();
	}
}

int ZT_RustTier_ownedIpUsesManagedRoute(const void* permit)
{
	return (permit && reinterpret_cast<const ZeroTier::OwnedIpPermit*>(permit)->usesManagedRoute) ? 1 : 0;
}

int ZT_RustTier_sendServiceReply(ZT_Node* node, const void* authority, const uint8_t* data, uint32_t length)
{
	if (! node || ! authority || ! data) {
		return 0;
	}
	try {
		auto* self = reinterpret_cast<ZeroTier::Node*>(node);
		const auto* permit = reinterpret_cast<const ZeroTier::OwnedIpPermit*>(authority);
		if (! permit->gate || permit->gate->nodeAlive != self->aliveFlag() || ! permit->flowIsCurrent()) {
			return 0;
		}
		const ZeroTier::SharedPtr<ZeroTier::Network> network(self->network(permit->network));
		if (! network) {
			return 0;
		}
		return network->sendServiceReply(nullptr, *permit, data, length) ? 1 : 0;
	}
	catch (...) {
		return 0;
	}
}

}	// extern "C"

/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 *
 * (c) ZeroTier, Inc.
 * https://www.zerotier.com/
 */

#include "Peer.hpp"

#include "../version.h"
#include "Constants.hpp"
#include "Identity.hpp"
#include "InetAddress.hpp"
#include "Metrics.hpp"
#include "Network.hpp"
#include "Node.hpp"
#include "Packet.hpp"
#include "SelfAwareness.hpp"
#include "Switch.hpp"
#include "Trace.hpp"
#include "Utils.hpp"

#include <algorithm>

namespace ZeroTier {

static unsigned char s_freeRandomByteCounter = 0;

Peer::Peer(const RuntimeEnvironment* renv, const Identity& myIdentity, const Identity& peerIdentity)
	: RR(renv)
	, _lastReceive(0)
	, _lastNontrivialReceive(0)
	, _lastTriedMemorizedPath(0)
	, _lastDirectPathPushSent(0)
	, _lastDirectPathPushReceive(0)
	, _lastCredentialRequestSent(0)
	, _lastWhoisRequestReceived(0)
	, _lastCredentialsReceived(0)
	, _lastTrustEstablishedPacketReceived(0)
	, _lastSentFullHello(0)
	, _lastEchoCheck(0)
	, _freeRandomByte((unsigned char)((uintptr_t)this >> 4) ^ ++s_freeRandomByteCounter)
	, _vProto(0)
	, _vMajor(0)
	, _vMinor(0)
	, _vRevision(0)
	, _id(peerIdentity)
	, _directPathPushCutoffCount(0)
	, _echoRequestCutoffCount(0)
	, _localMultipathSupported(false)
	, _lastComputedAggregateMeanLatency(0)
#ifndef ZT_NO_PEER_METRICS
	, _peer_latency { Metrics::peer_latency.AddScoped({ { "node_id", OSUtils::nodeIDStr(peerIdentity.address().toInt()) } }, std::vector<uint64_t> { 1, 3, 6, 10, 30, 60, 100, 300, 600, 1000 }) }
	, _alive_path_count { Metrics::peer_path_count.AddScoped({ { "node_id", OSUtils::nodeIDStr(peerIdentity.address().toInt()) }, { "local_node_id", OSUtils::nodeIDStr(renv->identity.address().toInt()) }, { "status", "alive" } }) }
	, _dead_path_count { Metrics::peer_path_count.AddScoped({ { "node_id", OSUtils::nodeIDStr(peerIdentity.address().toInt()) }, { "local_node_id", OSUtils::nodeIDStr(renv->identity.address().toInt()) }, { "status", "dead" } }) }
	, _incoming_packet { Metrics::peer_packets.AddScoped({ { "direction", "rx" }, { "node_id", OSUtils::nodeIDStr(peerIdentity.address().toInt()) } }) }
	, _outgoing_packet { Metrics::peer_packets.AddScoped({ { "direction", "tx" }, { "node_id", OSUtils::nodeIDStr(peerIdentity.address().toInt()) } }) }
	, _packet_errors { Metrics::peer_packet_errors.AddScoped({ { "node_id", OSUtils::nodeIDStr(peerIdentity.address().toInt()) } }) }
#endif
{
	if (! myIdentity.agree(peerIdentity, _key)) {
		throw ZT_EXCEPTION_INVALID_ARGUMENT;
	}

	uint8_t ktmp[ZT_SYMMETRIC_KEY_SIZE];
	KBKDFHMACSHA384(_key, ZT_KBKDF_LABEL_AES_GMAC_SIV_K0, 0, 0, ktmp);
	_aesKeys[0].init(ktmp);
	KBKDFHMACSHA384(_key, ZT_KBKDF_LABEL_AES_GMAC_SIV_K1, 0, 0, ktmp);
	_aesKeys[1].init(ktmp);
	Utils::burn(ktmp, ZT_SYMMETRIC_KEY_SIZE);
}

void Peer::received(
	void* tPtr,
	const SharedPtr<Path>& path,
	const unsigned int hops,
	const uint64_t packetId,
	const unsigned int payloadLength,
	const Packet::Verb verb,
	const uint64_t inRePacketId,
	const Packet::Verb inReVerb,
	const bool trustEstablished,
	const uint64_t networkId,
	const int32_t flowId,
	bool verifiedHelloReply)
{
	const int64_t now = RR->node->now();

	_lastReceive = now;
	switch (verb) {
		case Packet::VERB_FRAME:
		case Packet::VERB_EXT_FRAME:
		case Packet::VERB_NETWORK_CONFIG_REQUEST:
		case Packet::VERB_NETWORK_CONFIG:
		case Packet::VERB_MULTICAST_FRAME:
			_lastNontrivialReceive = now;
			break;
		default:
			break;
	}
#ifndef ZT_NO_PEER_METRICS
	_incoming_packet++;
#endif
	const uint64_t echoReplyId = (hops == 0 && verb == Packet::VERB_OK && inReVerb == Packet::VERB_ECHO) ? inRePacketId : 0;
	recordIncomingPacket(path, packetId, payloadLength, verb, flowId, now, echoReplyId);

	if (trustEstablished) {
		_lastTrustEstablishedPacketReceived = now;
		path->trustedPacketReceived(now);
	}

	if (hops == 0) {
		// If this is a direct packet (no hops), update existing paths or learn new ones
		bool havePath = false;
		const bool preferredMoonPath = RR->topology->isPreferredMoonPath(_id.address(), *path);
		{
			Mutex::Lock _l(_paths_m);
			for (unsigned int i = 0; i < ZT_MAX_PEER_NETWORK_PATHS; ++i) {
				if (_paths[i].p) {
					if (_paths[i].p == path) {
						_paths[i].lr = now;
						_paths[i].received = now;
						if (verifiedHelloReply) {
							_paths[i].verifiedHelloReply = now;
						}
						havePath = true;
						break;
					}
					// If same address on same interface then don't learn unless existing path isn't alive or has been quiet for 5s (allows prompt NAT port rebind)
					if (_paths[i].p->address().ipsEqual(path->address()) && _paths[i].p->localSocket() == path->localSocket()) {
						if (_paths[i].p->alive(now) && (now - _paths[i].lr) < 5000 && ! _bond && ! preferredMoonPath && ! RR->topology->isPreferredMoonPath(_id.address(), *_paths[i].p)) {
							havePath = true;
							break;
						}
					}
				}
				else {
					break;
				}
			}
		}

		if ((! havePath) && RR->node->shouldUsePathForZeroTierTraffic(tPtr, _id.address(), path->localSocket(), path->address())) {
			if (verb == Packet::VERB_OK) {
				Mutex::Lock _l(_paths_m);
				unsigned int oldestPathIdx = ZT_MAX_PEER_NETWORK_PATHS;
				unsigned int oldestPathAge = 0;
				unsigned int replacePath = ZT_MAX_PEER_NETWORK_PATHS;

				for (unsigned int i = 0; i < ZT_MAX_PEER_NETWORK_PATHS; ++i) {
					if (_paths[i].p) {
						// Keep track of oldest path as a last resort option
						unsigned int currAge = _paths[i].p->age(now);
						if (currAge > oldestPathAge) {
							oldestPathAge = currAge;
							oldestPathIdx = i;
						}
						if (_paths[i].p->address().ipsEqual(path->address())) {
							if (_paths[i].p->localSocket() == path->localSocket()) {
								if (! _paths[i].p->alive(now) || (now - _paths[i].lr) >= 5000) {
									replacePath = i;
									break;
								}
							}
						}
					}
					else {
						replacePath = i;
						break;
					}
				}

				// If we didn't find a good candidate then resort to replacing oldest path
				replacePath = (replacePath == ZT_MAX_PEER_NETWORK_PATHS) ? oldestPathIdx : replacePath;
				if (replacePath != ZT_MAX_PEER_NETWORK_PATHS) {
					RR->t->peerLearnedNewPath(tPtr, networkId, *this, path, packetId);
					_paths[replacePath].lr = now;
					_paths[replacePath].received = now;
					_paths[replacePath].verifiedHelloReply = verifiedHelloReply ? now : 0;
					_paths[replacePath].p = path;
					_paths[replacePath].priority = 1;
					Mutex::Lock _l(_bond_m);
					if (_bond && ! path->isStream()) {
						_bond->nominatePathToBond(_paths[replacePath].p, now);
					}
				}
			}
			else {
				Mutex::Lock ltl(_lastTriedPath_m);

				bool triedTooRecently = false;
				for (std::list<std::pair<Path*, int64_t> >::iterator i(_lastTriedPath.begin()); i != _lastTriedPath.end();) {
					if ((now - i->second) > 1000) {
						_lastTriedPath.erase(i++);
					}
					else if (i->first == path.ptr()) {
						++i;
						triedTooRecently = true;
					}
					else {
						++i;
					}
				}

				if (! triedTooRecently) {
					_lastTriedPath.push_back(std::pair<Path*, int64_t>(path.ptr(), now));
					attemptToContactAt(tPtr, path->localSocket(), path->address(), now, true);
					path->sent(now);
					RR->t->peerConfirmingUnknownPath(tPtr, networkId, *this, path, packetId, verb);
				}
			}
		}
	}

	// If we have a trust relationship periodically push a message enumerating
	// all known external addresses for ourselves. If we already have a path this
	// is done less frequently.
	if (this->trustEstablished(now)) {
		const int64_t sinceLastPush = now - _lastDirectPathPushSent;
		bool lowBandwidth = RR->node->lowBandwidthModeEnabled();
		int timerScale = lowBandwidth ? 16 : 1;
		const int64_t interval = (hops == 0 && ! _nextDirectPathPushAddress) ? ZT_DIRECT_PATH_PUSH_INTERVAL_HAVEPATH * timerScale : ZT_DIRECT_PATH_PUSH_INTERVAL;
		// The peer gates consecutive pages until it has observed a quiet interval.
		if (sinceLastPush >= interval && sinceLastPush > ZT_PUSH_DIRECT_PATHS_CUTOFF_TIME) {
			_lastDirectPathPushSent = now;
			std::vector<InetAddress> pathsToPush(RR->node->directPaths());
			std::vector<InetAddress> ma = RR->sa->whoami();
			pathsToPush.insert(pathsToPush.end(), ma.begin(), ma.end());
			const auto budget = std::min(1200U, RR->topology->getOutboundPathMtu(path->address(), path->mtu()));
			auto address = pathsToPush.begin() + (_nextDirectPathPushAddress < pathsToPush.size() ? _nextDirectPathPushAddress : 0);
			for (unsigned int page = 1; page < ZT_PUSH_DIRECT_PATHS_CUTOFF_LIMIT && address != pathsToPush.end(); ++page) {
				Packet outp(_id.address(), RR->identity.address(), Packet::VERB_PUSH_DIRECT_PATHS);
				outp.addSize(sizeof(uint16_t));
				uint16_t count = 0;
				while (address != pathsToPush.end()) {
					const bool ipv4 = address->ss_family == AF_INET;
					if (! ipv4 && address->ss_family != AF_INET6) {
						++address;
						continue;
					}
					const unsigned int ipSize = ipv4 ? 4 : 16;
					if (outp.size() + 7 + ipSize > budget) {
						if (! count) {
							// This address cannot fit even in an empty page on this path.
							++address;
							continue;
						}
						break;
					}
					outp.append((uint8_t)0);	// flags
					outp.append((uint16_t)0);	// extensions
					outp.append((uint8_t)(ipv4 ? 4 : 6));
					outp.append((uint8_t)(ipSize + 2));
					outp.append(address->rawIpData(), ipSize);
					outp.append((uint16_t)address->port());
					++count;
					++address;
				}
				if (! count) {
					break;
				}
				outp.setAt(ZT_PACKET_IDX_PAYLOAD, count);
				outp.compress();
				outp.armor(_key, true, false, aesKeysIfSupported(), _id);
				Metrics::pkt_push_direct_paths_out++;	// attempt submitted to the path
				path->send(RR, tPtr, outp.data(), outp.size(), now);
			}
			_nextDirectPathPushAddress = address == pathsToPush.end() ? 0 : (size_t)(address - pathsToPush.begin());
		}
	}
}

SharedPtr<Path> Peer::getAppropriatePath(int64_t now, bool includeExpired, int32_t flowId, bool advance)
{
	Mutex::Lock _l(_paths_m);
	Mutex::Lock _lb(_bond_m);
	// Preferred Moon candidates are probed regularly. Use receipt of an
	// authenticated direct HELLO reply, rather than the physical socket's activity or
	// cached path timestamps, as the short failure detection window.
	constexpr int64_t moonPreferenceLifetime = 15000;
	static_assert(ZT_MAX_PEER_NETWORK_PATHS <= 64, "Moon path preference uses a bit per path");
	uint64_t stalePreferred = 0;
	if (RR->topology->hasMoonPreferences()) {
		for (unsigned int i = 0; i < ZT_MAX_PEER_NETWORK_PATHS && _paths[i].p; ++i) {
			const auto& entry = _paths[i];
			if (RR->topology->isPreferredMoonPath(_id.address(), *entry.p)) {
				if (entry.verifiedHelloReply > 0 && now - entry.verifiedHelloReply < moonPreferenceLifetime && (! _bond || entry.p->isStream() || _bond->allowsPath(entry.p))) {
					return entry.p;
				}
				stalePreferred |= UINT64_C(1) << i;
			}
		}
	}
	const auto isStalePreferred = [&](const SharedPtr<Path>& path) {
		for (unsigned int i = 0; i < ZT_MAX_PEER_NETWORK_PATHS && (stalePreferred >> i); ++i) {
			if ((stalePreferred & (UINT64_C(1) << i)) && _paths[i].p == path) {
				return true;
			}
		}
		return false;
	};
	if (_bond && _bond->isReady()) {
		const auto path = _bond->getAppropriatePath(now, flowId, advance);
		if (path && ! isStalePreferred(path)) {
			return path;
		}
	}
	unsigned int bestPath = ZT_MAX_PEER_NETWORK_PATHS;
	/**
	 * Send traffic across the highest quality path only. This algorithm will still
	 * use the old path quality metric from protocol version 9.
	 */
	long bestPathQuality = 2147483647;
	unsigned int bestStream = ZT_MAX_PEER_NETWORK_PATHS;
	long bestStreamQuality = 2147483647;
	for (unsigned int i = 0; i < ZT_MAX_PEER_NETWORK_PATHS; ++i) {
		if (_paths[i].p) {
			if (stalePreferred & (UINT64_C(1) << i)) {
				continue;
			}
			if (_paths[i].p->isStream()) {
				const long q = _paths[i].p->quality(now);
				if ((now - _paths[i].lr) < ZT_PEER_PATH_EXPIRATION && q <= bestStreamQuality) {
					bestStream = i;
					bestStreamQuality = q;
				}
				continue;
			}
			if (_bond && _bond->isReady() && ! stalePreferred) {
				continue;
			}
			if ((! _bond || _bond->allowsPath(_paths[i].p)) && (includeExpired || (now - _paths[i].lr) < ZT_PEER_PATH_EXPIRATION)) {
				const long q = _paths[i].p->quality(now) / _paths[i].priority;
				if (q <= bestPathQuality) {
					bestPathQuality = q;
					bestPath = i;
				}
			}
		}
		else {
			break;
		}
	}
	if (bestStream != ZT_MAX_PEER_NETWORK_PATHS && (bestPath == ZT_MAX_PEER_NETWORK_PATHS || (now - _paths[bestPath].lr) >= ZT_PEER_PATH_EXPIRATION)) {
		return _paths[bestStream].p;
	}
	if (bestPath != ZT_MAX_PEER_NETWORK_PATHS) {
		return _paths[bestPath].p;
	}
	return SharedPtr<Path>();
}

void Peer::introduce(void* const tPtr, const int64_t now, const SharedPtr<Peer>& other) const
{
	unsigned int myBestV4ByScope[ZT_INETADDRESS_MAX_SCOPE + 1];
	unsigned int myBestV6ByScope[ZT_INETADDRESS_MAX_SCOPE + 1];
	long myBestV4QualityByScope[ZT_INETADDRESS_MAX_SCOPE + 1];
	long myBestV6QualityByScope[ZT_INETADDRESS_MAX_SCOPE + 1];
	unsigned int theirBestV4ByScope[ZT_INETADDRESS_MAX_SCOPE + 1];
	unsigned int theirBestV6ByScope[ZT_INETADDRESS_MAX_SCOPE + 1];
	long theirBestV4QualityByScope[ZT_INETADDRESS_MAX_SCOPE + 1];
	long theirBestV6QualityByScope[ZT_INETADDRESS_MAX_SCOPE + 1];
	for (int i = 0; i <= ZT_INETADDRESS_MAX_SCOPE; ++i) {
		myBestV4ByScope[i] = ZT_MAX_PEER_NETWORK_PATHS;
		myBestV6ByScope[i] = ZT_MAX_PEER_NETWORK_PATHS;
		myBestV4QualityByScope[i] = 2147483647;
		myBestV6QualityByScope[i] = 2147483647;
		theirBestV4ByScope[i] = ZT_MAX_PEER_NETWORK_PATHS;
		theirBestV6ByScope[i] = ZT_MAX_PEER_NETWORK_PATHS;
		theirBestV4QualityByScope[i] = 2147483647;
		theirBestV6QualityByScope[i] = 2147483647;
	}

	Mutex::Lock _l1(_paths_m);

	for (unsigned int i = 0; i < ZT_MAX_PEER_NETWORK_PATHS; ++i) {
		if (_paths[i].p) {
			if (_paths[i].p->isStream()) {
				continue;
			}
			const long q = _paths[i].p->quality(now) / _paths[i].priority;
			const unsigned int s = (unsigned int)_paths[i].p->ipScope();
			switch (_paths[i].p->address().ss_family) {
				case AF_INET:
					if (q <= myBestV4QualityByScope[s]) {
						myBestV4QualityByScope[s] = q;
						myBestV4ByScope[s] = i;
					}
					break;
				case AF_INET6:
					if (q <= myBestV6QualityByScope[s]) {
						myBestV6QualityByScope[s] = q;
						myBestV6ByScope[s] = i;
					}
					break;
			}
		}
		else {
			break;
		}
	}

	Mutex::Lock _l2(other->_paths_m);

	for (unsigned int i = 0; i < ZT_MAX_PEER_NETWORK_PATHS; ++i) {
		if (other->_paths[i].p) {
			if (other->_paths[i].p->isStream()) {
				continue;
			}
			const long q = other->_paths[i].p->quality(now) / other->_paths[i].priority;
			const unsigned int s = (unsigned int)other->_paths[i].p->ipScope();
			switch (other->_paths[i].p->address().ss_family) {
				case AF_INET:
					if (q <= theirBestV4QualityByScope[s]) {
						theirBestV4QualityByScope[s] = q;
						theirBestV4ByScope[s] = i;
					}
					break;
				case AF_INET6:
					if (q <= theirBestV6QualityByScope[s]) {
						theirBestV6QualityByScope[s] = q;
						theirBestV6ByScope[s] = i;
					}
					break;
			}
		}
		else {
			break;
		}
	}

	unsigned int mine = ZT_MAX_PEER_NETWORK_PATHS;
	unsigned int theirs = ZT_MAX_PEER_NETWORK_PATHS;

	for (int s = ZT_INETADDRESS_MAX_SCOPE; s >= 0; --s) {
		if ((myBestV6ByScope[s] != ZT_MAX_PEER_NETWORK_PATHS) && (theirBestV6ByScope[s] != ZT_MAX_PEER_NETWORK_PATHS)) {
			mine = myBestV6ByScope[s];
			theirs = theirBestV6ByScope[s];
			break;
		}
		if ((myBestV4ByScope[s] != ZT_MAX_PEER_NETWORK_PATHS) && (theirBestV4ByScope[s] != ZT_MAX_PEER_NETWORK_PATHS)) {
			mine = myBestV4ByScope[s];
			theirs = theirBestV4ByScope[s];
			break;
		}
	}

	if (mine != ZT_MAX_PEER_NETWORK_PATHS) {
		unsigned int alt = (unsigned int)RR->node->prng() & 1;	 // randomize which hint we send first for black magickal NAT-t reasons
		const unsigned int completed = alt + 2;
		while (alt != completed) {
			if ((alt & 1) == 0) {
				Packet outp(_id.address(), RR->identity.address(), Packet::VERB_RENDEZVOUS);
				outp.append((uint8_t)0);
				other->_id.address().appendTo(outp);
				outp.append((uint16_t)other->_paths[theirs].p->address().port());
				if (other->_paths[theirs].p->address().ss_family == AF_INET6) {
					outp.append((uint8_t)16);
					outp.append(other->_paths[theirs].p->address().rawIpData(), 16);
				}
				else {
					outp.append((uint8_t)4);
					outp.append(other->_paths[theirs].p->address().rawIpData(), 4);
				}
				outp.armor(_key, true, false, aesKeysIfSupported(), _id);
				Metrics::pkt_rendezvous_out++;
				_paths[mine].p->send(RR, tPtr, outp.data(), outp.size(), now);
			}
			else {
				Packet outp(other->_id.address(), RR->identity.address(), Packet::VERB_RENDEZVOUS);
				outp.append((uint8_t)0);
				_id.address().appendTo(outp);
				outp.append((uint16_t)_paths[mine].p->address().port());
				if (_paths[mine].p->address().ss_family == AF_INET6) {
					outp.append((uint8_t)16);
					outp.append(_paths[mine].p->address().rawIpData(), 16);
				}
				else {
					outp.append((uint8_t)4);
					outp.append(_paths[mine].p->address().rawIpData(), 4);
				}
				outp.armor(other->_key, true, false, other->aesKeysIfSupported(), other->identity());
				Metrics::pkt_rendezvous_out++;
				other->_paths[theirs].p->send(RR, tPtr, outp.data(), outp.size(), now);
			}
			++alt;
		}
	}
}

size_t Peer::_helloMoonStart(int64_t socket, const InetAddress& endpoint, int64_t now, size_t count, size_t total)
{
	Mutex::Lock lock(_helloMoonLock);
	_helloMoonCursors.erase(std::remove_if(_helloMoonCursors.begin(), _helloMoonCursors.end(), [now](const HelloMoonCursor& cursor) { return (now - cursor.lastUse) > ZT_PEER_PATH_EXPIRATION; }), _helloMoonCursors.end());
	auto it = std::find_if(_helloMoonCursors.begin(), _helloMoonCursors.end(), [&](const HelloMoonCursor& cursor) { return cursor.socket == socket && cursor.endpoint == endpoint; });
	if (it == _helloMoonCursors.end()) {
		if (_helloMoonCursors.size() < 2 * ZT_MAX_PEER_NETWORK_PATHS) {
			_helloMoonCursors.push_back({ socket, endpoint, now, 0, count });
			return 0;
		}
		it = std::min_element(_helloMoonCursors.begin(), _helloMoonCursors.end(), [](const HelloMoonCursor& left, const HelloMoonCursor& right) { return left.lastUse < right.lastUse; });
		*it = { socket, endpoint, now, 0, 0 };
	}
	const size_t first = (it->sweepStart + it->covered) % total;
	it->lastUse = now;
	it->covered += count;
	// Rotate the start of successive complete sweeps as well. A path on which
	// every other packet is lost should not always advertise the same pages.
	if (it->covered >= total) {
		it->covered = 0;
		it->sweepStart = (it->sweepStart + 1) % total;
	}
	return first;
}

void Peer::sendHELLO(void* tPtr, const int64_t localSocket, const InetAddress& atAddress, int64_t now, uint64_t* probePacketId)
{
	if (atAddress && ! RR->node->hostAllowsPath(tPtr, _id.address(), localSocket, atAddress)) {
		return;
	}
	Packet outp(_id.address(), RR->identity.address(), Packet::VERB_HELLO);

	outp.append((unsigned char)ZT_PROTO_VERSION);
	outp.append((unsigned char)ZEROTIER_ONE_VERSION_MAJOR);
	outp.append((unsigned char)ZEROTIER_ONE_VERSION_MINOR);
	outp.append((uint16_t)ZEROTIER_ONE_VERSION_REVISION);
	outp.append(now);
	RR->identity.serialize(outp, false);
	atAddress.serialize(outp);

	outp.append((uint64_t)RR->topology->planetWorldId());
	outp.append((uint64_t)RR->topology->planetWorldTimestamp());

	const unsigned int startCryptedPortionAt = outp.size();

	const bool extendedArmor = atAddress && RR->node->encryptedHelloEnabled();
	const auto linkMtu = atAddress ? RR->topology->knownPathMtu(localSocket, atAddress) : 0;
	const size_t budget = atAddress ? std::min(outp.capacity(), RR->topology->getOutboundPathMtu(atAddress, linkMtu)) : outp.capacity();
	const size_t fixedSize = outp.size() + sizeof(uint16_t) + sizeof(uint32_t) + (extendedArmor ? ZT_ECC_EPHEMERAL_PUBLIC_KEY_LEN : 0);
	if (fixedSize > budget) {
		return;
	}
	const auto moons = RR->topology->moonAdvertisements();
	const size_t available = moons->size();
	const size_t entrySize = 2 * sizeof(uint8_t) + 2 * sizeof(uint64_t);
	const size_t count = std::min(available, (budget - fixedSize) / entrySize);
	const size_t first = (count && count < available) ? _helloMoonStart(localSocket, atAddress, now, count, available) : 0;
	outp.append((uint16_t)count);
	for (size_t i = 0; i < count; ++i) {
		const auto& moon = (*moons)[(first + i) % available];
		outp.append((uint8_t)World::TYPE_MOON);
		outp.append(moon.id);
		outp.append(moon.timestamp);
	}
	// Stock peers ignore the trailer and receive only the wire-compatible World.
	if (count) {
		outp.append(static_cast<uint32_t>(ZT_RUSTTIER_MOON_ATTACHMENT_MAGIC));
		for (size_t i = 0; i < count; ++i) {
			outp.append(static_cast<uint8_t>((*moons)[(first + i) % available].hasEndpointAttachment));
		}
	}

	outp.cryptField(_key, startCryptedPortionAt, outp.size() - startCryptedPortionAt);

	Metrics::pkt_hello_out++;

	if (atAddress) {
		outp.armor(_key, false, extendedArmor, nullptr, _id);
		if (probePacketId && localSocket >= 0 && localSocket < ZT_RUSTTIER_FIRST_STREAM_SOCKET) {
			if (RR->node->putDirectPacket(tPtr, localSocket, atAddress, outp.data(), outp.size())) {
				*probePacketId = outp.packetId();
			}
		}
		else {
			const bool useSocket = localSocket >= ZT_RUSTTIER_FIRST_STREAM_SOCKET || linkMtu || RR->node->lowBandwidthModeEnabled();
			if (! probePacketId) {
				RR->node->expectReplyTo(outp.packetId());
			}
			if (RR->node->putPacket(tPtr, useSocket ? localSocket : -1, atAddress, outp.data(), outp.size()) && probePacketId) {
				*probePacketId = outp.packetId();
			}
		}
	}
	else {
		RR->node->expectReplyTo(outp.packetId());
		RR->sw->send(tPtr, outp, true, 0, ZT_QOS_NO_FLOW);
	}
}

void Peer::attemptToContactAt(void* tPtr, const int64_t localSocket, const InetAddress& atAddress, int64_t now, bool sendFullHello)
{
	if ((! sendFullHello) && (_vProto >= 5) && (! ((_vMajor == 1) && (_vMinor == 1) && (_vRevision == 0)))) {
		if (! RR->node->hostAllowsPath(tPtr, _id.address(), localSocket, atAddress)) {
			return;
		}
		Packet outp(_id.address(), RR->identity.address(), Packet::VERB_ECHO);
		outp.armor(_key, true, false, aesKeysIfSupported(), _id);
		Metrics::pkt_echo_out++;
		RR->node->expectReplyTo(outp.packetId());
		RR->node->putPacket(tPtr, localSocket, atAddress, outp.data(), outp.size());
	}
	else {
		sendHELLO(tPtr, localSocket, atAddress, now);
	}
}

void Peer::tryMemorizedPath(void* tPtr, int64_t now)
{
	if ((now - _lastTriedMemorizedPath) >= ZT_TRY_MEMORIZED_PATH_INTERVAL) {
		_lastTriedMemorizedPath = now;
		InetAddress mp;
		if (RR->node->externalPathLookup(tPtr, _id.address(), -1, mp) && RR->node->shouldUsePathForZeroTierTraffic(tPtr, _id.address(), -1, mp)) {
			attemptToContactAt(tPtr, -1, mp, now, true);
		}
	}
}

void Peer::clearBond()
{
	{
		Mutex::Lock _l(_bond_m);
		_bond = SharedPtr<Bond>();
		_localMultipathSupported = false;
	}
	RR->bc->destroyBond(_id.address().toInt());
}

void Peer::refreshBonding(int64_t now)
{
	Mutex::Lock lock(_paths_m);
	performMultipathStateCheck(nullptr, now);
}

void Peer::performMultipathStateCheck(void* tPtr, int64_t now)
{
	Mutex::Lock _l(_bond_m);
	/**
	 * Check for conditions required for multipath bonding and create a bond
	 * if allowed.
	 */
	int numAlivePaths = 0;
	bool atLeastOneNonExpired = false;
	for (unsigned int i = 0; i < ZT_MAX_PEER_NETWORK_PATHS; ++i) {
		if (_paths[i].p) {
			if (_paths[i].p->isStream()) {
				continue;
			}
			if (_paths[i].p->alive(now)) {
				numAlivePaths++;
			}
			if ((now - _paths[i].lr) < ZT_PEER_PATH_EXPIRATION) {
				atLeastOneNonExpired = true;
			}
		}
	}
	if (_bond) {
		if (numAlivePaths == 0 && ! atLeastOneNonExpired) {
			_bond = SharedPtr<Bond>();
			RR->bc->destroyBond(_id.address().toInt());
		}
		return;
	}
	_localMultipathSupported = ((numAlivePaths >= 1) && (RR->bc->inUse()) && (ZT_PROTO_VERSION > 9));
	if (_localMultipathSupported && ! _bond) {
		if (RR->bc) {
			_bond = RR->bc->createBond(RR, this);
			/**
			 * Allow new bond to retroactively learn all paths known to this peer
			 */
			if (_bond) {
				for (unsigned int i = 0; i < ZT_MAX_PEER_NETWORK_PATHS; ++i) {
					if (_paths[i].p && ! _paths[i].p->isStream()) {
						_bond->nominatePathToBond(_paths[i].p, now);
					}
				}
			}
		}
	}
}

unsigned int Peer::doPingAndKeepalive(void* tPtr, int64_t now)
{
	unsigned int sent = 0;
	{
		Mutex::Lock _l(_paths_m);

		performMultipathStateCheck(tPtr, now);

		const bool sendFullHello = ((now - _lastSentFullHello) >= ZT_PEER_PING_PERIOD);
		if (sendFullHello) {
			_lastSentFullHello = now;
		}

		// Right now we only keep pinging links that have the maximum priority. The
		// priority is used to track cluster redirections, meaning that when a cluster
		// redirects us its redirect target links override all other links and we
		// let those old links expire.
		long maxPriority = 0;
		for (unsigned int i = 0; i < ZT_MAX_PEER_NETWORK_PATHS; ++i) {
			if (_paths[i].p) {
				maxPriority = std::max(_paths[i].priority, maxPriority);
			}
			else {
				break;
			}
		}

		for (unsigned int i = 0; i < ZT_MAX_PEER_NETWORK_PATHS; ++i) {
			if (_paths[i].p) {
				// Clean expired and reduced priority paths
				if (((now - _paths[i].lr) < ZT_PEER_PATH_EXPIRATION) && (_paths[i].priority == maxPriority)) {
					if ((sendFullHello) || (_paths[i].p->needsHeartbeat(now))) {
						attemptToContactAt(tPtr, _paths[i].p->localSocket(), _paths[i].p->address(), now, sendFullHello);
						_paths[i].p->sent(now);
						_paths[i].p->heartbeatSent(now);
						if (! _paths[i].p->isStream()) {
							sent |= (_paths[i].p->address().ss_family == AF_INET) ? 0x1 : 0x2;
						}
					}
				}
				else {
					_paths[i] = _PeerPath();
				}
			}
		}
		unsigned int writeIdx = 0;
		for (unsigned int readIdx = 0; readIdx < ZT_MAX_PEER_NETWORK_PATHS; ++readIdx) {
			if (_paths[readIdx].p) {
				if (writeIdx != readIdx) {
					_paths[writeIdx] = _paths[readIdx];
					_paths[readIdx] = _PeerPath();
				}
				++writeIdx;
			}
		}
#ifndef ZT_NO_PEER_METRICS
		uint16_t alive_path_count_tmp = 0, dead_path_count_tmp = 0;
		for (unsigned int i = 0; i < ZT_MAX_PEER_NETWORK_PATHS; ++i) {
			if (_paths[i].p) {
				if (_paths[i].p->alive(now)) {
					alive_path_count_tmp++;
				}
				else {
					dead_path_count_tmp++;
				}
			}
		}
		_alive_path_count = alive_path_count_tmp;
		_dead_path_count = dead_path_count_tmp;
#endif
	}
#ifndef ZT_NO_PEER_METRICS
	_peer_latency->Observe(latency(now));
#endif
	return sent;
}

void Peer::clusterRedirect(void* tPtr, const SharedPtr<Path>& originatingPath, const InetAddress& remoteAddress, const int64_t now)
{
	SharedPtr<Path> np(RR->topology->getPath(originatingPath->localSocket(), remoteAddress));
	RR->t->peerRedirected(tPtr, 0, *this, np);

	attemptToContactAt(tPtr, originatingPath->localSocket(), remoteAddress, now, true);

	{
		Mutex::Lock _l(_paths_m);

		// New priority is higher than the priority of the originating path (if known)
		long newPriority = 1;
		int64_t lastReceive = 0;
		for (unsigned int i = 0; i < ZT_MAX_PEER_NETWORK_PATHS; ++i) {
			if (_paths[i].p) {
				if (_paths[i].p == originatingPath) {
					newPriority = _paths[i].priority;
				}
				if (_paths[i].p == np) {
					lastReceive = _paths[i].received;
				}
			}
			else {
				break;
			}
		}
		newPriority += 2;

		// Erase any paths with lower priority than this one or that are duplicate
		// IPs and add this path.
		unsigned int j = 0;
		for (unsigned int i = 0; i < ZT_MAX_PEER_NETWORK_PATHS; ++i) {
			if (_paths[i].p) {
				if ((_paths[i].priority >= newPriority) && (! _paths[i].p->address().ipsEqual2(remoteAddress))) {
					if (i != j) {
						_paths[j] = _paths[i];
					}
					++j;
				}
			}
		}
		if (j < ZT_MAX_PEER_NETWORK_PATHS) {
			_paths[j].lr = now;
			_paths[j].received = lastReceive;
			_paths[j].verifiedHelloReply = 0;
			_paths[j].p = np;
			_paths[j].priority = newPriority;
			++j;
			while (j < ZT_MAX_PEER_NETWORK_PATHS) {
				_paths[j].lr = 0;
				_paths[j].received = 0;
				_paths[j].verifiedHelloReply = 0;
				_paths[j].p.zero();
				_paths[j].priority = 1;
				++j;
			}
		}
	}
}

void Peer::resetWithinScope(void* tPtr, InetAddress::IpScope scope, int inetAddressFamily, int64_t now)
{
	Mutex::Lock _l(_paths_m);
	for (unsigned int i = 0; i < ZT_MAX_PEER_NETWORK_PATHS; ++i) {
		if (_paths[i].p) {
			if ((_paths[i].p->address().ss_family == inetAddressFamily) && (_paths[i].p->ipScope() == scope)) {
				attemptToContactAt(tPtr, _paths[i].p->localSocket(), _paths[i].p->address(), now, false);
				_paths[i].p->sent(now);
				_paths[i].lr = 0;	// path will not be used unless it speaks again
			}
		}
		else {
			break;
		}
	}
}

void Peer::refreshWirePaths(const int64_t* sockets, size_t count, bool hasIpv4, bool hasIpv6, int64_t now)
{
	InetAddress probe[ZT_MAX_PEER_NETWORK_PATHS];
	unsigned int probeCount = 0;
	{
		Mutex::Lock lock(_paths_m);
		unsigned int kept = 0;
		unsigned int i = 0;
		for (; i < ZT_MAX_PEER_NETWORK_PATHS && _paths[i].p; ++i) {
			const auto& path = _paths[i].p;
			const bool closed = count && std::find(sockets, sockets + count, path->localSocket()) != sockets + count;
			if (! closed && RR->node->hostAllowsPath(nullptr, _id.address(), path->localSocket(), path->address())) {
				if (kept != i) {
					_paths[kept] = _paths[i];
				}
				++kept;
			}
			else if (! path->isStream() && std::find(_retiredSocketEndpoints.begin(), _retiredSocketEndpoints.end(), path->address()) == _retiredSocketEndpoints.end()) {
				if (_retiredSocketEndpoints.size() == ZT_MAX_PEER_NETWORK_PATHS) {
					_retiredSocketEndpoints.erase(_retiredSocketEndpoints.begin());
				}
				_retiredSocketEndpoints.push_back(path->address());
			}
		}
		while (kept < i) {
			_paths[kept++] = _PeerPath();
		}
		auto retained = _retiredSocketEndpoints.begin();
		for (const auto& endpoint : _retiredSocketEndpoints) {
			const bool available = (endpoint.isV4() && hasIpv4) || (endpoint.isV6() && hasIpv6);
			if (available && RR->node->hostAllowsPath(nullptr, _id.address(), -1, endpoint)) {
				probe[probeCount++] = endpoint;
			}
			else {
				*retained++ = endpoint;
			}
		}
		_retiredSocketEndpoints.erase(retained, _retiredSocketEndpoints.end());
	}
	{
		Mutex::Lock lock(_bond_m);
		if (_bond) {
			_bond->removeUnavailablePaths(sockets, count, now);
		}
	}
	for (unsigned int i = 0; i < probeCount; ++i) {
		attemptToContactAt(nullptr, -1, probe[i], now, true);
	}
}

void Peer::recordOutgoingPacket(const SharedPtr<Path>& path, const uint64_t packetId, uint16_t payloadLength, const Packet::Verb verb, const int32_t flowId, int64_t now)
{
#ifndef ZT_NO_PEER_METRICS
	_outgoing_packet++;
#endif
	if (_localMultipathSupported && _bond) {
		_bond->recordOutgoingPacket(path, packetId, payloadLength, verb, flowId, now);
	}
}

void Peer::recordIncomingInvalidPacket(const SharedPtr<Path>& path, bool authenticated)
{
#ifndef ZT_NO_PEER_METRICS
	_packet_errors++;
#endif
	// Steering may only use errors attributable to the peer.
	if (authenticated && _localMultipathSupported && _bond) {
		_bond->recordIncomingInvalidPacket(path);
	}
}

void Peer::recordIncomingPacket(const SharedPtr<Path>& path, const uint64_t packetId, uint16_t payloadLength, const Packet::Verb verb, const int32_t flowId, int64_t now, uint64_t echoReplyId)
{
	if (_localMultipathSupported && _bond) {
		_bond->recordIncomingPacket(path, packetId, payloadLength, verb, flowId, now, echoReplyId);
	}
}

}	// namespace ZeroTier

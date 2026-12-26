/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 *
 * (c) ZeroTier, Inc.
 * https://www.zerotier.com/
 */

#include "Switch.hpp"

#include "../include/ZeroTierOne.h"
#include "Constants.hpp"
#include "InetAddress.hpp"
#include "Metrics.hpp"
#include "Node.hpp"
#include "Packet.hpp"
#include "Peer.hpp"
#include "RuntimeEnvironment.hpp"
#include "SelfAwareness.hpp"
#include "Topology.hpp"
#include "Trace.hpp"

#include <algorithm>
#include <stdio.h>
#include <stdlib.h>

namespace ZeroTier {

Switch::Switch(const RuntimeEnvironment* renv) : RR(renv), _lastBeaconResponse(0), _lastCheckedQueues(0), _lastUniteAttempt(8)
{
}

Switch::~Switch()
{
	Mutex::Lock _l(_aqm_m);
	for (auto& entry : _netQueueControlBlock) {
		delete entry.second;
	}
	_netQueueControlBlock.clear();
}

// Returns true if packet appears valid; pos and proto will be set
static bool _ipv6GetPayload(const uint8_t* frameData, unsigned int frameLen, unsigned int& pos, unsigned int& proto)
{
	if (frameLen < 40) {
		return false;
	}
	pos = 40;
	proto = frameData[6];
	while (pos <= frameLen) {
		switch (proto) {
			case 0:		// hop-by-hop options
			case 43:	// routing
			case 60:	// destination options
			case 135:	// mobility options
				if ((pos + 8) > frameLen) {
					return false;	// invalid!
				}
				proto = frameData[pos];
				pos += ((unsigned int)frameData[pos + 1] * 8) + 8;
				break;

			// case 44: // fragment -- we currently can't parse these and they are deprecated in IPv6 anyway
			// case 50:
			// case 51: // IPSec ESP and AH -- we have to stop here since this is encrypted stuff
			default:
				return true;
		}
	}
	return false;	// overflow == invalid
}

int32_t Switch::flowIdForFrame(unsigned int etherType, const uint8_t* data, unsigned int size)
{
	unsigned int offset = 0;
	unsigned int protocol = 0;
	if (etherType == ZT_ETHERTYPE_IPV4) {
		if (size < 20 || (data[0] >> 4) != 4) {
			return ZT_QOS_NO_FLOW;
		}
		offset = 4 * (data[0] & 0x0f);
		if (offset < 20 || offset > size) {
			return ZT_QOS_NO_FLOW;
		}
		protocol = data[9];
		// MF or a nonzero offset identifies every piece of a fragmented
		// datagram. The protocol, addresses and identification are common
		// to all its pieces, including ones without the original ports.
		if ((data[6] & 0x3f) || data[7]) {
			uint32_t hash = 2166136261U;
			const auto add = [&](unsigned int byte) { hash = (hash ^ byte) * 16777619U; };
			add(protocol);
			add(data[4]);
			add(data[5]);
			for (unsigned int i = 12; i < 20; ++i) {
				add(data[i]);
			}
			return static_cast<int32_t>(hash & 0x7fffffffU);
		}
	}
	else if (etherType != ZT_ETHERTYPE_IPV6 || ! _ipv6GetPayload(data, size, offset, protocol)) {
		return ZT_QOS_NO_FLOW;
	}

	switch (protocol) {
		case 0x06:	 // TCP
		case 0x11:	 // UDP
		case 0x84:	 // SCTP
		case 0x88:	 // UDP-Lite
			if (size - offset > 4) {
				const unsigned int source = (data[offset] << 8) | data[offset + 1];
				const unsigned int destination = (data[offset + 2] << 8) | data[offset + 3];
				return source ^ destination ^ protocol;
			}
			break;
	}
	return ZT_QOS_NO_FLOW;
}

void Switch::onRemotePacket(void* tPtr, const int64_t localSocket, const InetAddress& fromAddr, const void* data, unsigned int len)
{
	int32_t flowId = ZT_QOS_NO_FLOW;
	try {
		const int64_t now = RR->node->now();

		const SharedPtr<Path> path(RR->topology->getPath(localSocket, fromAddr));
		path->received(now);

		if (len > ZT_PROTO_MIN_FRAGMENT_LENGTH) {
			if (reinterpret_cast<const uint8_t*>(data)[ZT_PACKET_FRAGMENT_IDX_FRAGMENT_INDICATOR] == ZT_PACKET_FRAGMENT_INDICATOR) {
				// Handle fragment ----------------------------------------------------

				Packet::Fragment fragment(data, len);
				const Address destination(fragment.destination());

				if (destination != RR->identity.address()) {
					// RELAY: fragment is for a different node, so maybe send it there if we should relay.
					if ((! RR->topology->amUpstream()) && (! path->trustEstablished(now))) {
						return;
					}

					if (fragment.hops() < ZT_RELAY_MAX_HOPS) {
						fragment.incrementHops();

						// Note: we don't bother initiating NAT-t for fragments, since heads will set that off.
						// It wouldn't hurt anything, just redundant and unnecessary.
						SharedPtr<Peer> relayTo = RR->topology->getPeer(tPtr, destination);
						if ((! relayTo) || (! relayTo->sendDirect(tPtr, fragment.data(), fragment.size(), now, false))) {
							// Don't know peer or no direct path -- so relay via someone upstream
							relayTo = RR->topology->getUpstreamPeer(0);
							if (relayTo) {
								relayTo->sendDirect(tPtr, fragment.data(), fragment.size(), now, true);
							}
						}
					}
				}
				else {
					// RECEIVE: fragment appears to be ours (this is validated in cryptographic auth after assembly)

					const uint64_t fragmentPacketId = fragment.packetId();
					const unsigned int fragmentNumber = fragment.fragmentNumber();
					const unsigned int totalFragments = fragment.totalFragments();

					if ((totalFragments <= ZT_MAX_PACKET_FRAGMENTS) && (fragmentNumber < ZT_MAX_PACKET_FRAGMENTS) && (fragmentNumber > 0) && (totalFragments > 1) && (fragmentNumber < totalFragments)) {
						// Fragment appears basically sane. Its fragment number must be
						// 1 or more, since a Packet with fragmented bit set is fragment 0.
						// Total fragments must be more than 1, otherwise why are we
						// seeing a Packet::Fragment?

						RXQueueEntry* const rq = _findRXQueueEntry(fragmentPacketId);
						Mutex::Lock rql(rq->lock);
						if ((! rq->timestamp) || (rq->packetId != fragmentPacketId)) {
							// No packet found, so we received a fragment without its head.

							rq->flowId = flowId;
							rq->timestamp = now;
							rq->packetId = fragmentPacketId;
							rq->frags[fragmentNumber - 1] = fragment;
							rq->totalFragments = totalFragments;	   // total fragment count is known
							rq->haveFragments = 1 << fragmentNumber;   // we have only this fragment
							rq->complete = false;
						}
						else if (! (rq->haveFragments & (1 << fragmentNumber))) {
							// We have other fragments and maybe the head, so add this one and check

							rq->frags[fragmentNumber - 1] = fragment;
							rq->totalFragments = totalFragments;

							if (Utils::countBits(rq->haveFragments |= (1 << fragmentNumber)) == totalFragments) {
								// We have all fragments -- assemble and process full Packet
								unsigned int totalLen = rq->frag0.size();
								bool fits = true;
								for (unsigned int f = 1; f < totalFragments; ++f) {
									const unsigned int partLen = rq->frags[f - 1].payloadLength();
									if (partLen > rq->frag0.capacity() || totalLen > rq->frag0.capacity() - partLen) {
										fits = false;
										break;
									}
									totalLen += partLen;
								}
								if (! fits) {
									rq->timestamp = 0;
								}
								else {
									for (unsigned int f = 1; f < totalFragments; ++f) {
										rq->frag0.append(rq->frags[f - 1].payload(), rq->frags[f - 1].payloadLength());
									}

									if (rq->frag0.tryDecode(RR, tPtr, flowId)) {
										rq->timestamp = 0;	 // packet decoded, free entry
									}
									else {
										rq->complete = true;   // set complete flag but leave entry since it probably needs WHOIS or something
									}
								}
							}
						}	// else this is a duplicate fragment, ignore
					}
				}

				// --------------------------------------------------------------------
			}
			else if (len >= ZT_PROTO_MIN_PACKET_LENGTH) {	// min length check is important!
				// Handle packet head -------------------------------------------------

				const Address destination(reinterpret_cast<const uint8_t*>(data) + 8, ZT_ADDRESS_LENGTH);
				const Address source(reinterpret_cast<const uint8_t*>(data) + 13, ZT_ADDRESS_LENGTH);

				if (source == RR->identity.address()) {
					return;
				}

				if (destination != RR->identity.address()) {
					// RELAY: packet head is for a different node, so maybe send it there if we should relay.

					if ((! RR->topology->amUpstream()) && (! path->trustEstablished(now)) && (source != RR->identity.address())) {
						return;
					}

					Packet packet(data, len);

					if (packet.hops() < ZT_RELAY_MAX_HOPS) {
						packet.incrementHops();
						SharedPtr<Peer> relayTo = RR->topology->getPeer(tPtr, destination);
						if ((relayTo) && (relayTo->sendDirect(tPtr, packet.data(), packet.size(), now, false))) {
							if ((source != RR->identity.address()) && (_shouldUnite(now, source, destination))) {
								const SharedPtr<Peer> sourcePeer(RR->topology->getPeer(tPtr, source));
								if (sourcePeer) {
									relayTo->introduce(tPtr, now, sourcePeer);
								}
							}
						}
						else {
							relayTo = RR->topology->getUpstreamPeer(0);
							if ((relayTo) && (relayTo->address() != source)) {
								if (relayTo->sendDirect(tPtr, packet.data(), packet.size(), now, true)) {
									const SharedPtr<Peer> sourcePeer(RR->topology->getPeer(tPtr, source));
									if (sourcePeer) {
										relayTo->introduce(tPtr, now, sourcePeer);
									}
								}
							}
						}
					}
				}
				else if ((reinterpret_cast<const uint8_t*>(data)[ZT_PACKET_IDX_FLAGS] & ZT_PROTO_FLAG_FRAGMENTED) != 0) {
					// RECEIVE: packet head appears to be ours (this is validated in cryptographic auth after assembly)

					const uint64_t packetId =
						((((uint64_t)reinterpret_cast<const uint8_t*>(data)[0]) << 56) | (((uint64_t)reinterpret_cast<const uint8_t*>(data)[1]) << 48) | (((uint64_t)reinterpret_cast<const uint8_t*>(data)[2]) << 40)
						 | (((uint64_t)reinterpret_cast<const uint8_t*>(data)[3]) << 32) | (((uint64_t)reinterpret_cast<const uint8_t*>(data)[4]) << 24) | (((uint64_t)reinterpret_cast<const uint8_t*>(data)[5]) << 16)
						 | (((uint64_t)reinterpret_cast<const uint8_t*>(data)[6]) << 8) | ((uint64_t)reinterpret_cast<const uint8_t*>(data)[7]));

					RXQueueEntry* const rq = _findRXQueueEntry(packetId);
					Mutex::Lock rql(rq->lock);
					if ((! rq->timestamp) || (rq->packetId != packetId)) {
						// If we have no other fragments yet, create an entry and save the head

						rq->flowId = flowId;
						rq->timestamp = now;
						rq->packetId = packetId;
						rq->frag0.init(data, len, path, now);
						rq->totalFragments = 0;
						rq->haveFragments = 1;
						rq->complete = false;
					}
					else if (! (rq->haveFragments & 1)) {
						// If we have other fragments but no head, see if we are complete with the head

						if ((rq->totalFragments > 1) && (Utils::countBits(rq->haveFragments |= 1) == rq->totalFragments)) {
							// We have all fragments -- assemble and process full Packet

							rq->frag0.init(data, len, path, now);
							unsigned int totalLen = rq->frag0.size();
							bool fits = true;
							for (unsigned int f = 1; f < rq->totalFragments; ++f) {
								const unsigned int partLen = rq->frags[f - 1].payloadLength();
								if (partLen > rq->frag0.capacity() || totalLen > rq->frag0.capacity() - partLen) {
									fits = false;
									break;
								}
								totalLen += partLen;
							}
							if (! fits) {
								rq->timestamp = 0;
							}
							else {
								for (unsigned int f = 1; f < rq->totalFragments; ++f) {
									rq->frag0.append(rq->frags[f - 1].payload(), rq->frags[f - 1].payloadLength());
								}

								if (rq->frag0.tryDecode(RR, tPtr, flowId)) {
									rq->timestamp = 0;	 // packet decoded, free entry
								}
								else {
									rq->complete = true;   // set complete flag but leave entry since it probably needs WHOIS or something
								}
							}
						}
						else {
							// Still waiting on more fragments, but keep the head
							rq->frag0.init(data, len, path, now);
						}
					}	// else this is a duplicate head, ignore
				}
				else {
					// RECEIVE: unfragmented packet appears to be ours (this is validated in cryptographic auth after assembly)

					IncomingPacket packet(data, len, path, now);
					if (! packet.tryDecode(RR, tPtr, flowId)) {
						RXQueueEntry* const rq = _nextRXQueueEntry();
						Mutex::Lock rql(rq->lock);
						rq->flowId = flowId;
						rq->timestamp = now;
						rq->packetId = packet.packetId();
						rq->frag0 = packet;
						rq->totalFragments = 1;
						rq->haveFragments = 1;
						rq->complete = true;
					}
				}

				// --------------------------------------------------------------------
			}
		}
	}
	catch (...) {
	}	// sanity check, should be caught elsewhere
}

void Switch::onLocalEthernet(
	void* tPtr,
	const SharedPtr<Network>& network,
	const MAC& from,
	const MAC& to,
	unsigned int etherType,
	unsigned int vlanId,
	const void* data,
	unsigned int len,
	const FrameAuthorization& authorization,
	LocalFrameReply& reply)
{
	if (! authorization.valid()) {
		return;
	}

	const auto config = network->config();

	// Check if this packet is from someone other than the tap -- i.e. bridged in
	bool fromBridged;
	if ((fromBridged = (from != network->mac()))) {
		if (! config->permitsBridging(RR->identity.address())) {
			RR->t->outgoingNetworkFrameDropped(tPtr, network, from, to, etherType, vlanId, len, "not a bridge");
			return;
		}
	}

	uint8_t qosBucket = ZT_AQM_DEFAULT_BUCKET;

	const int32_t flowId = flowIdForFrame(etherType, static_cast<const uint8_t*>(data), len);

	if (to.isMulticast()) {
		MulticastGroup multicastGroup(to, 0);

		if (to.isBroadcast()) {
			if ((etherType == ZT_ETHERTYPE_ARP) && (len >= 28)
				&& ((((const uint8_t*)data)[2] == 0x08) && (((const uint8_t*)data)[3] == 0x00) && (((const uint8_t*)data)[4] == 6) && (((const uint8_t*)data)[5] == 4) && (((const uint8_t*)data)[7] == 0x01))) {
				/* IPv4 ARP is one of the few special cases that we impose upon what is
				 * otherwise a straightforward Ethernet switch emulation. Vanilla ARP
				 * is dumb old broadcast and simply doesn't scale. ZeroTier multicast
				 * groups have an additional field called ADI (additional distinguishing
				 * information) which was added specifically for ARP though it could
				 * be used for other things too. We then take ARP broadcasts and turn
				 * them into multicasts by stuffing the IP address being queried into
				 * the 32-bit ADI field. In practice this uses our multicast pub/sub
				 * system to implement a kind of extended/distributed ARP table. */
				multicastGroup = MulticastGroup::deriveMulticastGroupForAddressResolution(InetAddress(((const unsigned char*)data) + 24, 4, 0));
			}
			else if (! config->enableBroadcast()) {
				// Don't transmit broadcasts if this network doesn't want them
				RR->t->outgoingNetworkFrameDropped(tPtr, network, from, to, etherType, vlanId, len, "broadcast disabled");
				return;
			}
		}
		else if ((etherType == ZT_ETHERTYPE_IPV6) && (len >= (40 + 8 + 16))) {
			// IPv6 NDP emulation for certain very special patterns of private IPv6 addresses -- if enabled
			if ((config->ndpEmulation()) && (reinterpret_cast<const uint8_t*>(data)[6] == 0x3a) && (reinterpret_cast<const uint8_t*>(data)[40] == 0x87)) {	 // ICMPv6 neighbor solicitation
				Address v6EmbeddedAddress;
				const uint8_t* const pkt6 = reinterpret_cast<const uint8_t*>(data) + 40 + 8;
				const uint8_t* my6 = (const uint8_t*)0;

				// ZT-RFC4193 address: fdNN:NNNN:NNNN:NNNN:NN99:93DD:DDDD:DDDD / 88 (one /128 per actual host)

				// ZT-6PLANE address:  fcXX:XXXX:XXDD:DDDD:DDDD:####:####:#### / 40 (one /80 per actual host)
				// (XX - lower 32 bits of network ID XORed with higher 32 bits)

				// For these to work, we must have a ZT-managed address assigned in one of the
				// above formats, and the query must match its prefix.
				for (unsigned int sipk = 0; sipk < config->staticIpCount; ++sipk) {
					const InetAddress* const sip = &(config->staticIps[sipk]);
					if (sip->ss_family == AF_INET6) {
						my6 = reinterpret_cast<const uint8_t*>(reinterpret_cast<const struct sockaddr_in6*>(&(*sip))->sin6_addr.s6_addr);
						const unsigned int sipNetmaskBits = Utils::ntoh((uint16_t)reinterpret_cast<const struct sockaddr_in6*>(&(*sip))->sin6_port);
						if ((sipNetmaskBits == 88) && (my6[0] == 0xfd) && (my6[9] == 0x99) && (my6[10] == 0x93)) {	 // ZT-RFC4193 /88 ???
							unsigned int ptr = 0;
							while (ptr != 11) {
								if (pkt6[ptr] != my6[ptr]) {
									break;
								}
								++ptr;
							}
							if (ptr == 11) {   // prefix match!
								v6EmbeddedAddress.setTo(pkt6 + ptr, 5);
								break;
							}
						}
						else if (sipNetmaskBits == 40) {   // ZT-6PLANE /40 ???
							const uint32_t nwid32 = (uint32_t)((network->id() ^ (network->id() >> 32)) & 0xffffffff);
							if ((my6[0] == 0xfc) && (my6[1] == (uint8_t)((nwid32 >> 24) & 0xff)) && (my6[2] == (uint8_t)((nwid32 >> 16) & 0xff)) && (my6[3] == (uint8_t)((nwid32 >> 8) & 0xff)) && (my6[4] == (uint8_t)(nwid32 & 0xff))) {
								unsigned int ptr = 0;
								while (ptr != 5) {
									if (pkt6[ptr] != my6[ptr]) {
										break;
									}
									++ptr;
								}
								if (ptr == 5) {	  // prefix match!
									v6EmbeddedAddress.setTo(pkt6 + ptr, 5);
									break;
								}
							}
						}
					}
				}

				if ((v6EmbeddedAddress) && (v6EmbeddedAddress != RR->identity.address())) {
					const MAC peerMac(v6EmbeddedAddress, network->id());

					uint8_t* const adv = reply.neighborAdvertisement;
					adv[0] = 0x60;
					adv[1] = 0x00;
					adv[2] = 0x00;
					adv[3] = 0x00;
					adv[4] = 0x00;
					adv[5] = 0x20;
					adv[6] = 0x3a;
					adv[7] = 0xff;
					for (int i = 0; i < 16; ++i) {
						adv[8 + i] = pkt6[i];
					}
					for (int i = 0; i < 16; ++i) {
						adv[24 + i] = my6[i];
					}
					adv[40] = 0x88;
					adv[41] = 0x00;
					adv[42] = 0x00;
					adv[43] = 0x00;	  // future home of checksum
					adv[44] = 0x60;
					adv[45] = 0x00;
					adv[46] = 0x00;
					adv[47] = 0x00;
					for (int i = 0; i < 16; ++i) {
						adv[48 + i] = pkt6[i];
					}
					adv[64] = 0x02;
					adv[65] = 0x01;
					adv[66] = peerMac[0];
					adv[67] = peerMac[1];
					adv[68] = peerMac[2];
					adv[69] = peerMac[3];
					adv[70] = peerMac[4];
					adv[71] = peerMac[5];

					uint16_t pseudo_[36];
					uint8_t* const pseudo = reinterpret_cast<uint8_t*>(pseudo_);
					for (int i = 0; i < 32; ++i) {
						pseudo[i] = adv[8 + i];
					}
					pseudo[32] = 0x00;
					pseudo[33] = 0x00;
					pseudo[34] = 0x00;
					pseudo[35] = 0x20;
					pseudo[36] = 0x00;
					pseudo[37] = 0x00;
					pseudo[38] = 0x00;
					pseudo[39] = 0x3a;
					for (int i = 0; i < 32; ++i) {
						pseudo[40 + i] = adv[40 + i];
					}
					uint32_t checksum = 0;
					for (int i = 0; i < 36; ++i) {
						checksum += Utils::hton(pseudo_[i]);
					}
					while ((checksum >> 16)) {
						checksum = (checksum & 0xffff) + (checksum >> 16);
					}
					checksum = ~checksum;
					adv[42] = (checksum >> 8) & 0xff;
					adv[43] = checksum & 0xff;

					reply.neighborSource = peerMac;

					return;	  // NDP emulation done. We have forged a "fake" reply, so no need to send actual NDP query.
				}	// else no NDP emulation
			}	// else no NDP emulation
		}

		// Check this after NDP emulation, since that has to be allowed in exactly this case
		if (config->multicastLimit == 0) {
			RR->t->outgoingNetworkFrameDropped(tPtr, network, from, to, etherType, vlanId, len, "multicast disabled");
			return;
		}

		/* Learn multicast groups for bridged-in hosts.
		 * Note that some OSes, most notably Linux, do this for you by learning
		 * multicast addresses on bridge interfaces and subscribing each slave.
		 * But in that case this does no harm, as the sets are just merged. */
		if (fromBridged) {
			network->learnBridgedMulticastGroup(tPtr, multicastGroup, RR->node->now());
		}

		// First pass sets noTee to false, but noTee is set to true in OutboundMulticast to prevent duplicates.
		if (! network->filterOutgoingPacket(tPtr, false, RR->identity.address(), Address(), from, to, (const uint8_t*)data, len, etherType, vlanId, qosBucket, authorization)) {
			RR->t->outgoingNetworkFrameDropped(tPtr, network, from, to, etherType, vlanId, len, "filter blocked");
			return;
		}

		RR->mc->send(tPtr, RR->node->now(), network, Address(), multicastGroup, (fromBridged) ? from : MAC(), etherType, data, len, authorization);
	}
	else if (to == network->mac()) {
		// Deliver to the local host after leaving the switch.
		reply.loopback = true;
	}
	else if (to[0] == MAC::firstOctetForNetwork(network->id())) {
		// Destination is another ZeroTier peer on the same network

		Address toZT(to.toAddress(network->id()));	 // since in-network MACs are derived from addresses and network IDs, we can reverse this

		if (! network->filterOutgoingPacket(tPtr, false, RR->identity.address(), toZT, from, to, (const uint8_t*)data, len, etherType, vlanId, qosBucket, authorization)) {
			RR->t->outgoingNetworkFrameDropped(tPtr, network, from, to, etherType, vlanId, len, "filter blocked");
			return;
		}

		network->pushCredentialsIfNeeded(tPtr, toZT, RR->node->now());

		if (! fromBridged) {
			Packet outp(toZT, RR->identity.address(), Packet::VERB_FRAME);
			outp.append(network->id());
			outp.append((uint16_t)etherType);
			outp.append(data, len);
			aqm_enqueue(tPtr, network, outp, true, qosBucket, network->id(), flowId, authorization);
		}
		else {
			Packet outp(toZT, RR->identity.address(), Packet::VERB_EXT_FRAME);
			outp.append(network->id());
			outp.append((unsigned char)0x00);
			to.appendTo(outp);
			from.appendTo(outp);
			outp.append((uint16_t)etherType);
			outp.append(data, len);
			aqm_enqueue(tPtr, network, outp, true, qosBucket, network->id(), flowId, authorization);
		}
	}
	else {
		// Destination is bridged behind a remote peer

		// We filter with a NULL destination ZeroTier address first. Filtrations
		// for each ZT destination are also done below. This is the same rationale
		// and design as for multicast.
		if (! network->filterOutgoingPacket(tPtr, false, RR->identity.address(), Address(), from, to, (const uint8_t*)data, len, etherType, vlanId, qosBucket, authorization)) {
			RR->t->outgoingNetworkFrameDropped(tPtr, network, from, to, etherType, vlanId, len, "filter blocked");
			return;
		}

		Address bridges[ZT_MAX_BRIDGE_SPAM];
		unsigned int numBridges = 0;

		/* Create an array of up to ZT_MAX_BRIDGE_SPAM recipients for this bridged frame. */
		bridges[0] = network->findBridgeTo(to);
		std::vector<Address> activeBridges(config->activeBridges());
		if ((bridges[0]) && (bridges[0] != RR->identity.address()) && (config->permitsBridging(bridges[0]))) {
			/* We have a known bridge route for this MAC, send it there. */
			++numBridges;
		}
		else if (! activeBridges.empty()) {
			/* If there is no known route, spam to up to ZT_MAX_BRIDGE_SPAM active
			 * bridges. If someone responds, we'll learn the route. */
			std::vector<Address>::const_iterator ab(activeBridges.begin());
			if (activeBridges.size() <= ZT_MAX_BRIDGE_SPAM) {
				// If there are <= ZT_MAX_BRIDGE_SPAM active bridges, spam them all
				while (ab != activeBridges.end()) {
					bridges[numBridges++] = *ab;
					++ab;
				}
			}
			else {
				// Otherwise pick a random set of them
				while (numBridges < ZT_MAX_BRIDGE_SPAM) {
					if (ab == activeBridges.end()) {
						ab = activeBridges.begin();
					}
					if (((unsigned long)RR->node->prng() % (unsigned long)activeBridges.size()) == 0) {
						bridges[numBridges++] = *ab;
						++ab;
					}
					else {
						++ab;
					}
				}
			}
		}

		for (unsigned int b = 0; b < numBridges; ++b) {
			if (network->filterOutgoingPacket(tPtr, true, RR->identity.address(), bridges[b], from, to, (const uint8_t*)data, len, etherType, vlanId, qosBucket, authorization)) {
				Packet outp(bridges[b], RR->identity.address(), Packet::VERB_EXT_FRAME);
				outp.append(network->id());
				outp.append((uint8_t)0x00);
				to.appendTo(outp);
				from.appendTo(outp);
				outp.append((uint16_t)etherType);
				outp.append(data, len);
				aqm_enqueue(tPtr, network, outp, true, qosBucket, network->id(), flowId, authorization);
			}
			else {
				RR->t->outgoingNetworkFrameDropped(tPtr, network, from, to, etherType, vlanId, len, "filter blocked (bridge replication)");
			}
		}
	}
}

void Switch::aqm_enqueue(void* tPtr, const SharedPtr<Network>& network, Packet& packet, const bool encrypt, const int qosBucket, const uint64_t nwid, const int32_t flowId, const FrameAuthorization& authorization)
{
	if (! authorization.valid()) {
		return;
	}
	if (authorization.immediateOnly || ! network->qosEnabled()) {
		send(tPtr, packet, encrypt, nwid, flowId, authorization);
		return;
	}
	NetworkQoSControlBlock* nqcb = _netQueueControlBlock[network->id()];
	if (! nqcb) {
		nqcb = new NetworkQoSControlBlock();
		_netQueueControlBlock[network->id()] = nqcb;
		// Initialize ZT_QOS_NUM_BUCKETS queues and place them in the INACTIVE list
		// These queues will be shuffled between the new/old/inactive lists by the enqueue/dequeue algorithm
		for (int i = 0; i < ZT_AQM_NUM_BUCKETS; i++) {
			nqcb->inactiveQueues.push_back(new ManagedQueue(i));
		}
	}
	// Don't apply QoS scheduling to ZT protocol traffic
	if (packet.verb() != Packet::VERB_FRAME && packet.verb() != Packet::VERB_EXT_FRAME) {
		send(tPtr, packet, encrypt, nwid, flowId);
		return;
	}

	_aqm_m.lock();

	// Enqueue packet and move queue to appropriate list

	const Address dest(packet.destination());
	TXQueueEntry* txEntry = new TXQueueEntry(dest, nwid, RR->node->now(), packet, encrypt, flowId, authorization);

	ManagedQueue* selectedQueue = nullptr;
	for (size_t i = 0; i < ZT_AQM_NUM_BUCKETS; i++) {
		if (i < nqcb->oldQueues.size()) {	// search old queues first (I think this is best since old would imply most recent usage of the queue)
			if (nqcb->oldQueues[i]->id == qosBucket) {
				selectedQueue = nqcb->oldQueues[i];
			}
		}
		if (i < nqcb->newQueues.size()) {	// search new queues (this would imply not often-used queues)
			if (nqcb->newQueues[i]->id == qosBucket) {
				selectedQueue = nqcb->newQueues[i];
			}
		}
		if (i < nqcb->inactiveQueues.size()) {	 // search inactive queues
			if (nqcb->inactiveQueues[i]->id == qosBucket) {
				selectedQueue = nqcb->inactiveQueues[i];
				// move queue to end of NEW queue list
				selectedQueue->byteCredit = ZT_AQM_QUANTUM;
				// DEBUG_INFO("moving q=%p from INACTIVE to NEW list", selectedQueue);
				nqcb->newQueues.push_back(selectedQueue);
				nqcb->inactiveQueues.erase(nqcb->inactiveQueues.begin() + i);
			}
		}
	}
	if (! selectedQueue) {
		delete txEntry;
		_aqm_m.unlock();
		return;
	}

	selectedQueue->q.push_back(txEntry);
	selectedQueue->byteLength += txEntry->packet.payloadLength();
	nqcb->_currEnqueuedPackets++;

	// DEBUG_INFO("nq=%2lu, oq=%2lu, iq=%2lu, nqcb.size()=%3d, bucket=%2d, q=%p", nqcb->newQueues.size(), nqcb->oldQueues.size(), nqcb->inactiveQueues.size(), nqcb->_currEnqueuedPackets, qosBucket, selectedQueue);

	// Drop a packet if necessary
	ManagedQueue* selectedQueueToDropFrom = nullptr;
	if (nqcb->_currEnqueuedPackets > ZT_AQM_MAX_ENQUEUED_PACKETS) {
		// DEBUG_INFO("too many enqueued packets (%d), finding packet to drop", nqcb->_currEnqueuedPackets);
		int maxQueueLength = 0;
		for (size_t i = 0; i < ZT_AQM_NUM_BUCKETS; i++) {
			if (i < nqcb->oldQueues.size()) {
				if (nqcb->oldQueues[i]->byteLength > maxQueueLength) {
					maxQueueLength = nqcb->oldQueues[i]->byteLength;
					selectedQueueToDropFrom = nqcb->oldQueues[i];
				}
			}
			if (i < nqcb->newQueues.size()) {
				if (nqcb->newQueues[i]->byteLength > maxQueueLength) {
					maxQueueLength = nqcb->newQueues[i]->byteLength;
					selectedQueueToDropFrom = nqcb->newQueues[i];
				}
			}
			if (i < nqcb->inactiveQueues.size()) {
				if (nqcb->inactiveQueues[i]->byteLength > maxQueueLength) {
					maxQueueLength = nqcb->inactiveQueues[i]->byteLength;
					selectedQueueToDropFrom = nqcb->inactiveQueues[i];
				}
			}
		}
		if (selectedQueueToDropFrom) {
			// DEBUG_INFO("dropping packet from head of largest queue (%d payload bytes)", maxQueueLength);
			int sizeOfDroppedPacket = selectedQueueToDropFrom->q.front()->packet.payloadLength();
			delete selectedQueueToDropFrom->q.front();
			selectedQueueToDropFrom->q.pop_front();
			selectedQueueToDropFrom->byteLength -= sizeOfDroppedPacket;
			nqcb->_currEnqueuedPackets--;
		}
	}
	_aqm_m.unlock();
	aqm_dequeue(tPtr);
}

uint64_t Switch::control_law(uint64_t t, int count)
{
	return (uint64_t)(t + ZT_AQM_INTERVAL / sqrt(count));
}

Switch::dqr Switch::dodequeue(ManagedQueue* q, uint64_t now)
{
	dqr r;
	r.ok_to_drop = false;
	if (q->q.empty()) {
		r.p = nullptr;
		q->first_above_time = 0;
		return r;
	}
	r.p = q->q.front();

	if (r.p == NULL) {
		q->first_above_time = 0;
		return r;
	}
	uint64_t sojourn_time = now - r.p->creationTime;
	if (sojourn_time < ZT_AQM_TARGET || q->byteLength <= ZT_DEFAULT_MTU) {
		// went below - stay below for at least interval
		q->first_above_time = 0;
	}
	else {
		if (q->first_above_time == 0) {
			// just went above from below. if still above at
			// first_above_time, will say it's ok to drop.
			q->first_above_time = now + ZT_AQM_INTERVAL;
		}
		else if (now >= q->first_above_time) {
			r.ok_to_drop = true;
		}
	}
	return r;
}

Switch::TXQueueEntry* Switch::CoDelDequeue(ManagedQueue* q, bool isNew, uint64_t now, NetworkQoSControlBlock* nqcb)
{
	dqr r = dodequeue(q, now);

	if (q->dropping) {
		if (! r.ok_to_drop) {
			q->dropping = false;
		}
		while (now >= q->drop_next && q->dropping && ! q->q.empty()) {
			TXQueueEntry* dropped = q->q.front();
			q->q.pop_front();	// drop
			if (dropped) {
				q->byteLength -= dropped->packet.payloadLength();
				if (nqcb && nqcb->_currEnqueuedPackets > 0) {
					nqcb->_currEnqueuedPackets--;
				}
				delete dropped;
			}
			r = dodequeue(q, now);
			if (! r.ok_to_drop) {
				// leave dropping state
				q->dropping = false;
			}
			else {
				++(q->count);
				// schedule the next drop.
				q->drop_next = control_law(q->drop_next, q->count);
			}
		}
	}
	else if (r.ok_to_drop && ! q->q.empty()) {
		TXQueueEntry* dropped = q->q.front();
		q->q.pop_front();	// drop
		if (dropped) {
			q->byteLength -= dropped->packet.payloadLength();
			if (nqcb && nqcb->_currEnqueuedPackets > 0) {
				nqcb->_currEnqueuedPackets--;
			}
			delete dropped;
		}
		r = dodequeue(q, now);
		q->dropping = true;
		q->count = (q->count > 2 && now - q->drop_next < 8 * ZT_AQM_INTERVAL) ? q->count - 2 : 1;
		q->drop_next = control_law(now, q->count);
	}
	return r.p;
}

void Switch::aqm_dequeue(void* tPtr)
{
	// Cycle through network-specific QoS control blocks
	for (std::map<uint64_t, NetworkQoSControlBlock*>::iterator nqcb(_netQueueControlBlock.begin()); nqcb != _netQueueControlBlock.end();) {
		if (! (*nqcb).second->_currEnqueuedPackets) {
			++nqcb;
			continue;
		}

		uint64_t now = RR->node->now();
		TXQueueEntry* entryToEmit = nullptr;
		std::vector<ManagedQueue*>* currQueues = &((*nqcb).second->newQueues);
		std::vector<ManagedQueue*>* oldQueues = &((*nqcb).second->oldQueues);
		std::vector<ManagedQueue*>* inactiveQueues = &((*nqcb).second->inactiveQueues);

		_aqm_m.lock();

		// Attempt dequeue from queues in NEW list
		bool examiningNewQueues = true;
		while (currQueues->size()) {
			ManagedQueue* queueAtFrontOfList = currQueues->front();
			if (queueAtFrontOfList->byteCredit < 0) {
				queueAtFrontOfList->byteCredit += ZT_AQM_QUANTUM;
				// Move to list of OLD queues
				// DEBUG_INFO("moving q=%p from NEW to OLD list", queueAtFrontOfList);
				oldQueues->push_back(queueAtFrontOfList);
				currQueues->erase(currQueues->begin());
			}
			else {
				entryToEmit = CoDelDequeue(queueAtFrontOfList, examiningNewQueues, now, (*nqcb).second);
				if (! entryToEmit) {
					// Move to end of list of OLD queues
					// DEBUG_INFO("moving q=%p from NEW to OLD list", queueAtFrontOfList);
					oldQueues->push_back(queueAtFrontOfList);
					currQueues->erase(currQueues->begin());
				}
				else {
					int len = entryToEmit->packet.payloadLength();
					queueAtFrontOfList->byteLength -= len;
					queueAtFrontOfList->byteCredit -= len;
					// Send the packet!
					queueAtFrontOfList->q.pop_front();
					send(tPtr, entryToEmit->packet, entryToEmit->encrypt, entryToEmit->nwid, entryToEmit->flowId, entryToEmit->authorization);
					delete entryToEmit;
					(*nqcb).second->_currEnqueuedPackets--;
				}
				if (queueAtFrontOfList) {
					// DEBUG_INFO("dequeuing from q=%p, len=%lu in NEW list (byteCredit=%d)", queueAtFrontOfList, queueAtFrontOfList->q.size(), queueAtFrontOfList->byteCredit);
				}
				break;
			}
		}

		// Attempt dequeue from queues in OLD list
		examiningNewQueues = false;
		currQueues = &((*nqcb).second->oldQueues);
		while (currQueues->size()) {
			ManagedQueue* queueAtFrontOfList = currQueues->front();
			if (queueAtFrontOfList->byteCredit < 0) {
				queueAtFrontOfList->byteCredit += ZT_AQM_QUANTUM;
				oldQueues->push_back(queueAtFrontOfList);
				currQueues->erase(currQueues->begin());
			}
			else {
				entryToEmit = CoDelDequeue(queueAtFrontOfList, examiningNewQueues, now, (*nqcb).second);
				if (! entryToEmit) {
					// DEBUG_INFO("moving q=%p from OLD to INACTIVE list", queueAtFrontOfList);
					//  Move to inactive list of queues
					inactiveQueues->push_back(queueAtFrontOfList);
					currQueues->erase(currQueues->begin());
				}
				else {
					int len = entryToEmit->packet.payloadLength();
					queueAtFrontOfList->byteLength -= len;
					queueAtFrontOfList->byteCredit -= len;
					queueAtFrontOfList->q.pop_front();
					send(tPtr, entryToEmit->packet, entryToEmit->encrypt, entryToEmit->nwid, entryToEmit->flowId, entryToEmit->authorization);
					delete entryToEmit;
					(*nqcb).second->_currEnqueuedPackets--;
				}
				if (queueAtFrontOfList) {
					// DEBUG_INFO("dequeuing from q=%p, len=%lu in OLD list (byteCredit=%d)", queueAtFrontOfList, queueAtFrontOfList->q.size(), queueAtFrontOfList->byteCredit);
				}
				break;
			}
		}
		nqcb++;
		_aqm_m.unlock();
	}
}

void Switch::removeNetworkQoSControlBlock(uint64_t nwid)
{
	const auto entry = _netQueueControlBlock.find(nwid);
	if (entry != _netQueueControlBlock.end()) {
		delete entry->second;
		_netQueueControlBlock.erase(entry);
	}
}

bool Switch::send(void* tPtr, Packet& packet, bool encrypt, uint64_t nwid, int32_t flowId, const FrameAuthorization& authorization)
{
	if ((packet.verb() == Packet::VERB_FRAME || packet.verb() == Packet::VERB_EXT_FRAME || packet.verb() == Packet::VERB_MULTICAST_FRAME) && ! authorization.valid()) {
		return false;
	}
	const Address dest(packet.destination());
	if (dest == RR->identity.address()) {
		return false;
	}
	_recordOutgoingPacketMetrics(packet);
	if (! _trySend(tPtr, packet, encrypt, nwid, flowId, authorization)) {
		if (authorization.immediateOnly) {
			return false;
		}
		{
			Mutex::Lock _l(_txQueue_m);
			if (_txQueue.size() >= ZT_TX_QUEUE_SIZE) {
				_txQueue.pop_front();
			}
			_txQueue.push_back(TXQueueEntry(dest, nwid, RR->node->now(), packet, encrypt, flowId, authorization));
		}
		if (! RR->topology->getPeer(tPtr, dest)) {
			requestWhois(tPtr, RR->node->now(), dest);
		}
	}
	return true;
}

void Switch::requestWhois(void* tPtr, const int64_t now, const Address& addr)
{
	if (addr == RR->identity.address()) {
		return;
	}

	{
		Mutex::Lock _l(_lastSentWhoisRequest_m);
		int64_t& last = _lastSentWhoisRequest[addr];
		if ((now - last) < ZT_WHOIS_RETRY_DELAY) {
			return;
		}
		else {
			last = now;
		}
	}

	const SharedPtr<Peer> upstream(RR->topology->getUpstreamPeer(0));
	if (upstream) {
		int32_t flowId = ZT_QOS_NO_FLOW;
		Packet outp(upstream->address(), RR->identity.address(), Packet::VERB_WHOIS);
		addr.appendTo(outp);
		send(tPtr, outp, true, 0, flowId);
	}
}

void Switch::doAnythingWaitingForPeer(void* tPtr, const SharedPtr<Peer>& peer)
{
	{
		Mutex::Lock _l(_lastSentWhoisRequest_m);
		_lastSentWhoisRequest.erase(peer->address());
	}

	const int64_t now = RR->node->now();
	for (unsigned int ptr = 0; ptr < ZT_RX_QUEUE_SIZE; ++ptr) {
		RXQueueEntry* const rq = &(_rxQueue[ptr]);
		Mutex::Lock rql(rq->lock);
		if ((rq->timestamp) && (rq->complete)) {
			if ((rq->frag0.tryDecode(RR, tPtr, rq->flowId)) || ((now - rq->timestamp) > ZT_RECEIVE_QUEUE_TIMEOUT)) {
				rq->timestamp = 0;
			}
		}
	}

	{
		Mutex::Lock _l(_txQueue_m);
		for (auto txi = _txQueue.begin(); txi != _txQueue.end();) {
			if (! txi->isAuthorized() || (now - txi->creationTime) > ZT_TRANSMIT_QUEUE_TIMEOUT || (txi->dest == peer->address() && _trySend(tPtr, txi->packet, txi->encrypt, txi->nwid, txi->flowId, txi->authorization))) {
				txi = _txQueue.erase(txi);
			}
			else {
				++txi;
			}
		}
	}
}

unsigned long Switch::doTimerTasks(void* tPtr, int64_t now)
{
	const uint64_t timeSinceLastCheck = now - _lastCheckedQueues;
	if (timeSinceLastCheck < ZT_WHOIS_RETRY_DELAY) {
		return (unsigned long)(ZT_WHOIS_RETRY_DELAY - timeSinceLastCheck);
	}
	_lastCheckedQueues = now;

	std::vector<Address> needWhois;
	{
		Mutex::Lock _l(_txQueue_m);

		for (std::list<TXQueueEntry>::iterator txi(_txQueue.begin()); txi != _txQueue.end();) {
			if (! txi->isAuthorized() || (now - txi->creationTime) > ZT_TRANSMIT_QUEUE_TIMEOUT || _trySend(tPtr, txi->packet, txi->encrypt, txi->nwid, txi->flowId, txi->authorization)) {
				_txQueue.erase(txi++);
			}
			else {
				if (! RR->topology->getPeer(tPtr, txi->dest)) {
					needWhois.push_back(txi->dest);
				}
				++txi;
			}
		}
	}
	for (std::vector<Address>::const_iterator i(needWhois.begin()); i != needWhois.end(); ++i) {
		requestWhois(tPtr, now, *i);
	}

	for (unsigned int ptr = 0; ptr < ZT_RX_QUEUE_SIZE; ++ptr) {
		RXQueueEntry* const rq = &(_rxQueue[ptr]);
		Mutex::Lock rql(rq->lock);
		if (rq->timestamp) {
			if (rq->complete) {
				if ((rq->frag0.tryDecode(RR, tPtr, rq->flowId)) || ((now - rq->timestamp) > ZT_RECEIVE_QUEUE_TIMEOUT)) {
					rq->timestamp = 0;
				}
				else {
					const Address src(rq->frag0.source());
					if (! RR->topology->getPeer(tPtr, src)) {
						requestWhois(tPtr, now, src);
					}
				}
			}
			else if ((now - rq->timestamp) > ZT_FRAGMENT_REASSEMBLY_TIMEOUT) {
				rq->timestamp = 0;
			}
		}
	}

	{
		Mutex::Lock _l(_lastUniteAttempt_m);
		Hashtable<_LastUniteKey, uint64_t>::Iterator i(_lastUniteAttempt);
		_LastUniteKey* k = (_LastUniteKey*)0;
		uint64_t* v = (uint64_t*)0;
		while (i.next(k, v)) {
			if ((now - *v) >= (ZT_MIN_UNITE_INTERVAL * 8)) {
				_lastUniteAttempt.erase(*k);
			}
		}
	}

	{
		Mutex::Lock _l(_lastSentWhoisRequest_m);
		Hashtable<Address, int64_t>::Iterator i(_lastSentWhoisRequest);
		Address* a = (Address*)0;
		int64_t* ts = (int64_t*)0;
		while (i.next(a, ts)) {
			if ((now - *ts) > (ZT_WHOIS_RETRY_DELAY * 2)) {
				_lastSentWhoisRequest.erase(*a);
			}
		}
	}

	return ZT_WHOIS_RETRY_DELAY;
}

bool Switch::_shouldUnite(const int64_t now, const Address& source, const Address& destination)
{
	Mutex::Lock _l(_lastUniteAttempt_m);
	uint64_t& ts = _lastUniteAttempt[_LastUniteKey(source, destination)];
	if ((now - ts) >= ZT_MIN_UNITE_INTERVAL) {
		ts = now;
		return true;
	}
	return false;
}

bool Switch::_trySend(void* tPtr, Packet& packet, bool encrypt, const uint64_t nwid, const int32_t flowId, const FrameAuthorization& authorization)
{
	SharedPtr<Path> viaPath;
	const int64_t now = RR->node->now();
	const Address destination(packet.destination());

	const SharedPtr<Peer> peer(RR->topology->getPeer(tPtr, destination));
	if (peer) {
		if ((peer->bondingPolicy() == ZT_BOND_POLICY_BROADCAST) && (packet.verb() == Packet::VERB_FRAME || packet.verb() == Packet::VERB_EXT_FRAME)) {
			Mutex::Lock _l(peer->_paths_m);
			Mutex::Lock _lb(peer->_bond_m);
			SharedPtr<Path> paths[ZT_MAX_PEER_NETWORK_PATHS];
			unsigned int count = 0;
			unsigned int mtu = ZT_MAX_PHYSMTU;
			uint64_t trustedPathId = 0;
			bool usedPath = false;
			for (const auto& candidate : peer->_paths) {
				if (candidate.p && candidate.p->alive(now) && peer->_bond && peer->_bond->allowsPath(candidate.p)) {
					usedPath = true;
					uint64_t pathTrust = 0;
					const unsigned int pathMtu = _pathMtu(candidate.p, pathTrust);
					if (! _fitsFragmentBudget(packet.size(), pathMtu)) {
						continue;
					}
					// Reassembly uses packet ID and fragment number. Every
					// copy must have identical bytes and fragment boundaries.
					mtu = std::min(mtu, pathMtu);
					if (! count) {
						trustedPathId = pathTrust;
					}
					else if (trustedPathId != pathTrust) {
						trustedPathId = 0;
					}
					paths[count++] = candidate.p;
				}
			}
			if (count) {
				_sendViaPaths(tPtr, peer, paths, count, mtu, trustedPathId, now, packet, encrypt, flowId, authorization);
			}
			if (usedPath) {
				return true;
			}
		}
		viaPath = peer->getAppropriatePath(now, false, flowId);
		if (viaPath && ! viaPath->alive(now)) {
			// Avoid blackholing on a stale direct path for ZT_PEER_PATH_EXPIRATION (243s)
			// when an alive upstream relay is available. Heartbeats keep probing the direct path.
			const SharedPtr<Peer> relay(RR->topology->getUpstreamPeer(nwid));
			if (relay) {
				const SharedPtr<Path> relayPath(relay->getAppropriatePath(now, false, flowId));
				if (relayPath && relayPath->alive(now)) {
					viaPath = relayPath;
				}
			}
		}
		if (! viaPath) {
			peer->tryMemorizedPath(tPtr, now);	 // periodically attempt memorized or statically defined paths, if any are known
			const SharedPtr<Peer> relay(RR->topology->getUpstreamPeer(nwid));
			if ((! relay) || (! (viaPath = relay->getAppropriatePath(now, false, flowId)))) {
				if (! (viaPath = peer->getAppropriatePath(now, true, flowId))) {
					return false;
				}
			}
		}
		uint64_t trustedPathId = 0;
		const unsigned int mtu = _pathMtu(viaPath, trustedPathId);
		if (packet.verb() == Packet::VERB_USER_MESSAGE && ! packet.compressed() && packet.size() >= ZT_PACKET_IDX_PAYLOAD + sizeof(uint64_t) && packet.at<uint64_t>(ZT_PACKET_IDX_PAYLOAD) == ZT_RUSTTIER_PEER_SPEED_TYPE_ID) {
			trustedPathId = 0;
		}
		_sendViaPaths(tPtr, peer, &viaPath, 1, mtu, trustedPathId, now, packet, encrypt, flowId, authorization);
		return true;
	}
	return false;
}

unsigned int Switch::_pathMtu(const SharedPtr<Path>& path, uint64_t& trustedPathId) const
{
	const auto mtu = RR->topology->getOutboundPathMtu(path->address(), path->mtu(), trustedPathId);
	if (path->isStream()) {
		trustedPathId = 0;
	}
	return mtu;
}

unsigned int Switch::_fragmentBudget(unsigned int mtu)
{
	return mtu > ZT_PROTO_MIN_FRAGMENT_LENGTH ? mtu + (ZT_MAX_PACKET_FRAGMENTS - 1) * (mtu - ZT_PROTO_MIN_FRAGMENT_LENGTH) : 0;
}

bool Switch::_fitsFragmentBudget(unsigned int size, unsigned int mtu)
{
	return size <= _fragmentBudget(mtu);
}

void Switch::_sendReply(void* tPtr, const SharedPtr<Peer>& peer, const SharedPtr<Path>& path, int64_t now, Packet& packet)
{
	uint64_t unusedTrust = 0;
	const unsigned int mtu = _pathMtu(path, unusedTrust);
	_sendViaPaths(tPtr, peer, &path, 1, mtu, 0, now, packet, true, ZT_QOS_NO_FLOW, {}, false);
}

void Switch::_sendViaPaths(
	void* tPtr,
	const SharedPtr<Peer>& peer,
	const SharedPtr<Path>* paths,
	unsigned int count,
	unsigned int mtu,
	uint64_t trustedPathId,
	int64_t now,
	Packet& packet,
	bool encrypt,
	int32_t flowId,
	const FrameAuthorization& authorization,
	bool expectReply)
{
	if (! _fitsFragmentBudget(packet.size(), mtu)) {
		return;
	}
	const auto verb = packet.verb();
	const auto payloadLength = packet.payloadLength();
	const unsigned int headSize = std::min(packet.size(), mtu);
	const unsigned int fragmentPayload = mtu - ZT_PROTO_MIN_FRAGMENT_LENGTH;
	const unsigned int totalFragments = 1 + (packet.size() - headSize + fragmentPayload - 1) / fragmentPayload;
	packet.setFragmented(totalFragments > 1);

	if (trustedPathId) {
		packet.setTrusted(trustedPathId);
	}
	else {
		if (! packet.isEncrypted()) {
			packet.armor(peer->key(), encrypt, false, peer->aesKeysIfSupported(), peer->identity());
		}
		if (expectReply) {
			switch (verb) {
				case Packet::VERB_FRAME:
				case Packet::VERB_EXT_FRAME:
				case Packet::VERB_USER_MESSAGE:
				case Packet::VERB_OK:
				case Packet::VERB_ERROR:
				case Packet::VERB_ACK:
				case Packet::VERB_PUSH_DIRECT_PATHS:
				case Packet::VERB_QOS_MEASUREMENT:
					break;
				default:
					RR->node->expectReplyTo(packet.packetId());
					break;
			}
		}
	}

	bool sentHead[ZT_MAX_PEER_NETWORK_PATHS] = {};
	for (unsigned int i = 0; i < count; ++i) {
		if (authorization.current && ! authorization.valid()) {
			return;
		}
		const auto& path = paths[i];
		peer->recordOutgoingPacket(path, packet.packetId(), payloadLength, verb, flowId, now);
		sentHead[i] = path->send(RR, tPtr, packet.data(), headSize, now);
	}
	unsigned int offset = headSize;
	for (unsigned int fno = 1; fno < totalFragments; ++fno) {
		const unsigned int size = std::min(packet.size() - offset, fragmentPayload);
		const Packet::Fragment fragment(packet, offset, size, fno, totalFragments);
		for (unsigned int i = 0; i < count; ++i) {
			if (sentHead[i] && (! authorization.current || authorization.valid())) {
				paths[i]->send(RR, tPtr, fragment.data(), fragment.size(), now);
			}
		}
		offset += size;
	}
}

void Switch::_recordOutgoingPacketMetrics(const Packet& p)
{
	// Count a logical submission once. Queued retries and broadcast copies
	// use _trySend directly and do not enter this accounting point.
	switch (p.verb()) {
		case Packet::VERB_NOP:
			Metrics::pkt_nop_out++;
			break;
		case Packet::VERB_HELLO:
			Metrics::pkt_hello_out++;
			break;
		case Packet::VERB_ERROR:
			Metrics::pkt_error_out++;
			break;
		case Packet::VERB_OK:
			Metrics::pkt_ok_out++;
			break;
		case Packet::VERB_WHOIS:
			Metrics::pkt_whois_out++;
			break;
		case Packet::VERB_RENDEZVOUS:
			Metrics::pkt_rendezvous_out++;
			break;
		case Packet::VERB_FRAME:
			Metrics::pkt_frame_out++;
			break;
		case Packet::VERB_EXT_FRAME:
			Metrics::pkt_ext_frame_out++;
			break;
		case Packet::VERB_ECHO:
			Metrics::pkt_echo_out++;
			break;
		case Packet::VERB_MULTICAST_LIKE:
			Metrics::pkt_multicast_like_out++;
			break;
		case Packet::VERB_NETWORK_CREDENTIALS:
			Metrics::pkt_network_credentials_out++;
			break;
		case Packet::VERB_NETWORK_CONFIG_REQUEST:
			Metrics::pkt_network_config_request_out++;
			break;
		case Packet::VERB_NETWORK_CONFIG:
			Metrics::pkt_network_config_out++;
			break;
		case Packet::VERB_MULTICAST_GATHER:
			Metrics::pkt_multicast_gather_out++;
			break;
		case Packet::VERB_MULTICAST_FRAME:
			Metrics::pkt_multicast_frame_out++;
			break;
		case Packet::VERB_PUSH_DIRECT_PATHS:
			Metrics::pkt_push_direct_paths_out++;
			break;
		case Packet::VERB_ACK:
			Metrics::pkt_ack_out++;
			break;
		case Packet::VERB_QOS_MEASUREMENT:
			Metrics::pkt_qos_out++;
			break;
		case Packet::VERB_USER_MESSAGE:
			Metrics::pkt_user_message_out++;
			break;
		case Packet::VERB_REMOTE_TRACE:
			Metrics::pkt_remote_trace_out++;
			break;
		case Packet::VERB_PATH_NEGOTIATION_REQUEST:
			Metrics::pkt_path_negotiation_request_out++;
			break;
	}
}

}	// namespace ZeroTier

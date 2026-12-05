// Build replies for the isolated ZeroTier peer used by the desktop TUN tests.
#pragma once

#include "include/ZeroTierOne.h"
#include "node/MulticastGroup.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdlib>
#include <vector>

class EchoPeer {
	// Managed-route fixture assigns these addresses to its first member.
	const ZeroTier::InetAddress ipv4{"172.27.6.1"};
	const ZeroTier::InetAddress ipv6{"fd27:6::1"};
	const ZeroTier::InetAddress alternate4{"172.27.6.11"};
	const ZeroTier::InetAddress alternate6{"fd27:6::11"};
	uint64_t mac = 0;

	struct Reply {
		uint64_t destination;
		unsigned type;
		std::vector<uint8_t> payload;
	};
	std::vector<Reply> replies;

	static void put_mac(uint8_t *output, uint64_t address)
	{
		for (unsigned i = 0; i < 6; ++i) {
			output[i] = static_cast<uint8_t>(address >> ((5 - i) * 8));
		}
	}

	static bool owns(const uint8_t *begin, const uint8_t *end, const ZeroTier::InetAddress &primary,
					 const ZeroTier::InetAddress &alternate)
	{
		return std::equal(begin, end, static_cast<const uint8_t *>(primary.rawIpData())) ||
			   std::equal(begin, end, static_cast<const uint8_t *>(alternate.rawIpData()));
	}

	std::vector<uint8_t> arp_reply(const uint8_t *source, unsigned length) const
	{
		if (length != 28 || source[6] != 0 || source[7] != 1 || !owns(source + 24, source + 28, ipv4, alternate4)) {
			return {};
		}
		std::vector<uint8_t> reply(source, source + length);
		reply[7] = 2;
		std::copy_n(source + 8, 10, reply.begin() + 18);
		put_mac(reply.data() + 8, mac);
		std::copy_n(source + 24, 4, reply.begin() + 14);
		return reply;
	}

	std::vector<uint8_t> neighbor_reply(const uint8_t *source, unsigned length) const
	{
		if (length < 64 || source[6] != 58 || source[40] != 135 || !owns(source + 48, source + 64, ipv6, alternate6)) {
			return {};
		}
		std::vector<uint8_t> reply(72, 0);
		reply[0] = 0x60;
		reply[5] = 32; // Payload length.
		reply[6] = 58; // ICMPv6.
		reply[7] = 255;
		std::copy_n(source + 48, 16, reply.begin() + 8);
		std::copy_n(source + 8, 16, reply.begin() + 24);
		reply[40] = 136;
		reply[44] = 0x60; // Solicited and Override.
		std::copy_n(source + 48, 16, reply.begin() + 48);
		reply[64] = 2; // Target link-layer address option.
		reply[65] = 1;
		put_mac(reply.data() + 66, mac);
		uint32_t checksum = 32 + 58;
		for (size_t i = 8; i < reply.size(); i += 2) {
			checksum += (reply[i] << 8) | reply[i + 1];
		}
		checksum = (checksum >> 16) + (checksum & 0xffff);
		checksum = ~((checksum >> 16) + (checksum & 0xffff));
		reply[42] = static_cast<uint8_t>(checksum >> 8);
		reply[43] = static_cast<uint8_t>(checksum);
		return reply;
	}

	static std::vector<uint8_t> udp_reply(const uint8_t *source, unsigned length, bool v6)
	{
		const unsigned ip_length = v6 ? 40 : ((source[0] & 0x0f) * 4);
		if (ip_length < 20 || ip_length + 8 > length || source[v6 ? 6 : 9] != 17 ||
			((source[ip_length + 2] << 8) | source[ip_length + 3]) != 34001) {
			return {};
		}
		std::vector<uint8_t> reply(source, source + length);
		const size_t address_start = v6 ? 8 : 12;
		const size_t address_size = v6 ? 16 : 4;
		auto address = reply.begin() + address_start;
		std::swap_ranges(address, address + address_size, address + address_size);
		auto ports = reply.begin() + ip_length;
		std::swap_ranges(ports, ports + 2, ports + 2);
		// Swapping addresses and ports preserves the IP and UDP checksums.
		return reply;
	}

  public:
	bool configure(ZT_Node *node, uint64_t network)
	{
		if (mac != 0) {
			return true;
		}
		auto *config = ZT_Node_networkConfig(node, network);
		if (config && config->status == ZT_NETWORK_STATUS_OK) {
			mac = config->mac;
		}
		if (config) {
			ZT_Node_freeQueryResult(node, config);
		}
		if (mac != 0) {
			using ZeroTier::MulticastGroup;
			for (const auto &address : {ipv4, ipv6, alternate4, alternate6}) {
				const auto group = MulticastGroup::deriveMulticastGroupForAddressResolution(address);
				if (ZT_Node_multicastSubscribe(node, nullptr, network, group.mac().toInt(), group.adi()) !=
					ZT_RESULT_OK) {
					std::abort();
				}
			}
		}
		return mac != 0;
	}

	void receive(uint64_t source, unsigned type, const void *data, unsigned length)
	{
		if (mac == 0 || length == 0 || replies.size() >= 64) {
			return;
		}
		const auto *bytes = static_cast<const uint8_t *>(data);
		std::vector<uint8_t> reply;
		if (type == 0x0806) {
			reply = arp_reply(bytes, length);
		}
		else if (type == 0x0800 && bytes[0] >> 4 == 4) {
			reply = udp_reply(bytes, length, false);
		}
		else if (type == 0x86dd && bytes[0] >> 4 == 6) {
			if (length >= 40 && bytes[6] == 58) {
				reply = neighbor_reply(bytes, length);
			}
			else {
				reply = udp_reply(bytes, length, true);
			}
		}
		if (!reply.empty()) {
			replies.push_back({source, type, std::move(reply)});
		}
	}

	bool flush(ZT_Node *node, uint64_t network, int64_t now, int64_t *deadline)
	{
		std::vector<Reply> outgoing;
		outgoing.swap(replies);
		for (const auto &reply : outgoing) {
			const auto result = ZT_Node_processVirtualNetworkFrame(
				node, nullptr, now, network, mac, reply.destination, reply.type, 0, reply.payload.data(),
				static_cast<unsigned>(reply.payload.size()), deadline);
			if (result != ZT_RESULT_OK && result != ZT_RESULT_OK_IGNORED) {
				return false;
			}
		}
		return true;
	}
};

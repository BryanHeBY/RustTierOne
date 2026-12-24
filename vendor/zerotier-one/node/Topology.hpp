/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 *
 * (c) ZeroTier, Inc.
 * https://www.zerotier.com/
 */

#ifndef ZT_TOPOLOGY_HPP
#define ZT_TOPOLOGY_HPP

#include "../include/ZeroTierOne.h"
#include "Address.hpp"
#include "Hashtable.hpp"
#include "Identity.hpp"
#include "InetAddress.hpp"
#include "Mutex.hpp"
#include "Path.hpp"
#include "Peer.hpp"
#include "World.hpp"

#include <algorithm>
#include <atomic>
#include <map>
#include <memory>
#include <stdio.h>
#include <utility>
#include <vector>

namespace ZeroTier {

class RuntimeEnvironment;

// Zero denotes an ordinary, authenticated path even when the prefix has an MTU override.
inline constexpr bool trustedPathIdsMatch(uint64_t configured, uint64_t received)
{
	return configured != 0 && configured == received;
}

static_assert(! trustedPathIdsMatch(0, 0), "An MTU-only path must require authentication");
static_assert(trustedPathIdsMatch(1, 1), "An explicit matching trusted path must remain valid");

/**
 * Database of network topology
 */
class Topology {
  public:
	Topology(const RuntimeEnvironment* renv, void* tPtr);
	~Topology();

	/**
	 * Add a peer to database
	 *
	 * This will not replace existing peers. In that case the existing peer
	 * record is returned.
	 *
	 * @param tPtr Thread pointer to be handed through to any callbacks called as a result of this call
	 * @param peer Peer to add
	 * @return New or existing peer (should replace 'peer')
	 */
	SharedPtr<Peer> addPeer(void* tPtr, const SharedPtr<Peer>& peer);

	/**
	 * Get a peer from its address
	 *
	 * @param tPtr Thread pointer to be handed through to any callbacks called as a result of this call
	 * @param zta ZeroTier address of peer
	 * @return Peer or NULL if not found
	 */
	SharedPtr<Peer> getPeer(void* tPtr, const Address& zta);

	/**
	 * @param tPtr Thread pointer to be handed through to any callbacks called as a result of this call
	 * @param zta ZeroTier address of peer
	 * @return Identity or NULL identity if not found
	 */
	Identity getIdentity(void* tPtr, const Address& zta);

	/**
	 * Get a peer only if it is presently in memory (no disk cache)
	 *
	 * This also does not update the lastUsed() time for peers, which means
	 * that it won't prevent them from falling out of RAM. This is currently
	 * used in the Cluster code to update peer info without forcing all peers
	 * across the entire cluster to remain in memory cache.
	 *
	 * @param zta ZeroTier address
	 */
	inline SharedPtr<Peer> getPeerNoCache(const Address& zta)
	{
		Mutex::Lock _l(_peers_m);
		const SharedPtr<Peer>* const ap = _peers.get(zta);
		if (ap) {
			return *ap;
		}
		return SharedPtr<Peer>();
	}

	/**
	 * Get a Path object for a given local and remote physical address, creating if needed
	 *
	 * @param l Local socket
	 * @param r Remote address
	 * @return Pointer to canonicalized Path object
	 */
	inline SharedPtr<Path> getPath(const int64_t l, const InetAddress& r)
	{
		Mutex::Lock _l(_paths_m);
		SharedPtr<Path>& p = _paths[Path::HashKey(l, r)];
		if (! p) {
			p.set(new Path(l, r));
		}
		return p;
	}

	inline unsigned int knownPathMtu(int64_t localSocket, const InetAddress& remote)
	{
		Mutex::Lock lock(_paths_m);
		const auto* path = _paths.get(Path::HashKey(localSocket, remote));
		return path && *path ? (*path)->mtu() : 0;
	}

	/**
	 * Get the current best upstream peer
	 *
	 * @param nwid Network ID or 0 if this is to send something unrelated to a specific network
	 * @return Upstream or NULL if none available
	 */
	SharedPtr<Peer> getUpstreamPeer(const uint64_t nwid);

	/**
	 * @param id Identity to check
	 * @return True if this is a root server or a network preferred relay from one of our networks
	 */
	bool isUpstream(const Identity& id) const;

	/**
	 * @param addr Address to check
	 * @return True if we should accept a world update from this address
	 */
	bool shouldAcceptWorldUpdateFrom(const Address& addr) const;

	/**
	 * @param ztaddr ZeroTier address
	 * @return Peer role for this device
	 */
	ZT_PeerRole role(const Address& ztaddr) const;

	/**
	 * Check for prohibited endpoints
	 *
	 * Right now this returns true if the designated ZT address is a root and if
	 * the IP (IP only, not port) does not equal any of the IPs defined in the
	 * current World. This is an extra little security feature in case root keys
	 * get appropriated or something.
	 *
	 * Otherwise it returns false.
	 *
	 * @param ztaddr ZeroTier address
	 * @param ipaddr IP address
	 * @return True if this ZT/IP pair should not be allowed to be used
	 */
	bool isProhibitedEndpoint(const Address& ztaddr, const InetAddress& ipaddr, int64_t socket) const;

	void replaceMoonEndpoints(const ZT_RustTier_MoonEndpoint* endpoints, size_t count);
	bool hasMoonEndpoint(uint64_t world, const Address& root, const InetAddress& address, int64_t socket) const;
	inline bool hasMoonPreferences() const
	{
		return _hasMoonPreferences.load(std::memory_order_acquire);
	}
	bool isPreferredMoonPath(const Address& root, const Path& path) const;
	bool isMoonRootIdentity(uint64_t world, const Identity& identity) const;

	/**
	 * Gets upstreams to contact and their stable endpoints (if known)
	 *
	 * @param eps Hash table to fill with addresses and their stable endpoints
	 */
	void getRootsToContact(Hashtable<Address, std::vector<InetAddress> >& eps) const;

	/**
	 * @return Vector of active upstream addresses (including roots)
	 */
	inline std::vector<Address> upstreamAddresses() const
	{
		Mutex::Lock _l(_upstreams_m);
		return _upstreamAddresses;
	}

	/**
	 * @return Current moons
	 */
	inline std::vector<World> moons() const
	{
		Mutex::Lock _l(_upstreams_m);
		return _moons;
	}

	uint64_t queryMoonRoots(uint64_t previousRevision, void* user, ZT_RustTier_MoonRootFunction visitor);

	struct MoonAdvertisement {
		uint64_t id;
		uint64_t timestamp;
		bool hasEndpointAttachment;
	};

	inline std::shared_ptr<const std::vector<MoonAdvertisement>> moonAdvertisements() const
	{
		Mutex::Lock _l(_upstreams_m);
		return _moonAdvertisements;
	}

	/**
	 * @return Current planet
	 */
	inline World planet() const
	{
		Mutex::Lock _l(_upstreams_m);
		return _planet;
	}

	/**
	 * @return Current planet's world ID
	 */
	inline uint64_t planetWorldId() const
	{
		return _planet.id();   // safe to read without lock, and used from within eachPeer() so don't lock
	}

	/**
	 * @return Current planet's world timestamp
	 */
	inline uint64_t planetWorldTimestamp() const
	{
		return _planet.timestamp();	  // safe to read without lock, and used from within eachPeer() so don't lock
	}

	/**
	 * Validate new world and update if newer and signature is okay
	 *
	 * @param tPtr Thread pointer to be handed through to any callbacks called as a result of this call
	 * @param newWorld A new or updated planet or moon to learn
	 * @param alwaysAcceptNew If true, always accept new moons even if we're not waiting for one
	 * @return True if it was valid and newer than current (or totally new for moons)
	 */
	bool addWorld(void* tPtr, const World& newWorld, bool alwaysAcceptNew);

	/**
	 * Add a moon
	 *
	 * This loads it from moons.d if present, and if not adds it to
	 * a list of moons that we want to contact.
	 *
	 * @param id Moon ID
	 * @param seed If non-NULL, an address of any member of the moon to contact
	 */
	void addMoon(void* tPtr, const uint64_t id, const Address& seed);

	/**
	 * Remove a moon
	 *
	 * @param tPtr Thread pointer to be handed through to any callbacks called as a result of this call
	 * @param id Moon's world ID
	 */
	void removeMoon(void* tPtr, const uint64_t id);

	/**
	 * Clean and flush database
	 */
	void doPeriodicTasks(void* tPtr, int64_t now);

	/**
	 * @param now Current time
	 * @return Number of peers with active direct paths
	 */
	inline unsigned long countActive(int64_t now) const
	{
		unsigned long cnt = 0;
		Mutex::Lock _l(_peers_m);
		Hashtable<Address, SharedPtr<Peer> >::Iterator i(const_cast<Topology*>(this)->_peers);
		Address* a = (Address*)0;
		SharedPtr<Peer>* p = (SharedPtr<Peer>*)0;
		while (i.next(a, p)) {
			const SharedPtr<Path> pp((*p)->getAppropriatePath(now, false));
			if (pp) {
				++cnt;
			}
		}
		return cnt;
	}

	/**
	 * Apply a function or function object to all peers
	 *
	 * @param f Function to apply
	 * @tparam F Function or function object type
	 */
	template <typename F> inline void eachPeer(F f)
	{
		Mutex::Lock _l(_peers_m);
		Hashtable<Address, SharedPtr<Peer> >::Iterator i(_peers);
		Address* a = (Address*)0;
		SharedPtr<Peer>* p = (SharedPtr<Peer>*)0;
		while (i.next(a, p)) {
			f(*this, *((const SharedPtr<Peer>*)p));
		}
	}

	/**
	 * @return All currently active peers by address (unsorted)
	 */
	inline std::vector<std::pair<Address, SharedPtr<Peer> > > allPeers() const
	{
		Mutex::Lock _l(_peers_m);
		return _peers.entries();
	}

	/**
	 * @return True if I am a root server in a planet or moon
	 */
	inline bool amUpstream() const
	{
		return _amUpstream;
	}

	/**
	 * Get info about a path
	 *
	 * The supplied result variables are not modified if no special config info is found.
	 *
	 * @param physicalAddress Physical endpoint address
	 * @param mtu Variable set to MTU
	 * @param trustedPathId Variable set to trusted path ID
	 */
	inline void getOutboundPathInfo(const InetAddress& physicalAddress, unsigned int& mtu, uint64_t& trustedPathId)
	{
		bool matchedTrust = false;
		bool matchedMtu = false;
		unsigned int mtuPrefix = 0;
		for (unsigned int i = 0; i < _numConfiguredPhysicalPaths; ++i) {
			const auto& entry = _physicalPathConfig[i];
			if (! entry.first.containsAddress(physicalAddress)) {
				continue;
			}
			// Retain the original first-match trust policy. MTU overrides are independent.
			if (! matchedTrust) {
				trustedPathId = entry.second.trustedPathId;
				matchedTrust = true;
			}
			const unsigned int bits = entry.first.netmaskBits();
			if (entry.second.mtu > 0 && (! matchedMtu || bits > mtuPrefix)) {
				mtu = entry.second.mtu;
				mtuPrefix = bits;
				matchedMtu = true;
			}
		}
	}

	/**
	 * Get the payload MTU for an outbound physical path (returns default if not configured)
	 *
	 * @param physicalAddress Physical endpoint address
	 * @return MTU
	 */
	inline unsigned int getOutboundPathMtu(const InetAddress& physicalAddress, unsigned int linkMtu, uint64_t& trustedPathId)
	{
		unsigned int mtu = 0;
		getOutboundPathInfo(physicalAddress, mtu, trustedPathId);
		if (linkMtu) {
			mtu = mtu ? std::min(mtu, linkMtu) : linkMtu;
		}
		return std::min<unsigned int>(mtu ? mtu : ZT_DEFAULT_PHYSMTU, ZT_MAX_PHYSMTU);
	}

	inline unsigned int getOutboundPathMtu(const InetAddress& physicalAddress, unsigned int linkMtu)
	{
		uint64_t unusedTrust = 0;
		return getOutboundPathMtu(physicalAddress, linkMtu, unusedTrust);
	}

	inline void clampPathMtu(int64_t localSocket, const InetAddress& addr, uint16_t mtu)
	{
		Mutex::Lock _l(_paths_m);
		if (localSocket >= 0) {
			const SharedPtr<Path>* p = _paths.get(Path::HashKey(localSocket, addr));
			if (p && *p) {
				(*p)->clampMtu(mtu);
			}
			return;
		}
		Hashtable<Path::HashKey, SharedPtr<Path> >::Iterator i(_paths);
		Path::HashKey* k = (Path::HashKey*)0;
		SharedPtr<Path>* p = (SharedPtr<Path>*)0;
		while (i.next(k, p)) {
			if (*p && (*p)->address() == addr) {
				(*p)->clampMtu(mtu);
			}
		}
	}

	/**
	 * Get the outbound trusted path ID for a physical address, or 0 if none
	 *
	 * @param physicalAddress Physical address to which we are sending the packet
	 * @return Trusted path ID or 0 if none (0 is not a valid trusted path ID)
	 */
	inline uint64_t getOutboundPathTrust(const InetAddress& physicalAddress)
	{
		for (unsigned int i = 0, j = _numConfiguredPhysicalPaths; i < j; ++i) {
			if (_physicalPathConfig[i].first.containsAddress(physicalAddress)) {
				return _physicalPathConfig[i].second.trustedPathId;
			}
		}
		return 0;
	}

	/**
	 * Check whether in incoming trusted path marked packet is valid
	 *
	 * @param physicalAddress Originating physical address
	 * @param trustedPathId Trusted path ID from packet (from MAC field)
	 */
	inline bool shouldInboundPathBeTrusted(const InetAddress& physicalAddress, const uint64_t trustedPathId)
	{
		for (unsigned int i = 0, j = _numConfiguredPhysicalPaths; i < j; ++i) {
			if (trustedPathIdsMatch(_physicalPathConfig[i].second.trustedPathId, trustedPathId) && (_physicalPathConfig[i].first.containsAddress(physicalAddress))) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Set or clear physical path configuration (called via Node::setPhysicalPathConfiguration)
	 */
	inline void setPhysicalPathConfiguration(const struct sockaddr_storage* pathNetwork, const ZT_PhysicalPathConfiguration* pathConfig)
	{
		if (! pathNetwork) {
			_numConfiguredPhysicalPaths = 0;
		}
		else {
			std::map<InetAddress, ZT_PhysicalPathConfiguration> cpaths;
			for (unsigned int i = 0, j = _numConfiguredPhysicalPaths; i < j; ++i) {
				cpaths[_physicalPathConfig[i].first] = _physicalPathConfig[i].second;
			}

			if (pathConfig) {
				cpaths[InetAddress(*pathNetwork)] = normalizedPhysicalPath(*pathConfig);
			}
			else {
				cpaths.erase(*(reinterpret_cast<const InetAddress*>(pathNetwork)));
			}

			storePhysicalPaths(cpaths);
		}
	}

	inline bool replacePhysicalPaths(const ZT_RustTier_PhysicalPath* paths, size_t count)
	{
		std::map<InetAddress, ZT_PhysicalPathConfiguration> configured;
		for (size_t i = 0; i < count; ++i) {
			const InetAddress network(paths[i].network);
			if ((! network.isV4() && ! network.isV6()) || (network.netmaskBits() > (network.isV4() ? 32U : 128U))) {
				return false;
			}
			configured[network] = normalizedPhysicalPath(paths[i].configuration);
		}
		storePhysicalPaths(configured);
		return true;
	}

  private:
	static inline ZT_PhysicalPathConfiguration normalizedPhysicalPath(ZT_PhysicalPathConfiguration config)
	{
		if (config.mtu <= 0) {
			config.mtu = 0;
		}
		else if (config.mtu < ZT_MIN_PHYSMTU) {
			config.mtu = ZT_MIN_PHYSMTU;
		}
		else if (config.mtu > ZT_MAX_PHYSMTU) {
			config.mtu = ZT_MAX_PHYSMTU;
		}
		return config;
	}

	inline void storePhysicalPaths(const std::map<InetAddress, ZT_PhysicalPathConfiguration>& configured)
	{
		unsigned int count = 0;
		for (const auto& entry : configured) {
			if (count == ZT_MAX_CONFIGURABLE_PATHS) {
				break;
			}
			_physicalPathConfig[count++] = entry;
		}
		_numConfiguredPhysicalPaths = count;
	}

	Identity _getIdentity(void* tPtr, const Address& zta);
	void _memoizeUpstreams(void* tPtr);
	void _memoizeMoonAdvertisements();
	void _memoizeMoonPreferences();
	void _savePeer(void* tPtr, const SharedPtr<Peer>& peer);
	bool _hasMoonRoot(uint64_t world, const Address& root) const;

	struct MoonEndpoint {
		uint64_t world;
		Address root;
		InetAddress address;
		int64_t socket;
		bool preferred;
	};

	const RuntimeEnvironment* const RR;

	std::pair<InetAddress, ZT_PhysicalPathConfiguration> _physicalPathConfig[ZT_MAX_CONFIGURABLE_PATHS];
	volatile unsigned int _numConfiguredPhysicalPaths;

	Hashtable<Address, SharedPtr<Peer> > _peers;
	Mutex _peers_m;

	Hashtable<Path::HashKey, SharedPtr<Path> > _paths;
	Mutex _paths_m;

	World _planet;
	std::vector<World> _moons;
	uint64_t _moonRootRevision = 1;
	std::vector<MoonEndpoint> _moonEndpoints;
	// The preference lock is independent of upstream and peer path locks.
	std::atomic<bool> _hasMoonPreferences { false };
	std::vector<MoonEndpoint> _moonPreferences;
	mutable Mutex _moonPreferences_m;
	std::vector<std::pair<uint64_t, Address> > _moonSeeds;
	std::shared_ptr<const std::vector<MoonAdvertisement>> _moonAdvertisements = std::make_shared<const std::vector<MoonAdvertisement>>();
	std::vector<Address> _upstreamAddresses;
	bool _amUpstream;
	Mutex _upstreams_m;	  // locks worlds, upstream info, moon info, etc.
};

}	// namespace ZeroTier

#endif

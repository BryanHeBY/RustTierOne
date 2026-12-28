/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

#ifndef ZT_OWNED_IP_PERMIT_HPP
#define ZT_OWNED_IP_PERMIT_HPP

#include "FrameAuthorization.hpp"

#include <atomic>
#include <cstdint>
#include <cstring>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <utility>

namespace ZeroTier {

/**
 * Shared revocation gate per virtual network for hosted owned-IP ingress and
 * service replies. Writers only call try_lock_shared() and never acquire
 * Network locks while holding the shared lock.
 */
struct OwnedIpGate {
	std::shared_mutex mutex;
	// Odd epochs permit live flows; even epochs mean inactive or revoked.
	std::atomic<uint64_t> flowEpoch { 0 };
	std::shared_ptr<std::atomic<bool>> nodeAlive;

	explicit OwnedIpGate(std::shared_ptr<std::atomic<bool>> alive) : nodeAlive(std::move(alive))
	{
	}

	uint64_t ensureActive()
	{
		uint64_t current = flowEpoch.load(std::memory_order_acquire);
		while ((current & 1ULL) == 0) {
			const uint64_t next = current + 1;
			if (flowEpoch.compare_exchange_weak(current, next, std::memory_order_acq_rel, std::memory_order_acquire)) {
				return next;
			}
		}
		return current;
	}

	void invalidate(bool active)
	{
		uint64_t current = flowEpoch.load(std::memory_order_relaxed);
		uint64_t next = 0;
		do {
			next = ((current + 2) & ~uint64_t(1)) | (active ? 1ULL : 0ULL);
		} while (! flowEpoch.compare_exchange_weak(current, next, std::memory_order_acq_rel, std::memory_order_relaxed));
		std::unique_lock<std::shared_mutex> fence(mutex);
		(void)fence;
	}
};

/**
 * Immutable receipt issued when an authenticated peer IPv4 packet is admitted
 * by hosted owned-IP ingress.
 */
struct OwnedIpPermit {
	std::atomic<uint32_t> refs { 1 };
	uint64_t network = 0;
	uint64_t controller = 0;
	uint64_t member = 0;
	uint64_t receiver = 0;
	uint8_t source[4] = {};
	uint8_t destination[4] = {};
	bool usesManagedRoute = false;
	uint64_t configRevision = 0;
	FrameAuthorization frameAuth;
	std::shared_ptr<OwnedIpGate> gate;
	uint64_t flowEpoch = 0;

	OwnedIpPermit* retain()
	{
		refs.fetch_add(1, std::memory_order_relaxed);
		return this;
	}

	void drop()
	{
		if (refs.fetch_sub(1, std::memory_order_acq_rel) == 1) {
			delete this;
		}
	}

	bool nodeIsAlive() const
	{
		return gate && gate->nodeAlive && gate->nodeAlive->load(std::memory_order_acquire);
	}

	bool flowIsCurrent() const
	{
		return nodeIsAlive() && (flowEpoch & 1ULL) != 0 && gate->flowEpoch.load(std::memory_order_acquire) == flowEpoch;
	}

	bool acquireIngress() const
	{
		if (! nodeIsAlive() || ! frameAuth.valid()) {
			return false;
		}
		if (! gate->mutex.try_lock_shared()) {
			return false;
		}
		if (! nodeIsAlive() || ! frameAuth.valid()) {
			gate->mutex.unlock_shared();
			return false;
		}
		return true;
	}

	bool acquireFlow() const
	{
		if (! flowIsCurrent()) {
			return false;
		}
		if (! gate->mutex.try_lock_shared()) {
			return false;
		}
		if (! flowIsCurrent()) {
			gate->mutex.unlock_shared();
			return false;
		}
		return true;
	}

	void release() const
	{
		if (gate) {
			gate->mutex.unlock_shared();
		}
	}
};

}	// namespace ZeroTier

#endif

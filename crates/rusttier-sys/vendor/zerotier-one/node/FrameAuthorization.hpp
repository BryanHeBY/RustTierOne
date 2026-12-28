/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

#ifndef ZT_FRAME_AUTHORIZATION_HPP
#define ZT_FRAME_AUTHORIZATION_HPP

#include <atomic>
#include <cstdint>
#include <memory>

namespace ZeroTier {

// A queued frame shares only its authorization epoch, so it cannot keep the
// network port alive or acquire network locks during a retry.
struct FrameAuthorization {
	std::shared_ptr<std::atomic<uint64_t>> current;
	uint64_t epoch = 0;
	// A hosted reply also needs a host lease supplied only during its
	// synchronous wire callbacks. The native retry queue cannot retain it.
	bool immediateOnly = false;

	bool valid() const
	{
		return (epoch & 1) && current && current->load() == epoch;
	}
};

}	// namespace ZeroTier
#endif

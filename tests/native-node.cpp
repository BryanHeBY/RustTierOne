// Exercise native node initialization and state handling with a local host fixture.

#include "node/Node.hpp"

#include <cassert>
#include <stdexcept>

namespace {

struct Host {
	bool failPlanetRead = false;

	static int load(ZT_Node*, void* user, void*, ZT_StateObjectType type, const uint64_t[2], void*, unsigned int)
	{
		if (type == ZT_STATE_OBJECT_PLANET && static_cast<Host*>(user)->failPlanetRead) {
			throw std::runtime_error("injected topology initialization failure");
		}
		return -1;
	}

	static void save(ZT_Node*, void*, void*, ZT_StateObjectType, const uint64_t[2], const void*, int) {}
	static void event(ZT_Node*, void*, void*, ZT_Event, const void*) {}

	ZT_ResultCode start(ZT_Node** node)
	{
		ZT_Node_Config config{};
		ZT_Node_Callbacks callbacks{};
		callbacks.stateGetFunction = load;
		callbacks.statePutFunction = save;
		callbacks.eventCallback = event;
		return ZT_Node_new(node, &config, this, nullptr, &callbacks, 1000);
	}
};

void nodeInitializationRecoversFromTopologyFailure()
{
	Host host;
	ZT_Node* node = nullptr;
	host.failPlanetRead = true;
	assert(host.start(&node) == ZT_RESULT_FATAL_ERROR_DATA_STORE_FAILED);
	assert(node == nullptr);
	host.failPlanetRead = false;
	assert(host.start(&node) == ZT_RESULT_OK);
	assert(node != nullptr);
	ZT_Node_delete(node);
}

}

int main()
{
	nodeInitializationRecoversFromTopologyFailure();
}

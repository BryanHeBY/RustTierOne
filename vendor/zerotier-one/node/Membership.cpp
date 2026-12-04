/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 *
 * (c) ZeroTier, Inc.
 * https://www.zerotier.com/
 */

#include "Membership.hpp"

#include "Constants.hpp"
#include "Node.hpp"
#include "Packet.hpp"
#include "Peer.hpp"
#include "RuntimeEnvironment.hpp"
#include "Switch.hpp"
#include "Topology.hpp"
#include "Trace.hpp"

#include <algorithm>

namespace ZeroTier {

Membership::Membership() : _lastUpdatedMulticast(0), _lastPushedCredentials(0), _remoteTags(4), _remoteCaps(4), _remoteCoos(4)
{
}

void Membership::pushCredentials(const RuntimeEnvironment* RR, void* tPtr, const int64_t now, const Address& peerAddress, const NetworkConfig& nconf)
{
	const Capability* sendCaps[ZT_MAX_NETWORK_CAPABILITIES];
	unsigned int sendCapCount = 0;
	for (unsigned int c = 0; c < nconf.capabilityCount; ++c) {
		sendCaps[sendCapCount++] = &(nconf.capabilities[c]);
	}

	const Tag* sendTags[ZT_MAX_NETWORK_TAGS];
	unsigned int sendTagCount = 0;
	for (unsigned int t = 0; t < nconf.tagCount; ++t) {
		sendTags[sendTagCount++] = &(nconf.tags[t]);
	}

	const CertificateOfOwnership* sendCoos[ZT_MAX_CERTIFICATES_OF_OWNERSHIP];
	unsigned int sendCooCount = 0;
	for (unsigned int c = 0; c < nconf.certificateOfOwnershipCount; ++c) {
		sendCoos[sendCooCount++] = &(nconf.certificatesOfOwnership[c]);
	}

	unsigned int capPtr = 0;
	unsigned int tagPtr = 0;
	unsigned int cooPtr = 0;
	bool sendCom = (bool)(nconf.com);
	while ((capPtr < sendCapCount) || (tagPtr < sendTagCount) || (cooPtr < sendCooCount) || (sendCom)) {
		Packet outp(peerAddress, RR->identity.address(), Packet::VERB_NETWORK_CREDENTIALS);

		if (sendCom) {
			sendCom = false;
			nconf.com.serialize(outp);
		}
		outp.append((uint8_t)0x00);

		const unsigned int capCountAt = outp.size();
		outp.addSize(2);
		unsigned int thisPacketCapCount = 0;
		while ((capPtr < sendCapCount) && ((outp.size() + sizeof(Capability) + 16) < ZT_PROTO_MAX_PACKET_LENGTH)) {
			sendCaps[capPtr++]->serialize(outp);
			++thisPacketCapCount;
		}
		outp.setAt(capCountAt, (uint16_t)thisPacketCapCount);

		const unsigned int tagCountAt = outp.size();
		outp.addSize(2);
		unsigned int thisPacketTagCount = 0;
		while ((tagPtr < sendTagCount) && ((outp.size() + sizeof(Tag) + 16) < ZT_PROTO_MAX_PACKET_LENGTH)) {
			sendTags[tagPtr++]->serialize(outp);
			++thisPacketTagCount;
		}
		outp.setAt(tagCountAt, (uint16_t)thisPacketTagCount);

		// No revocations, these propagate differently
		outp.append((uint16_t)0);

		const unsigned int cooCountAt = outp.size();
		outp.addSize(2);
		unsigned int thisPacketCooCount = 0;
		while ((cooPtr < sendCooCount) && ((outp.size() + sizeof(CertificateOfOwnership) + 16) < ZT_PROTO_MAX_PACKET_LENGTH)) {
			sendCoos[cooPtr++]->serialize(outp);
			++thisPacketCooCount;
		}
		outp.setAt(cooCountAt, (uint16_t)thisPacketCooCount);

		outp.compress();
		RR->sw->send(tPtr, outp, true, nconf.networkId, ZT_QOS_NO_FLOW);
		Metrics::pkt_network_credentials_out++;
	}

	_lastPushedCredentials = now;
}

Membership::AddCredentialResult Membership::addCredential(const RuntimeEnvironment* RR, void* tPtr, const NetworkConfig& nconf, const CertificateOfMembership& com)
{
	const int64_t newts = com.timestamp();
	if (newts <= comRevocationThreshold()) {
		RR->t->credentialRejected(tPtr, com, "revoked");
		return ADD_REJECTED;
	}

	const int64_t oldts = _com.timestamp();
	if (newts < oldts) {
		RR->t->credentialRejected(tPtr, com, "old");
		return ADD_REJECTED;
	}
	if (_com == com) {
		return ADD_ACCEPTED_REDUNDANT;
	}

	switch (com.verify(RR, tPtr)) {
		default:
			RR->t->credentialRejected(tPtr, com, "invalid");
			return ADD_REJECTED;
		case 0:
			// printf("%.16llx %.10llx replacing COM %lld with %lld\n", com.networkId(), com.issuedTo().toInt(), _com.timestamp(), com.timestamp()); fflush(stdout);
			_com = com;
			return ADD_ACCEPTED_NEW;
		case 1:
			return ADD_DEFERRED_FOR_WHOIS;
	}
}

// Template out addCredential() for many cred types to avoid copypasta
template <typename C>
static Membership::AddCredentialResult _addCredImpl(Hashtable<uint32_t, C>& remoteCreds, const Membership::RevocationThresholds* thresholds, const RuntimeEnvironment* RR, void* tPtr, const NetworkConfig& nconf, const C& cred)
{
	const int64_t* const rt = thresholds ? thresholds->threshold(C::credentialType(), cred.id()) : nullptr;
	if ((rt) && (*rt >= cred.timestamp())) {
		RR->t->credentialRejected(tPtr, cred, "revoked");
		return Membership::ADD_REJECTED;
	}

	C* rc = remoteCreds.get(cred.id());
	if (rc) {
		if (rc->timestamp() > cred.timestamp()) {
			RR->t->credentialRejected(tPtr, cred, "old");
			return Membership::ADD_REJECTED;
		}
		if (*rc == cred) {
			return Membership::ADD_ACCEPTED_REDUNDANT;
		}
	}

	switch (cred.verify(RR, tPtr)) {
		default:
			RR->t->credentialRejected(tPtr, cred, "invalid");
			return Membership::ADD_REJECTED;
		case 0:
			if (! rc) {
				rc = &(remoteCreds[cred.id()]);
			}
			*rc = cred;
			return Membership::ADD_ACCEPTED_NEW;
		case 1:
			return Membership::ADD_DEFERRED_FOR_WHOIS;
	}
}

Membership::AddCredentialResult Membership::addCredential(const RuntimeEnvironment* RR, void* tPtr, const NetworkConfig& nconf, const Tag& tag)
{
	return _addCredImpl<Tag>(_remoteTags, _thresholds, RR, tPtr, nconf, tag);
}
Membership::AddCredentialResult Membership::addCredential(const RuntimeEnvironment* RR, void* tPtr, const NetworkConfig& nconf, const Capability& cap)
{
	return _addCredImpl<Capability>(_remoteCaps, _thresholds, RR, tPtr, nconf, cap);
}
Membership::AddCredentialResult Membership::addCredential(const RuntimeEnvironment* RR, void* tPtr, const NetworkConfig& nconf, const CertificateOfOwnership& coo)
{
	return _addCredImpl<CertificateOfOwnership>(_remoteCoos, _thresholds, RR, tPtr, nconf, coo);
}

const int64_t* Membership::RevocationThresholds::threshold(Credential::Type type, const uint32_t id) const
{
	const auto found = byCredential.find(credentialKey(type, id));
	return found == byCredential.end() ? nullptr : &found->second;
}

Membership::AddCredentialResult Membership::RevocationThresholds::recordVerified(const Revocation& rev)
{
	int64_t* value;
	switch (rev.type()) {
		case Credential::CREDENTIAL_TYPE_COM:
			value = &com;
			break;
		case Credential::CREDENTIAL_TYPE_CAPABILITY:
		case Credential::CREDENTIAL_TYPE_TAG:
		case Credential::CREDENTIAL_TYPE_COO:
			if (rev.threshold() <= 0) {
				return ADD_ACCEPTED_REDUNDANT;
			}
			value = &byCredential[credentialKey(rev.type(), rev.credentialId())];
			break;
		default:
			return ADD_REJECTED;
	}
	if (rev.threshold() <= *value) {
		return ADD_ACCEPTED_REDUNDANT;
	}
	*value = rev.threshold();
	return ADD_ACCEPTED_NEW;
}

void Membership::clean(const int64_t now, const NetworkConfig& nconf)
{
	_cleanCredImpl<Tag>(nconf, _remoteTags);
	_cleanCredImpl<Capability>(nconf, _remoteCaps);
	_cleanCredImpl<CertificateOfOwnership>(nconf, _remoteCoos);
}

}	// namespace ZeroTier

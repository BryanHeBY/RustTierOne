package org.rusttier.android

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.rusttier.android.ui.PortForwardConfig
import org.rusttier.android.ui.PortForwardProtocol
import org.rusttier.android.ui.PortForwardRule

class PortForwardingDaemonMappingTest {
    @Test
    fun mapsDaemonStatusAndEncodesConfigJson() {
        val raw = JSONObject(
            """
            {
              "enabled": true,
              "allowedSources": ["10.244.4.0/24"],
              "rules": [
                {
                  "protocol": "both",
                  "listenPort": 31022,
                  "listenPortEnd": 31023,
                  "targetAddress": "10.10.4.20",
                  "targetPort": 22000,
                  "enabled": true,
                  "label": "ssh"
                }
              ],
              "active": {
                "active": true,
                "activeListeners": 4,
                "boundEndpoints": [
                  { "interface": "ztaaaaaaab", "address": "10.244.4.55" }
                ],
                "ruleErrors": [],
                "warnings": ["sample warning"],
                "lastError": null
              }
            }
            """.trimIndent(),
        )
        val mapped = DaemonMappers.mapPortForwardingStatus(raw)
        assertTrue(mapped.supported)
        assertTrue(mapped.config.enabled)
        assertEquals(listOf("10.244.4.0/24"), mapped.config.allowedSources)
        assertEquals(1, mapped.config.rules.size)
        val rule = mapped.config.rules.single()
        assertEquals(PortForwardProtocol.Both, rule.protocol)
        assertEquals(31022, rule.listenPort)
        assertEquals(31023, rule.listenPortEnd)
        assertEquals("10.10.4.20", rule.targetAddress)
        assertEquals(22000, rule.targetPort)
        assertEquals("ssh", rule.label)
        assertTrue(mapped.active.active)
        assertEquals(4, mapped.active.activeListeners)
        assertEquals("ztaaaaaaab", mapped.active.boundEndpoints.single().interfaceName)
        assertEquals("10.244.4.55", mapped.active.boundEndpoints.single().address)
        assertEquals(listOf("sample warning"), mapped.active.warnings)
        assertEquals(null, mapped.active.lastError)

        val encoded = DaemonMappers.encodePortForwardingConfig(
            PortForwardConfig(
                enabled = false,
                allowedSources = emptyList(),
                rules = listOf(
                    PortForwardRule(
                        protocol = PortForwardProtocol.Tcp,
                        listenPort = 31222,
                        listenPortEnd = 31222,
                        targetAddress = "127.0.0.1",
                        targetPort = 30022,
                        enabled = true,
                        label = "",
                    ),
                ),
            ),
        )
        assertFalse(encoded.getBoolean("enabled"))
        assertEquals(0, encoded.getJSONArray("allowedSources").length())
        val encodedRule = encoded.getJSONArray("rules").getJSONObject(0)
        assertEquals("tcp", encodedRule.getString("protocol"))
        assertFalse(encodedRule.has("listenPortEnd"))
        assertFalse(encodedRule.has("label"))
    }
}

package org.slopworks.warren.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.slopworks.warren.agent.AgentConfig
import org.slopworks.warren.agent.Endpoint
import org.slopworks.warren.agent.Ipv4
import org.slopworks.warren.agent.Pairs
import org.slopworks.warren.agent.Peer
import org.slopworks.warren.agent.Prefix
import org.slopworks.warren.agent.Profile
import org.slopworks.warren.agent.RelayConfig
import java.util.Base64

class TunnelSessionPolicyTest {
    private val privKey = "a".repeat(64)
    private val hubPubKeyHex = "b".repeat(64)
    private val hubPubKeyB64 = Base64.getEncoder().encodeToString(ByteArray(32) { 0xbb.toByte() })
    private val rotatedPubKeyHex = "c".repeat(64)
    private val resolved = Endpoint("198.51.100.10", 51820)

    private fun bootstrapProfile(requiresEncryption: Boolean = true, keepalive: Int = 25): Profile {
        val wire = buildString {
            appendLine("version=42")
            appendLine("device_id=7")
            appendLine("name=Pixel")
            appendLine("address=10.77.0.2/16")
            appendLine("control=10.77.0.1:7180")
            appendLine("peer=$hubPubKeyB64 hub.example:51820 10.77.0.0/16 $keepalive")
            if (requiresEncryption) appendLine("e2ee=1")
        }
        val bootstrap = AgentConfig.parse(Pairs.parse(AgentConfig.bootstrapWire(wire)))
        return Profile("https://hub.example", privKey, bootstrap)
    }

    private fun liveProfile(
        hubKey: String = hubPubKeyHex,
        endpoint: Endpoint = Endpoint("hub.example", 51820),
        keepalive: Int = 25,
        hubIps: List<Ipv4> = emptyList(),
    ): Profile {
        val cfg = AgentConfig(
            wire = "",
            version = 42u,
            deviceId = 7u,
            name = "Pixel",
            address = Prefix.parse("10.77.0.2/16"),
            control = Endpoint("10.77.0.1", 7180),
            hub = Peer(hubKey, endpoint, listOf(Prefix.parse("10.77.0.0/16")), keepalive),
            lan = emptyList(),
            routePeers = null,
            routePage = null,
            relay = RelayConfig(
                port = 51821,
                secret = "d".repeat(64),
                peers = emptyList(),
                hubIps = hubIps,
            ),
        )
        return Profile("https://hub.example", privKey, cfg)
    }

    @Test
    fun bootstrapEncryptedProfileMatchesPostPollHubSpecWhenHubIpsAreEmpty() {
        val before = hubPeerSpec(bootstrapProfile(requiresEncryption = true), resolved, Transport.OTHER)
        val after = hubPeerSpec(liveProfile(hubIps = emptyList()), resolved, Transport.OTHER)

        assertEquals(listOf(Prefix.parse("10.77.0.1/32")), before.allowed)
        assertEquals(before, after)
    }

    @Test
    fun hubAllowedIpsUpdateInPlaceWithoutReplacingPeerOrResettingReachability() {
        val before = hubPeerSpec(bootstrapProfile(requiresEncryption = false), resolved, Transport.WIFI)
        val after = hubPeerSpec(
            liveProfile(hubIps = listOf(Ipv4.parse("10.77.0.99"))),
            resolved,
            Transport.WIFI,
        )

        assertFalse(after.needsPeerReplacement(before))
        assertFalse(after.needsReachabilityReset(before))
        val uapi = after.toUapi(replacePeers = false)
        assertFalse(uapi.contains("replace_peers=true"))
        assertTrue(uapi.contains("replace_allowed_ips=true\n"))
        assertTrue(uapi.contains("allowed_ip=10.77.0.1/32\n"))
        assertTrue(uapi.contains("allowed_ip=10.77.0.99/32\n"))
    }

    @Test
    fun hubKeyOrEndpointChangeReplacesPeerAndResetsReachability() {
        val initial = hubPeerSpec(liveProfile(), resolved, Transport.OTHER)

        val newEndpoint = hubPeerSpec(liveProfile(), Endpoint("203.0.113.5", 51820), Transport.OTHER)
        assertTrue(newEndpoint.needsPeerReplacement(initial))
        assertTrue(newEndpoint.needsReachabilityReset(initial))
        val endpointUapi = newEndpoint.toUapi(replacePeers = true)
        assertTrue(endpointUapi.contains("replace_peers=true\n"))
        assertFalse(endpointUapi.contains("replace_allowed_ips=true"))

        val newKey = hubPeerSpec(liveProfile(hubKey = rotatedPubKeyHex), resolved, Transport.OTHER)
        assertTrue(newKey.needsPeerReplacement(initial))
        assertTrue(newKey.needsReachabilityReset(initial))
        val replaceUapi = newKey.toUapi(replacePeers = true)
        assertTrue(replaceUapi.contains("replace_peers=true\n"))
        assertFalse(replaceUapi.contains("replace_allowed_ips=true"))
    }

    @Test
    fun cellularCapsHubKeepaliveForCgnatWhileWifiPreservesServerInterval() {
        assertEquals(
            CELLULAR_MAX_HUB_KEEPALIVE_SECS,
            hubPeerSpec(liveProfile(keepalive = 25), resolved, Transport.OTHER).keepalive,
        )
        assertEquals(10, hubPeerSpec(liveProfile(keepalive = 10), resolved, Transport.OTHER).keepalive)
        assertEquals(0, hubPeerSpec(liveProfile(keepalive = 0), resolved, Transport.OTHER).keepalive)
        assertEquals(25, hubPeerSpec(liveProfile(keepalive = 25), resolved, Transport.WIFI).keepalive)
    }

    @Test
    fun decidePollFailureFailsOverImmediatelyWhenAlternativeEndpointExists() {
        assertEquals(
            PollFailureAction.FAIL_OVER_NOW,
            decidePollFailure(
                first = true,
                failures = 1,
                hasAlternativeEndpoint = true,
                isProtocolError = false,
                nowNanos = 10_000_000_000L,
                lanDeadlineNanos = 0L,
            ),
        )
    }

    @Test
    fun decidePollFailureRetriesInPlaceOnInitialConnectWithoutAlternativeEndpoint() {
        assertEquals(
            PollFailureAction.RETRY_RECOVERING,
            decidePollFailure(
                first = true,
                failures = 1,
                hasAlternativeEndpoint = false,
                isProtocolError = false,
                nowNanos = 10_000_000_000L,
                lanDeadlineNanos = 0L,
            ),
        )
        assertEquals(
            PollFailureAction.EXHAUSTED,
            decidePollFailure(
                first = true,
                failures = 2,
                hasAlternativeEndpoint = false,
                isProtocolError = false,
                nowNanos = 10_000_000_000L,
                lanDeadlineNanos = 0L,
            ),
        )
    }

    @Test
    fun decidePollFailureRidesOutSingleTransientHiccupOnlyWhileLeaseHasHeadroom() {
        val now = 10_000_000_000L
        val healthyDeadline = now + 30_000_000_000L
        assertEquals(
            PollFailureAction.RETRY_SILENTLY,
            decidePollFailure(
                first = false,
                failures = 1,
                hasAlternativeEndpoint = true,
                isProtocolError = false,
                nowNanos = now,
                lanDeadlineNanos = healthyDeadline,
            ),
        )
        assertEquals(
            PollFailureAction.RETRY_RECOVERING,
            decidePollFailure(
                first = false,
                failures = 2,
                hasAlternativeEndpoint = true,
                isProtocolError = false,
                nowNanos = now,
                lanDeadlineNanos = healthyDeadline,
            ),
        )
        assertEquals(
            PollFailureAction.EXHAUSTED,
            decidePollFailure(
                first = false,
                failures = 3,
                hasAlternativeEndpoint = true,
                isProtocolError = false,
                nowNanos = now,
                lanDeadlineNanos = healthyDeadline,
            ),
        )
        // Protocol errors and nearly-expired leases must not silently keep old peer state.
        assertEquals(
            PollFailureAction.RETRY_RECOVERING,
            decidePollFailure(
                first = false,
                failures = 1,
                hasAlternativeEndpoint = false,
                isProtocolError = true,
                nowNanos = now,
                lanDeadlineNanos = healthyDeadline,
            ),
        )
        assertEquals(
            PollFailureAction.RETRY_RECOVERING,
            decidePollFailure(
                first = false,
                failures = 1,
                hasAlternativeEndpoint = false,
                isProtocolError = false,
                nowNanos = now,
                lanDeadlineNanos = now + 500_000_000L,
            ),
        )
    }

    @Test
    fun healthySessionTrackerRequiresContinuousConnectivity() {
        val threshold = 10_000_000_000L
        val tracker = HealthySessionTracker(threshold)

        // Momentary connect followed by 15 s in RECOVERING must NOT count as healthy.
        tracker.onPhase(Phase.CONNECTED, 1_000_000_000L)
        tracker.onPhase(Phase.RECOVERING, 1_500_000_000L)
        assertFalse(tracker.wasHealthy(16_500_000_000L))

        // 12 s of continuous CONNECTED followed by 3 s in RECOVERING DOES count as healthy.
        tracker.resetAttempt()
        tracker.onPhase(Phase.CONNECTED, 1_000_000_000L)
        tracker.onPhase(Phase.RECOVERING, 13_000_000_000L)
        assertTrue(tracker.wasHealthy(16_000_000_000L))

        // Reset clears previous healthy run.
        tracker.resetAttempt()
        assertFalse(tracker.wasHealthy(16_000_000_000L))
    }
}

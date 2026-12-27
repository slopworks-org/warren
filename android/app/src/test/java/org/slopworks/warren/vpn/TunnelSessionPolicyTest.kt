package org.slopworks.warren.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.slopworks.warren.base64Key
import org.slopworks.warren.agent.AgentConfig
import org.slopworks.warren.agent.Endpoint
import org.slopworks.warren.agent.Ipv4
import org.slopworks.warren.agent.Pairs
import org.slopworks.warren.agent.Peer
import org.slopworks.warren.agent.Prefix
import org.slopworks.warren.agent.Profile
import org.slopworks.warren.agent.RelayConfig

class TunnelSessionPolicyTest {
    private val privKey = "a".repeat(64)
    private val hubPubKeyHex = "b".repeat(64)
    private val resolved = Endpoint("198.51.100.10", 51820)

    private fun bootstrapProfile(requiresEncryption: Boolean = true, keepalive: Int = 25): Profile {
        val wire = "version=42\ndevice_id=7\nname=Pixel\naddress=10.77.0.2/16\ncontrol=10.77.0.1:7180\n" +
            "peer=${base64Key(0xbb)} hub.example:51820 10.77.0.0/16 $keepalive\n" +
            if (requiresEncryption) "e2ee=1\n" else ""
        return Profile("https://hub.example", privKey, AgentConfig.parse(Pairs.parse(AgentConfig.bootstrapWire(wire))))
    }

    private fun liveProfile(
        hubKey: String = hubPubKeyHex,
        endpoint: Endpoint = Endpoint("hub.example", 51820),
        keepalive: Int = 25,
        hubIps: List<Ipv4> = emptyList(),
    ) = Profile(
        "https://hub.example", privKey,
        AgentConfig(
            "", 42u, 7u, "Pixel", Prefix.parse("10.77.0.2/16"), Endpoint("10.77.0.1", 7180),
            Peer(hubKey, endpoint, listOf(Prefix.parse("10.77.0.0/16")), keepalive), emptyList(), null, null,
            RelayConfig(51821, "d".repeat(64), emptyList(), hubIps),
        ),
    )

    private fun decideFailure(
        first: Boolean = false,
        failures: Int = 1,
        alt: Boolean = false,
        protocolError: Boolean = false,
        nowNanos: Long = 10_000_000_000L,
        deadlineNanos: Long = 0L,
    ) = decidePollFailure(first, failures, alt, protocolError, nowNanos, deadlineNanos)

    @Test
    fun bootstrapEncryptedProfileMatchesPostPollHubSpecWhenHubIpsAreEmpty() {
        val before = hubPeerSpec(bootstrapProfile(requiresEncryption = true), resolved, Transport.OTHER)
        val after = hubPeerSpec(liveProfile(), resolved, Transport.OTHER)
        assertEquals(listOf(Prefix.parse("10.77.0.1/32")), before.allowed)
        assertEquals(before, after)
    }

    @Test
    fun hubAllowedIpsUpdateInPlaceWithoutReplacingPeerOrResettingReachability() {
        val before = hubPeerSpec(bootstrapProfile(requiresEncryption = false), resolved, Transport.WIFI)
        val after = hubPeerSpec(liveProfile(hubIps = listOf(Ipv4.parse("10.77.0.99"))), resolved, Transport.WIFI)
        assertFalse(after.needsPeerReplacement(before))
        val uapi = after.toUapi(replacePeers = false)
        assertFalse(uapi.contains("replace_peers=true"))
        assertTrue(uapi.contains("replace_allowed_ips=true\n"))
        assertTrue(uapi.contains("allowed_ip=10.77.0.1/32\n"))
        assertTrue(uapi.contains("allowed_ip=10.77.0.99/32\n"))
    }

    @Test
    fun hubKeyOrEndpointChangeReplacesPeerAndResetsReachability() {
        val initial = hubPeerSpec(liveProfile(), resolved, Transport.OTHER)
        for (changed in listOf(
            hubPeerSpec(liveProfile(), Endpoint("203.0.113.5", 51820), Transport.OTHER),
            hubPeerSpec(liveProfile(hubKey = "c".repeat(64)), resolved, Transport.OTHER),
        )) {
            assertTrue(changed.needsPeerReplacement(initial))
            val uapi = changed.toUapi(replacePeers = true)
            assertTrue(uapi.contains("replace_peers=true\n"))
            assertFalse(uapi.contains("replace_allowed_ips=true"))
        }
    }

    @Test
    fun cellularCapsHubKeepaliveForCgnatWhileWifiPreservesServerInterval() {
        assertEquals(CELLULAR_MAX_HUB_KEEPALIVE_SECS, hubPeerSpec(liveProfile(keepalive = 25), resolved, Transport.OTHER).keepalive)
        assertEquals(10, hubPeerSpec(liveProfile(keepalive = 10), resolved, Transport.OTHER).keepalive)
        assertEquals(0, hubPeerSpec(liveProfile(keepalive = 0), resolved, Transport.OTHER).keepalive)
        assertEquals(25, hubPeerSpec(liveProfile(keepalive = 25), resolved, Transport.WIFI).keepalive)
    }

    @Test
    fun decidePollFailureFailsOverImmediatelyWhenAlternativeEndpointExists() {
        assertEquals(PollFailureAction.FAIL_OVER_NOW, decideFailure(first = true, failures = 1, alt = true))
    }

    @Test
    fun decidePollFailureRetriesInPlaceOnInitialConnectWithoutAlternativeEndpoint() {
        assertEquals(PollFailureAction.RETRY_RECOVERING, decideFailure(first = true, failures = 1))
        assertEquals(PollFailureAction.EXHAUSTED, decideFailure(first = true, failures = 2))
    }

    @Test
    fun decidePollFailureRidesOutSingleTransientHiccupOnlyWhileLeaseHasHeadroom() {
        val now = 10_000_000_000L
        val healthy = now + 30_000_000_000L
        assertEquals(PollFailureAction.RETRY_SILENTLY, decideFailure(failures = 1, alt = true, deadlineNanos = healthy))
        assertEquals(PollFailureAction.RETRY_RECOVERING, decideFailure(failures = 2, alt = true, deadlineNanos = healthy))
        assertEquals(PollFailureAction.EXHAUSTED, decideFailure(failures = 3, alt = true, deadlineNanos = healthy))
        assertEquals(PollFailureAction.RETRY_RECOVERING, decideFailure(failures = 1, protocolError = true, deadlineNanos = healthy))
        assertEquals(PollFailureAction.RETRY_RECOVERING, decideFailure(failures = 1, deadlineNanos = now + 500_000_000L))
    }

    @Test
    fun healthySessionTrackerRequiresContinuousConnectivity() {
        val tracker = HealthySessionTracker(10_000_000_000L)
        tracker.onPhase(Phase.CONNECTED, 1_000_000_000L)
        tracker.onPhase(Phase.RECOVERING, 1_500_000_000L)
        assertFalse(tracker.wasHealthy(16_500_000_000L))

        tracker.resetAttempt()
        tracker.onPhase(Phase.CONNECTED, 1_000_000_000L)
        tracker.onPhase(Phase.RECOVERING, 13_000_000_000L)
        assertTrue(tracker.wasHealthy(16_000_000_000L))

        tracker.resetAttempt()
        assertFalse(tracker.wasHealthy(16_000_000_000L))
    }

    @Test
    fun tunnelMtuRespectsTransportAndCarrierLimits() {
        fun snap(t: Transport, mtu: Int) = UnderlaySnapshot("net", t, UnderlayLinks("rmnet0", emptySet(), emptySet(), mtu))
        assertEquals(DEFAULT_TUNNEL_MTU, tunnelMtu(snap(Transport.WIFI, 1500)))
        assertEquals(DEFAULT_TUNNEL_MTU, tunnelMtu(snap(Transport.WIFI, 0)))
        assertEquals(1296, tunnelMtu(snap(Transport.OTHER, 1420)))
        assertEquals(1280, tunnelMtu(snap(Transport.OTHER, 1400)))
        assertEquals(1280, tunnelMtu(snap(Transport.OTHER, 1280)))
        assertEquals(MIN_TUNNEL_MTU, tunnelMtu(snap(Transport.OTHER, 0)))
    }
}

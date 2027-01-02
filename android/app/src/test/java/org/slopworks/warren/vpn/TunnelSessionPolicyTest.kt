package org.slopworks.warren.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.slopworks.warren.base64Key
import org.slopworks.warren.agent.AgentConfig
import org.slopworks.warren.agent.DnsConfig
import org.slopworks.warren.agent.DnsHost
import org.slopworks.warren.agent.EncryptedPeer
import org.slopworks.warren.agent.Endpoint
import org.slopworks.warren.agent.ExternalRoute
import org.slopworks.warren.agent.Ipv4
import org.slopworks.warren.agent.Pairs
import org.slopworks.warren.agent.Peer
import org.slopworks.warren.agent.Prefix
import org.slopworks.warren.agent.Profile
import org.slopworks.warren.agent.RelayConfig
import java.io.IOException
import java.net.BindException
import java.net.ConnectException
import java.net.SocketTimeoutException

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
    fun screenOffRelaxesHubKeepaliveAcrossTransportsWithoutDisablingOrLowering() {
        for ((configured, wifiInteractive, wifiOff, otherInteractive, otherOff) in listOf(
            listOf(25, 25, SCREEN_OFF_HUB_KEEPALIVE_SECS, CELLULAR_MAX_HUB_KEEPALIVE_SECS, SCREEN_OFF_HUB_KEEPALIVE_SECS),
            listOf(0, 0, 0, 0, 0),
            listOf(60, 60, 60, CELLULAR_MAX_HUB_KEEPALIVE_SECS, 60),
            listOf(10, 10, SCREEN_OFF_HUB_KEEPALIVE_SECS, 10, SCREEN_OFF_HUB_KEEPALIVE_SECS),
        )) {
            val profile = liveProfile(keepalive = configured)
            assertEquals("wifi interactive ka=$configured", wifiInteractive, hubPeerSpec(profile, resolved, Transport.WIFI, interactive = true).keepalive)
            assertEquals("wifi screen-off ka=$configured", wifiOff, hubPeerSpec(profile, resolved, Transport.WIFI, interactive = false).keepalive)
            assertEquals("other interactive ka=$configured", otherInteractive, hubPeerSpec(profile, resolved, Transport.OTHER, interactive = true).keepalive)
            assertEquals("other screen-off ka=$configured", otherOff, hubPeerSpec(profile, resolved, Transport.OTHER, interactive = false).keepalive)
        }
    }

    @Test
    fun hubKeepaliveChangeUpdatesInPlaceWithoutReplacingPeer() {
        val profile = liveProfile(keepalive = 25)
        val interactive = hubPeerSpec(profile, resolved, Transport.OTHER, interactive = true)
        val screenOff = hubPeerSpec(profile, resolved, Transport.OTHER, interactive = false)

        assertFalse(screenOff.needsPeerReplacement(interactive))
        val uapi = screenOff.toUapi(replacePeers = false)
        assertFalse(uapi.contains("replace_peers=true"))
        assertTrue(uapi.contains("persistent_keepalive_interval=$SCREEN_OFF_HUB_KEEPALIVE_SECS\n"))
        assertTrue(uapi.contains("replace_allowed_ips=true\n"))
    }

    @Test
    fun inPlaceHubKeepaliveUpdateHandlesTransitionsNoOpsAndPeerReplacements() {
        val lteProfile = liveProfile(keepalive = 25)
        val lteInteractive = hubPeerSpec(lteProfile, resolved, Transport.OTHER, interactive = true)
        assertEquals(CELLULAR_MAX_HUB_KEEPALIVE_SECS, lteInteractive.keepalive)

        val lteToOff = inPlaceHubKeepaliveUpdate(lteInteractive, lteProfile, resolved, Transport.OTHER, interactive = false)
        assertEquals(SCREEN_OFF_HUB_KEEPALIVE_SECS, lteToOff?.keepalive)
        val lteToOn = inPlaceHubKeepaliveUpdate(checkNotNull(lteToOff), lteProfile, resolved, Transport.OTHER, interactive = true)
        assertEquals(CELLULAR_MAX_HUB_KEEPALIVE_SECS, lteToOn?.keepalive)

        val wifiInteractive = hubPeerSpec(lteProfile, resolved, Transport.WIFI, interactive = true)
        assertEquals(25, wifiInteractive.keepalive)
        val wifiToOff = inPlaceHubKeepaliveUpdate(wifiInteractive, lteProfile, resolved, Transport.WIFI, interactive = false)
        assertEquals(SCREEN_OFF_HUB_KEEPALIVE_SECS, wifiToOff?.keepalive)
        val wifiToOn = inPlaceHubKeepaliveUpdate(checkNotNull(wifiToOff), lteProfile, resolved, Transport.WIFI, interactive = true)
        assertEquals(25, wifiToOn?.keepalive)

        // Unchanged keepalive (including disabled keepalive=0 and wifi keepalive>=45) is a no-op.
        assertNull(inPlaceHubKeepaliveUpdate(lteInteractive, lteProfile, resolved, Transport.OTHER, interactive = true))
        val disabledProfile = liveProfile(keepalive = 0)
        val disabledSpec = hubPeerSpec(disabledProfile, resolved, Transport.OTHER, interactive = true)
        assertNull(inPlaceHubKeepaliveUpdate(disabledSpec, disabledProfile, resolved, Transport.OTHER, interactive = false))
        val longWifiProfile = liveProfile(keepalive = 60)
        val longWifiSpec = hubPeerSpec(longWifiProfile, resolved, Transport.WIFI, interactive = true)
        assertNull(inPlaceHubKeepaliveUpdate(longWifiSpec, longWifiProfile, resolved, Transport.WIFI, interactive = false))

        // Endpoint or key changes require peer replacement, so keepalive-only update returns null.
        val movedEndpoint = Endpoint("203.0.113.5", 51820)
        assertNull(inPlaceHubKeepaliveUpdate(lteInteractive, lteProfile, movedEndpoint, Transport.OTHER, interactive = false))
        val rotatedKeyProfile = liveProfile(hubKey = "c".repeat(64), keepalive = 25)
        assertNull(inPlaceHubKeepaliveUpdate(lteInteractive, rotatedKeyProfile, resolved, Transport.OTHER, interactive = false))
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

    @Test
    fun warmInterfaceCacheSeedsFiltersConflictsAndClearsOnIdentityMismatch() {
        val cache = WarmInterfaceCache()
        val routeLan = Prefix.parse("192.168.1.0/24")
        val routeLab = Prefix.parse("10.50.0.0/16")
        val dns = DnsConfig(domain = "warren.internal", hosts = listOf(DnsHost("nas", Ipv4.parse("10.77.0.9"))))
        val rich = Profile(
            "https://hub.example", privKey,
            AgentConfig(
                "", 42u, 7u, "Pixel", Prefix.parse("10.77.0.2/16"), Endpoint("10.77.0.1", 7180),
                Peer(hubPubKeyHex, Endpoint("hub.example", 51820), listOf(Prefix.parse("10.77.0.0/16")), 25),
                emptyList(), null, null,
                RelayConfig(
                    51821, "d".repeat(64), emptyList(), emptyList(),
                    listOf(
                        ExternalRoute(Ipv4.parse("10.77.0.3"), routeLan, "Home"),
                        ExternalRoute(Ipv4.parse("10.77.0.3"), routeLab, "Lab"),
                    ),
                ),
                dns,
            ),
        )
        val bootstrap = bootstrapProfile()

        // Cold cache seeds empty.
        assertEquals(InterfaceConfig(), cache.seed(bootstrap, emptyList(), acceptExternalRoutes = true, acceptDns = true))

        cache.update(rich)

        // Matching identity on cellular seeds both external routes and OS DNS.
        val cellularSeed = cache.seed(bootstrap, emptyList(), acceptExternalRoutes = true, acceptDns = true)
        assertEquals(setOf(routeLan, routeLab), cellularSeed.externalRoutes)
        assertEquals(OsDnsConfig(enabled = true, searchDomain = "warren.internal"), cellularSeed.osDns)
        assertEquals(dns, cellularSeed.cachedDns)
        assertEquals(listOf(routeLan, routeLab), cellularSeed.cachedExternalCidrs)

        // Wi-Fi LAN overlap filters out conflicting external route.
        val wifiSeed = cache.seed(bootstrap, listOf(Prefix.parse("192.168.1.42/24")), acceptExternalRoutes = true, acceptDns = true)
        assertEquals(setOf(routeLab), wifiSeed.externalRoutes)

        // Opt-out preferences suppress OS routes and DNS without wiping cache.
        val optedOut = cache.seed(bootstrap, emptyList(), acceptExternalRoutes = false, acceptDns = false)
        assertEquals(emptySet<Prefix>(), optedOut.externalRoutes)
        assertEquals(OsDnsConfig(), optedOut.osDns)
        assertEquals(OsDnsConfig(enabled = true, searchDomain = "warren.internal"),
            cache.seed(bootstrap, emptyList(), acceptExternalRoutes = true, acceptDns = true).osDns)

        // Identity mismatch clears cache and returns empty.
        val otherServer = Profile("https://other.example", privKey, bootstrap.config)
        assertEquals(InterfaceConfig(), cache.seed(otherServer, emptyList(), acceptExternalRoutes = true, acceptDns = true))
        assertEquals(InterfaceConfig(), cache.seed(bootstrap, emptyList(), acceptExternalRoutes = true, acceptDns = true))

        // Explicit clear (revocation / profile replacement) empties cache.
        cache.update(rich)
        cache.clear()
        assertEquals(InterfaceConfig(), cache.seed(bootstrap, emptyList(), acceptExternalRoutes = true, acceptDns = true))
    }

    @Test
    fun transientTunnelSetupErrorClassificationAndBackoffBudget() {
        class FakeErrno(val code: Int) : Exception("errno=$code")
        val transientErrnos = setOf(103, 101, 99, 113, 13, 22)
        val extract: (Throwable) -> Int? = { (it as? FakeErrno)?.code }

        assertTrue(isTransientTunnelSetupError(BindException("Cannot assign requested address"), transientErrnos, extract))
        assertTrue(isTransientTunnelSetupError(ConnectException("abort").initCause(FakeErrno(103)), transientErrnos, extract))
        assertTrue(isTransientTunnelSetupError(IOException("wrap", IOException("inner", FakeErrno(101))), transientErrnos, extract))
        assertFalse(isTransientTunnelSetupError(ConnectException("refused").initCause(FakeErrno(111)), transientErrnos, extract))
        assertFalse(isTransientTunnelSetupError(SocketTimeoutException("timeout"), transientErrnos, extract))

        val changedAt = 10_000_000_000L
        val withinWindow = changedAt + 500_000_000L
        val afterWindow = changedAt + INTERFACE_SETTLE_WINDOW_NANOS + 1L

        // Backoff progression and hard cap.
        assertEquals(
            listOf(50L, 100L, 150L, 250L, 400L, null),
            (0..5).map { transientSetupRetryDelayMs(first = true, withinWindow, changedAt, it, isTransientError = true) },
        )
        // Post-swap transient errors retry within the settle window, but not after it expires.
        assertEquals(50L, transientSetupRetryDelayMs(first = false, withinWindow, changedAt, 0, isTransientError = true))
        assertNull(transientSetupRetryDelayMs(first = false, afterWindow, changedAt, 0, isTransientError = true))
        assertNull(transientSetupRetryDelayMs(first = true, withinWindow, changedAt, 0, isTransientError = false))
    }

    @Test
    fun relayPeerSpecPassesWanDirectWithoutLanAndFiltersPrivateLanEndpoints() {
        val relay = RelayConfig(
            port = 51821,
            secret = "d".repeat(64),
            peers = listOf(
                EncryptedPeer("1".repeat(64), Ipv4.parse("10.77.0.3"), Endpoint("192.168.1.20", 51820), 15),
                EncryptedPeer("2".repeat(64), Ipv4.parse("10.77.0.4"), Endpoint("10.0.0.20", 51820), 15),
                EncryptedPeer("3".repeat(64), Ipv4.parse("10.77.0.5"), Endpoint("203.0.113.10", 51820), 15),
                EncryptedPeer("4".repeat(64), Ipv4.parse("10.77.0.6"), Endpoint("2001:db8::10", 51820), 15),
                EncryptedPeer("5".repeat(64), Ipv4.parse("10.77.0.7"), null, 15),
            ),
            hubIps = emptyList(),
        )
        val server = Endpoint("198.51.100.1", 51821)

        // On cellular (empty underlayLan): WAN IPv4/IPv6 pass through, private IPv4 becomes "-".
        val cellularSpec = relayPeerSpec(relay, server, emptyList()).trim().lines()
        assertEquals(
            listOf(
                "198.51.100.1:51821 ${"d".repeat(64)}",
                "10.77.0.3 - ${"1".repeat(64)}",
                "10.77.0.4 - ${"2".repeat(64)}",
                "10.77.0.5 203.0.113.10:51820 ${"3".repeat(64)}",
                "10.77.0.6 [2001:db8::10]:51820 ${"4".repeat(64)}",
                "10.77.0.7 - ${"5".repeat(64)}",
            ),
            cellularSpec,
        )

        // On Wi-Fi (192.168.1.2/24): matching LAN IP passes, foreign LAN IP is filtered, WAN IPv4/IPv6 pass.
        val wifiSpec = relayPeerSpec(relay, server, listOf(Prefix.parse("192.168.1.2/24"))).trim().lines()
        assertEquals(
            listOf(
                "198.51.100.1:51821 ${"d".repeat(64)}",
                "10.77.0.3 192.168.1.20:51820 ${"1".repeat(64)}",
                "10.77.0.4 - ${"2".repeat(64)}",
                "10.77.0.5 203.0.113.10:51820 ${"3".repeat(64)}",
                "10.77.0.6 [2001:db8::10]:51820 ${"4".repeat(64)}",
                "10.77.0.7 - ${"5".repeat(64)}",
            ),
            wifiSpec,
        )
    }

    private fun configWithPeers(
        lan: List<Peer> = emptyList(),
        relayPeers: List<EncryptedPeer> = emptyList(),
    ) = AgentConfig(
        "", 42u, 7u, "Pixel", Prefix.parse("10.77.0.2/16"), Endpoint("10.77.0.1", 7180),
        Peer(hubPubKeyHex, Endpoint("hub.example", 51820), listOf(Prefix.parse("10.77.0.0/16")), 25),
        lan, null, null,
        RelayConfig(51821, "d".repeat(64), relayPeers, emptyList()),
    )

    @Test
    fun selectPeerPollUsesNoLanOnWifiWithoutSameLanPeers() {
        val wifiLan = listOf(Prefix.parse("192.168.1.2/24"))
        assertEquals(PeerPoll.NO_LAN, selectPeerPoll(null, wifiLan))
        assertEquals(PeerPoll.NO_LAN, selectPeerPoll(bootstrapProfile().config, wifiLan))
        assertEquals(PeerPoll.NO_LAN, selectPeerPoll(configWithPeers(), wifiLan))
        assertEquals(
            PeerPoll.NO_LAN,
            selectPeerPoll(
                configWithPeers(
                    relayPeers = listOf(
                        EncryptedPeer("1".repeat(64), Ipv4.parse("10.77.0.3"), null, 15),
                        EncryptedPeer("2".repeat(64), Ipv4.parse("10.77.0.4"), Endpoint("203.0.113.10", 51820), 15),
                        EncryptedPeer("3".repeat(64), Ipv4.parse("10.77.0.5"), Endpoint("2001:db8::10", 51820), 15),
                        EncryptedPeer("4".repeat(64), Ipv4.parse("10.77.0.6"), Endpoint("10.0.0.20", 51820), 15),
                        EncryptedPeer("5".repeat(64), Ipv4.parse("10.77.0.7"), Endpoint("192.168.1.2", 51820), 15),
                    ),
                ),
                wifiLan,
            ),
        )
        assertEquals(
            PeerPoll.NO_LAN,
            selectPeerPoll(
                configWithPeers(
                    lan = listOf(
                        Peer("6".repeat(64), Endpoint("192.168.1.2", 51820), listOf(Prefix.parse("10.77.0.8/32")), 15),
                    ),
                ),
                wifiLan,
            ),
        )
    }

    @Test
    fun selectPeerPollUsesNoLanOnCellularEvenWithPrivateLanPeers() {
        val cfg = configWithPeers(
            lan = listOf(
                Peer("1".repeat(64), Endpoint("192.168.1.20", 51820), listOf(Prefix.parse("10.77.0.3/32")), 15),
            ),
            relayPeers = listOf(
                EncryptedPeer("2".repeat(64), Ipv4.parse("10.77.0.4"), Endpoint("192.168.1.21", 51820), 15),
            ),
        )
        assertEquals(PeerPoll.NO_LAN, selectPeerPoll(cfg, emptyList()))
    }

    @Test
    fun selectPeerPollUsesLanOnWifiForLegacyAndRelaySameLanPeers() {
        val wifiLan = listOf(Prefix.parse("192.168.1.2/24"))
        val legacyCfg = configWithPeers(
            lan = listOf(
                Peer("1".repeat(64), Endpoint("192.168.1.20", 51820), listOf(Prefix.parse("10.77.0.3/32")), 15),
            ),
        )
        assertEquals(PeerPoll.LAN, selectPeerPoll(legacyCfg, wifiLan))

        val relayCfg = configWithPeers(
            relayPeers = listOf(
                EncryptedPeer("2".repeat(64), Ipv4.parse("10.77.0.4"), Endpoint("203.0.113.10", 51820), 15),
                EncryptedPeer("3".repeat(64), Ipv4.parse("10.77.0.5"), Endpoint("10.0.0.20", 51820), 15),
                EncryptedPeer("4".repeat(64), Ipv4.parse("10.77.0.6"), Endpoint("192.168.1.25", 51820), 15),
            ),
        )
        assertEquals(PeerPoll.LAN, selectPeerPoll(relayCfg, wifiLan))
    }

    @Test
    fun peerPollLanTimingAndLeaseBounds() {
        assertEquals(20, PeerPoll.LAN.waitSeconds)
        assertEquals(10, PeerPoll.LAN.readMarginSecs)

        val sec = 1_000_000_000L
        val start = 100L * sec
        assertEquals(start + 60L * sec, PeerPoll.LAN.renewedDeadline(start, start + 59L * sec))
        assertNull(PeerPoll.LAN.renewedDeadline(start, start + 60L * sec))
        assertNull(PeerPoll.LAN.renewedDeadline(start, start + 61L * sec))

        val now = 100L * sec
        assertEquals(20, PeerPoll.LAN.waitWithinLease(now, now + 30L * sec))
        assertEquals(0, PeerPoll.LAN.waitWithinLease(now, now + 30L * sec - 1L))
    }

    @Test
    fun peerPollTransitionsCapAndExpireDeadlinesSafely() {
        val sec = 1_000_000_000L
        val start = 10L * sec

        // NO_LAN -> LAN after normal 40s and 52s polls caps remaining lease to 60s.
        for (elapsed in listOf(40L, 52L)) {
            val now = start + elapsed * sec
            val renewed = checkNotNull(PeerPoll.NO_LAN.renewedDeadline(start, now))
            val effective = PeerPoll.LAN.capDeadline(renewed, now)
            assertEquals(now + 60L * sec, effective)
            assertEquals(20, PeerPoll.LAN.waitWithinLease(now, effective))
        }

        // NO_LAN -> LAN after a 95s suspended poll (25s left) never extends past renewed deadline.
        val suspendedNow = start + 95L * sec
        val suspendedRenewed = checkNotNull(PeerPoll.NO_LAN.renewedDeadline(start, suspendedNow))
        val suspendedEffective = PeerPoll.LAN.capDeadline(suspendedRenewed, suspendedNow)
        assertEquals(suspendedRenewed, suspendedEffective)
        assertEquals(25L * sec, suspendedEffective - suspendedNow)
        assertEquals(0, PeerPoll.LAN.waitWithinLease(suspendedNow, suspendedEffective))

        // LAN -> NO_LAN after a 22s poll (38s left) keeps 38s remaining and polls immediately.
        val lanNow = start + 22L * sec
        val lanRenewed = checkNotNull(PeerPoll.LAN.renewedDeadline(start, lanNow))
        val noLanEffective = PeerPoll.NO_LAN.capDeadline(lanRenewed, lanNow)
        assertEquals(lanRenewed, noLanEffective)
        assertEquals(38L * sec, noLanEffective - lanNow)
        assertEquals(0, PeerPoll.NO_LAN.waitWithinLease(lanNow, noLanEffective))
    }

    @Test
    fun nativeInteractiveControllerSyncsInitialStateAndDeduplicatesReplay() {
        for (initial in listOf(true, false)) {
            val calls = mutableListOf<Boolean>()
            val controller = NativeInteractiveController(calls::add)
            val profile = liveProfile(keepalive = 25)
            val initialHub = hubPeerSpec(profile, resolved, Transport.WIFI, interactive = initial)

            controller.apply(initial)
            assertEquals(listOf(initial), calls)

            val installed = mutableListOf<HubPeerSpec>()
            val afterReplay = applyInteractiveUpdate(
                interactive = initial,
                rebuilding = false,
                nativeInteractive = controller,
                currentHub = initialHub,
                profile = profile,
                transport = Transport.WIFI,
                installHub = installed::add,
            )
            assertEquals(listOf(initial), calls)
            assertTrue(installed.isEmpty())
            assertEquals(initialHub, afterReplay)
        }
    }

    @Test
    fun applyInteractiveUpdatePropagatesEvenWhenKeepaliveUpdateIsNull() {
        for (keepalive in listOf(0, 60)) {
            val calls = mutableListOf<Boolean>()
            val installed = mutableListOf<HubPeerSpec>()
            val controller = NativeInteractiveController(calls::add)
            val profile = liveProfile(keepalive = keepalive)
            var hub = hubPeerSpec(profile, resolved, Transport.WIFI, interactive = true)

            controller.apply(true)
            for (next in listOf(false, true)) {
                hub = applyInteractiveUpdate(
                    interactive = next,
                    rebuilding = false,
                    nativeInteractive = controller,
                    currentHub = hub,
                    profile = profile,
                    transport = Transport.WIFI,
                    installHub = installed::add,
                )
            }
            assertEquals(listOf(true, false, true), calls)
            assertTrue("expected no hub update for wifi keepalive=$keepalive", installed.isEmpty())
        }
    }

    @Test
    fun applyInteractiveUpdateCallsBothNativeInteractiveAndHubInstallWhenKeepaliveChanges() {
        val events = mutableListOf<String>()
        val controller = NativeInteractiveController { events.add("interactive=$it") }
        val profile = liveProfile(keepalive = 25)
        var hub = hubPeerSpec(profile, resolved, Transport.OTHER, interactive = true)

        controller.apply(true)
        hub = applyInteractiveUpdate(
            interactive = false,
            rebuilding = false,
            nativeInteractive = controller,
            currentHub = hub,
            profile = profile,
            transport = Transport.OTHER,
            installHub = { events.add("hub=${it.keepalive}") },
        )
        assertEquals(SCREEN_OFF_HUB_KEEPALIVE_SECS, hub.keepalive)
        hub = applyInteractiveUpdate(
            interactive = true,
            rebuilding = false,
            nativeInteractive = controller,
            currentHub = hub,
            profile = profile,
            transport = Transport.OTHER,
            installHub = { events.add("hub=${it.keepalive}") },
        )
        assertEquals(CELLULAR_MAX_HUB_KEEPALIVE_SECS, hub.keepalive)
        assertEquals(
            listOf(
                "interactive=true",
                "interactive=false",
                "hub=$SCREEN_OFF_HUB_KEEPALIVE_SECS",
                "interactive=true",
                "hub=$CELLULAR_MAX_HUB_KEEPALIVE_SECS",
            ),
            events,
        )
    }

    @Test
    fun applyInteractiveUpdateSkipsBothCallsWhileRebuilding() {
        val calls = mutableListOf<Boolean>()
        val installed = mutableListOf<HubPeerSpec>()
        val controller = NativeInteractiveController(calls::add)
        val profile = liveProfile(keepalive = 25)
        val hub = hubPeerSpec(profile, resolved, Transport.OTHER, interactive = true)

        controller.apply(true)
        val result = applyInteractiveUpdate(
            interactive = false,
            rebuilding = true,
            nativeInteractive = controller,
            currentHub = hub,
            profile = profile,
            transport = Transport.OTHER,
            installHub = installed::add,
        )
        assertEquals(listOf(true), calls)
        assertTrue(installed.isEmpty())
        assertEquals(hub, result)
    }
}

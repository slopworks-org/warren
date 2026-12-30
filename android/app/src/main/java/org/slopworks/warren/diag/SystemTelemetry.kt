package org.slopworks.warren.diag

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import android.os.PowerManager
import org.slopworks.warren.BuildConfig
import org.slopworks.warren.agent.Profile
import org.slopworks.warren.agent.ProfileStore
import org.slopworks.warren.vpn.ConnectionPrefs
import org.slopworks.warren.vpn.WarrenVpnService

internal data class ProfileMetadata(
    val server: String,
    val deviceId: ULong,
    val address: String,
    val control: String,
    val hubEp: String,
    val hubKa: Int,
    val version: ULong,
    val isBootstrap: Boolean,
    val requiresEncryption: Boolean,
    val relayPeers: Int,
    val relayRoutes: Int,
    val dnsDomain: String?,
    val dnsRules: Int,
) {
    companion object {
        fun from(profile: Profile): ProfileMetadata {
            val cfg = profile.config
            return ProfileMetadata(
                server = profile.server,
                deviceId = cfg.deviceId,
                address = cfg.address.toString(),
                control = cfg.control.toString(),
                hubEp = cfg.hub.endpoint.toString(),
                hubKa = cfg.hub.keepalive,
                version = cfg.version,
                isBootstrap = cfg.isBootstrap,
                requiresEncryption = cfg.requiresEncryption,
                relayPeers = cfg.relay?.peers?.size ?: 0,
                relayRoutes = cfg.relay?.routes?.size ?: 0,
                dnsDomain = cfg.dns.domain,
                dnsRules = cfg.dns.rules.size,
            )
        }
    }
}

internal object SystemTelemetry {
    @Volatile private var cachedProfile: ProfileMetadata? = null

    fun updateProfile(profile: Profile?) {
        cachedProfile = profile?.let(ProfileMetadata::from)
    }

    fun formatCapabilities(caps: NetworkCapabilities?): String {
        if (caps == null) return "none"
        val transports = buildList {
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) add("WIFI")
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) add("CELLULAR")
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) add("ETHERNET")
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) add("VPN")
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_BLUETOOTH)) add("BT")
        }.ifEmpty { listOf("OTHER") }
        val flags = buildList {
            if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) add("INTERNET")
            if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) add("VALIDATED")
            if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)) add("UNMETERED")
            if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_ROAMING)) add("NOT_ROAMING")
            if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_SUSPENDED)) add("NOT_SUSPENDED")
            if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) add("NOT_VPN")
        }
        val signal = if (caps.signalStrength != NetworkCapabilities.SIGNAL_STRENGTH_UNSPECIFIED) {
            " rssi=${caps.signalStrength}"
        } else ""
        return "transports=${transports.joinToString("+")} flags=[${flags.joinToString(",")}] " +
            "down=${caps.linkDownstreamBandwidthKbps}kbps up=${caps.linkUpstreamBandwidthKbps}kbps$signal"
    }

    fun formatLinkProperties(lp: LinkProperties?): String {
        if (lp == null) return "none"
        val addrs = lp.linkAddresses.joinToString(",") { "${it.address.hostAddress}/${it.prefixLength}" }
        val dns = lp.dnsServers.joinToString(",") { it.hostAddress.orEmpty() }
        val privateDns = if (lp.isPrivateDnsActive) {
            "active(${lp.privateDnsServerName ?: "opportunistic"})"
        } else "off"
        val defaultRoutes = lp.routes.count { it.isDefaultRoute }
        return "iface=${lp.interfaceName ?: "?"} mtu=${lp.mtu} addrs=[$addrs] " +
            "routes=${lp.routes.size}(default=$defaultRoutes) dns=[$dns] privateDns=$privateDns"
    }

    fun formatNetwork(cm: ConnectivityManager, network: Network?): String {
        if (network == null) return "network=none"
        val caps = runCatching { cm.getNetworkCapabilities(network) }.getOrNull()
        val lp = runCatching { cm.getLinkProperties(network) }.getOrNull()
        return "net=$network | ${formatCapabilities(caps)} | ${formatLinkProperties(lp)}"
    }

    fun snapshot(context: Context, allowDiskLoad: Boolean = false): String {
        val app = context.applicationContext
        val cm = runCatching { app.getSystemService(ConnectivityManager::class.java) }.getOrNull()
        val pm = runCatching { app.getSystemService(PowerManager::class.java) }.getOrNull()
        val vpnStatus = WarrenVpnService.status.value
        var profileMeta = cachedProfile
        if (profileMeta == null && allowDiskLoad) {
            val loaded = runCatching { ProfileStore(app).load() }.getOrNull()
            if (loaded != null) {
                profileMeta = ProfileMetadata.from(loaded)
                cachedProfile = profileMeta
            }
        }
        val vpnConsent = runCatching { VpnService.prepare(app) == null }.getOrNull()
        val runtime = Runtime.getRuntime()
        val usedMb = (runtime.totalMemory() - runtime.freeMemory()) / (1024 * 1024)
        val maxMb = runtime.maxMemory() / (1024 * 1024)

        return buildString {
            appendLine("app=Warren ${BuildConfig.VERSION_NAME} (${BuildConfig.VERSION_CODE}) debugBuild=${BuildConfig.DEBUG}")
            appendLine("device=${Build.MANUFACTURER} ${Build.MODEL} sdk=${Build.VERSION.SDK_INT} (Android ${Build.VERSION.RELEASE}) abi=${Build.SUPPORTED_ABIS?.firstOrNull() ?: "?"}")
            appendLine(
                "vpn phase=${vpnStatus.phase} failed=${vpnStatus.failed} routesLoading=${vpnStatus.routesLoading} " +
                    "peers=${vpnStatus.peers?.size ?: -1} extRoutes=${vpnStatus.externalRoutes.size} " +
                    "dnsActive=${vpnStatus.dns?.active} consent=$vpnConsent " +
                    "acceptExtRoutes=${ConnectionPrefs.acceptExternalRoutes.flow(app).value} " +
                    "acceptDns=${ConnectionPrefs.acceptDns.flow(app).value}",
            )
            if (profileMeta != null) {
                appendLine(
                    "profile server=${profileMeta.server} deviceId=${profileMeta.deviceId} addr=${profileMeta.address} " +
                        "control=${profileMeta.control} hubEp=${profileMeta.hubEp} hubKa=${profileMeta.hubKa} " +
                        "v=${profileMeta.version} bootstrap=${profileMeta.isBootstrap} e2ee=${profileMeta.requiresEncryption} " +
                        "relayPeers=${profileMeta.relayPeers} relayRoutes=${profileMeta.relayRoutes} " +
                        "dnsDomain=${profileMeta.dnsDomain ?: "-"} dnsRules=${profileMeta.dnsRules}",
                )
            } else {
                appendLine("profile=none")
            }
            if (pm != null) {
                val ignoringBattery = runCatching { pm.isIgnoringBatteryOptimizations(app.packageName) }.getOrNull()
                appendLine("power doze=${pm.isDeviceIdleMode} powerSave=${pm.isPowerSaveMode} ignoringBatteryOpt=$ignoringBattery")
            }
            if (cm != null) {
                val restrictBg = runCatching {
                    when (cm.restrictBackgroundStatus) {
                        ConnectivityManager.RESTRICT_BACKGROUND_STATUS_DISABLED -> "disabled"
                        ConnectivityManager.RESTRICT_BACKGROUND_STATUS_WHITELISTED -> "whitelisted"
                        ConnectivityManager.RESTRICT_BACKGROUND_STATUS_ENABLED -> "enabled"
                        else -> cm.restrictBackgroundStatus.toString()
                    }
                }.getOrDefault("?")
                appendLine("connectivity restrictBg=$restrictBg active=${formatNetwork(cm, cm.activeNetwork)}")
            }
            append("memory heap=${usedMb}MB/${maxMb}MB")
        }
    }
}

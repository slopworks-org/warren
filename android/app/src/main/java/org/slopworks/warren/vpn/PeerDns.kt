package org.slopworks.warren.vpn

import androidx.compose.runtime.Immutable
import org.slopworks.warren.agent.AgentConfig
import org.slopworks.warren.agent.DnsConfig
import org.slopworks.warren.agent.DnsNameserver
import org.slopworks.warren.agent.Prefix
import java.net.Inet6Address
import java.net.InetAddress

internal enum class DnsRuleStatus { ACTIVE, OPTED_OUT }

@Immutable
internal data class DnsRulePath(
    val domain: String,
    val nameservers: List<String>,
    val label: String?,
    val status: DnsRuleStatus,
)

@Immutable
internal data class DnsSnapshot(
    val domain: String?,
    val active: Boolean,
    val rules: List<DnsRulePath> = emptyList(),
    val hostnamesByIp: Map<String, String> = emptyMap(),
) {
    val hasContent: Boolean get() = domain != null || rules.isNotEmpty()
}

internal val DEFAULT_EXIT_DNS: List<String> = listOf("1.1.1.1", "9.9.9.9")

internal data class OsDnsConfig(val enabled: Boolean = false, val searchDomain: String? = null)

internal fun AgentConfig.desiredOsDns(acceptDns: Boolean, exitSelected: Boolean = false): OsDnsConfig {
    val privateEnabled = acceptDns && dns.hasContent
    return OsDnsConfig(enabled = privateEnabled || exitSelected, searchDomain = if (privateEnabled) dns.domain else null)
}

internal fun AgentConfig.resolveDns(acceptDns: Boolean): DnsSnapshot {
    val active = acceptDns && dns.hasContent
    val status = if (acceptDns) DnsRuleStatus.ACTIVE else DnsRuleStatus.OPTED_OUT
    return DnsSnapshot(
        domain = dns.domain,
        active = active,
        rules = dns.rules.map { DnsRulePath(it.domain, it.nameservers.map(DnsNameserver::toString), it.label, status) },
        hostnamesByIp = if (active && dns.domain != null) dns.hosts.associate { it.address.toString() to "${it.name}.${dns.domain}" } else emptyMap(),
    )
}

internal fun formatUnderlayDns(
    underlayDns: List<InetAddress>,
    underlayInterfaceName: String? = null,
): List<String> = sanitizeUnderlayDns(underlayDns).mapNotNull { addr ->
    val host = addr.hostAddress?.substringBefore('%') ?: return@mapNotNull null
    if (addr is Inet6Address && addr.isLinkLocalAddress) {
        val zone = addr.scopedInterface?.name?.takeIf { it.isNotEmpty() }
            ?: underlayInterfaceName?.takeIf { it.isNotEmpty() }
            ?: return@mapNotNull null
        if (zone.any { it.isWhitespace() || it == ',' }) return@mapNotNull null
        "$host%$zone"
    } else host
}.distinct()

internal fun nativeDnsConfig(
    virtualIp: String,
    hubAllowed: List<Prefix>,
    dns: DnsConfig,
    enabled: Boolean,
    underlayDns: List<InetAddress>,
    externalCidrs: List<Prefix> = emptyList(),
    underlayInterfaceName: String? = null,
    exitMode: Boolean = false,
    exitAvailable: Boolean = false,
    exitDns: List<String> = emptyList(),
): String {
    if (!enabled && !exitMode) return "enabled=0\n"
    return buildString {
        appendLine("enabled=1")
        appendLine("virtual_ip=$virtualIp")
        hubAllowed.forEach { appendLine("hub_cidr=$it") }
        externalCidrs.distinct().forEach { appendLine("external_cidr=$it") }
        if (enabled) {
            dns.domain?.let { appendLine("domain=$it") }
            dns.hosts.forEach { appendLine("host=${it.name} ${it.address}") }
            dns.rules.forEach { appendLine("rule=${it.domain} ${it.nameservers.joinToString(",")}") }
        }
        if (exitMode) {
            appendLine("exit_mode=1")
            appendLine("exit_available=${if (exitAvailable) 1 else 0}")
            val servers = exitDns.ifEmpty { DEFAULT_EXIT_DNS }
            appendLine("exit_servers=${servers.joinToString(",")}")
        } else {
            val underlay = formatUnderlayDns(underlayDns, underlayInterfaceName)
            if (underlay.isNotEmpty()) appendLine("underlay=${underlay.joinToString(",")}")
        }
    }
}

internal fun AgentConfig.nativeDnsConfig(
    acceptDns: Boolean,
    underlayDns: List<InetAddress>,
    underlayInterfaceName: String? = null,
    exitMode: Boolean = false,
    exitAvailable: Boolean = false,
): String = nativeDnsConfig(
    virtualIp = control.host,
    hubAllowed = hub.allowed,
    dns = dns,
    enabled = acceptDns && dns.hasContent,
    underlayDns = underlayDns,
    externalCidrs = relay?.routes.orEmpty().map { it.cidr },
    underlayInterfaceName = underlayInterfaceName,
    exitMode = exitMode,
    exitAvailable = exitAvailable,
    exitDns = exitDns,
)

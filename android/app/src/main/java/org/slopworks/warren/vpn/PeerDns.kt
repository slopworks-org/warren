package org.slopworks.warren.vpn

import org.slopworks.warren.agent.AgentConfig
import org.slopworks.warren.agent.DnsConfig
import org.slopworks.warren.agent.DnsNameserver
import org.slopworks.warren.agent.Prefix
import java.net.Inet6Address
import java.net.InetAddress

internal enum class DnsRuleStatus {
    ACTIVE,
    OPTED_OUT,
}

internal data class DnsRulePath(
    val domain: String,
    val nameservers: List<String>,
    val label: String?,
    val status: DnsRuleStatus,
)

internal data class DnsSnapshot(
    val domain: String?,
    val active: Boolean,
    val rules: List<DnsRulePath> = emptyList(),
    val hostnamesByIp: Map<String, String> = emptyMap(),
) {
    val hasContent: Boolean get() = domain != null || rules.isNotEmpty()
}

internal data class OsDnsConfig(
    val enabled: Boolean = false,
    val searchDomain: String? = null,
)

internal fun AgentConfig.desiredOsDns(acceptDns: Boolean): OsDnsConfig {
    val enabled = acceptDns && dns.hasContent
    return OsDnsConfig(enabled = enabled, searchDomain = if (enabled) dns.domain else null)
}

internal fun needsOsDnsRebuild(installed: OsDnsConfig, next: OsDnsConfig): Boolean =
    installed != next

internal fun AgentConfig.resolveDns(acceptDns: Boolean): DnsSnapshot {
    val active = acceptDns && dns.hasContent
    val status = if (acceptDns) DnsRuleStatus.ACTIVE else DnsRuleStatus.OPTED_OUT
    val rules = dns.rules.map { rule ->
        DnsRulePath(
            domain = rule.domain,
            nameservers = rule.nameservers.map(DnsNameserver::toString),
            label = rule.label,
            status = status,
        )
    }
    val hostnamesByIp = if (active && dns.domain != null) {
        dns.hosts.associate { it.address.toString() to "${it.name}.${dns.domain}" }
    } else {
        emptyMap()
    }
    return DnsSnapshot(
        domain = dns.domain,
        active = active,
        rules = rules,
        hostnamesByIp = hostnamesByIp,
    )
}

internal fun formatUnderlayDns(
    underlayDns: List<InetAddress>,
    underlayInterfaceName: String? = null,
): List<String> = sanitizeUnderlayDns(underlayDns)
    .mapNotNull { addr ->
        val rawHost = addr.hostAddress ?: return@mapNotNull null
        val host = rawHost.substringBefore('%')
        if (addr is Inet6Address && addr.isLinkLocalAddress) {
            val zone = addr.scopedInterface?.name?.takeIf { it.isNotEmpty() }
                ?: underlayInterfaceName?.takeIf { it.isNotEmpty() }
                ?: return@mapNotNull null
            if (zone.any { it.isWhitespace() || it == ',' }) return@mapNotNull null
            "$host%$zone"
        } else {
            host
        }
    }
    .distinct()

internal fun nativeDnsConfig(
    virtualIp: String,
    hubAllowed: List<Prefix>,
    dns: DnsConfig,
    enabled: Boolean,
    underlayDns: List<InetAddress>,
    externalCidrs: List<Prefix> = emptyList(),
    underlayInterfaceName: String? = null,
): String {
    if (!enabled) return "enabled=0\n"
    return buildString {
        appendLine("enabled=1")
        appendLine("virtual_ip=$virtualIp")
        hubAllowed.forEach { appendLine("hub_cidr=$it") }
        externalCidrs.distinct().forEach { appendLine("external_cidr=$it") }
        dns.domain?.let { appendLine("domain=$it") }
        dns.hosts.forEach { appendLine("host=${it.name} ${it.address}") }
        dns.rules.forEach { rule ->
            appendLine("rule=${rule.domain} ${rule.nameservers.joinToString(",")}")
        }
        val underlay = formatUnderlayDns(underlayDns, underlayInterfaceName)
        if (underlay.isNotEmpty()) {
            appendLine("underlay=${underlay.joinToString(",")}")
        }
    }
}

internal fun AgentConfig.nativeDnsConfig(
    acceptDns: Boolean,
    underlayDns: List<InetAddress>,
    underlayInterfaceName: String? = null,
): String = nativeDnsConfig(
    virtualIp = control.host,
    hubAllowed = hub.allowed,
    dns = dns,
    enabled = acceptDns && dns.hasContent,
    underlayDns = underlayDns,
    externalCidrs = relay?.routes.orEmpty().map { it.cidr },
    underlayInterfaceName = underlayInterfaceName,
)

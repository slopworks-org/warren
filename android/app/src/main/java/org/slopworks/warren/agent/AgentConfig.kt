package org.slopworks.warren.agent

import java.net.InetAddress
import java.util.Base64

internal data class Ipv4(val bits: Int) {
    override fun toString() = (24 downTo 0 step 8).joinToString(".") { ((bits ushr it) and 255).toString() }
    fun inet() = InetAddress.getByAddress(ByteArray(4) { (bits ushr (24 - it * 8)).toByte() })
    fun probeAddress() = "fd77:6172:7265:6e00::${(bits ushr 16).toString(16)}:${(bits and 65535).toString(16)}"

    val isPrivate: Boolean
        get() = bits ushr 24 == 10 || bits ushr 20 == 0xac1 || bits ushr 16 == 0xc0a8

    companion object {
        fun parse(text: String): Ipv4 {
            val parts = text.split('.')
            require(parts.size == 4)
            return Ipv4(parts.fold(0) { result, octet ->
                require(octet.isNotEmpty() && octet.length <= 3 && octet.all { it in '0'..'9' })
                val value = octet.toInt()
                require(value <= 255)
                (result shl 8) or value
            })
        }
    }
}

internal data class Prefix(val ip: Ipv4, val bits: Int) {
    init { require(bits in 1..32) }

    val mask: Int
        get() = if (bits == 0) 0 else (-1 shl (32 - bits))

    fun network(): Ipv4 = Ipv4(ip.bits and mask)

    fun isCanonical(): Boolean = (ip.bits and mask) == ip.bits

    fun contains(other: Ipv4) = (ip.bits and mask) == (other.bits and mask)

    fun overlaps(other: Prefix): Boolean {
        val minBits = minOf(bits, other.bits)
        val commonMask = if (minBits == 0) 0 else (-1 shl (32 - minBits))
        return (ip.bits and commonMask) == (other.ip.bits and commonMask)
    }

    override fun toString() = "$ip/$bits"

    companion object {
        private val SPECIAL_RANGES = listOf(
            parse("0.0.0.0/8"),
            parse("127.0.0.0/8"),
            parse("169.254.0.0/16"),
            parse("224.0.0.0/4"),
            parse("240.0.0.0/4"),
        )

        fun parse(text: String): Prefix {
            val slash = text.indexOf('/')
            require(slash > 0 && slash == text.lastIndexOf('/'))
            return Prefix(Ipv4.parse(text.substring(0, slash)), text.substring(slash + 1).toInt())
        }

        fun parseSubnet(text: String): Prefix {
            val prefix = parse(text)
            require(prefix.bits in 8..32)
            require(prefix.isCanonical())
            require(SPECIAL_RANGES.none { it.overlaps(prefix) })
            return prefix
        }
    }
}

internal data class Endpoint(val host: String, val port: Int) {
    override fun toString(): String = if (':' in host) "[$host]:$port" else "$host:$port"

    companion object {
        fun parse(text: String): Endpoint {
            val host = text.substringBeforeLast(':').removeSurrounding("[", "]")
            val port = text.substringAfterLast(':').toInt()
            require(host.isNotEmpty() && host.all { it.isLetterOrDigit() || it in ".:-_" } && port in 1..65535)
            return Endpoint(host, port)
        }
    }
}

private fun peerKey(encoded: String): String {
    val decoded = Base64.getDecoder().decode(encoded)
    require(decoded.size == 32 && decoded.any { it != 0.toByte() })
    return decoded.hex()
}

internal data class Peer(val key: String, val endpoint: Endpoint, val allowed: List<Prefix>, val keepalive: Int) {
    companion object {
        fun parse(text: String): Peer {
            val (key, endpoint, allowed, keepalive) = text.split(' ').also { require(it.size == 4) }
            return Peer(peerKey(key), Endpoint.parse(endpoint), allowed.split(',').map(Prefix::parse),
                keepalive.toInt().also { require(it in 0..65535) })
        }
    }
}

internal data class EncryptedPeer(
    val key: String,
    val address: Ipv4,
    val direct: Endpoint?,
    val keepalive: Int,
    val subnets: List<Prefix> = emptyList(),
) {
    companion object {
        fun parse(row: String): EncryptedPeer {
            val (key, endpoint, routes, interval) = row.split(' ').also { require(it.size == 4) }
            val cidrs = routes.split(',')
            val host = Prefix.parse(cidrs.first()).also { require(it.bits == 32) }.ip
            val subnets = cidrs.drop(1).map(Prefix::parseSubnet)
            val direct = endpoint.takeUnless { it == "-" }?.let(Endpoint::parse)
            require(direct == null || Ipv4.parse(direct.host).isPrivate)
            return EncryptedPeer(peerKey(key), host, direct, interval.toInt().also { require(it in 0..65535) }, subnets)
        }
    }
}

internal data class ExternalRoute(
    val gatewayIp: Ipv4,
    val cidr: Prefix,
    val label: String? = null,
) {
    companion object {
        fun parse(row: String): ExternalRoute {
            val parts = row.split(' ', limit = 3)
            require(parts.size >= 2)
            val gatewayIp = Ipv4.parse(parts[0])
            val cidr = Prefix.parseSubnet(parts[1])
            val label = parts.getOrNull(2)?.trim()?.takeIf { it.isNotEmpty() }
            require(label == null || (label.codePointCount(0, label.length) <= 64 && label.none(Char::isISOControl)))
            return ExternalRoute(gatewayIp, cidr, label)
        }
    }
}

internal class RelayConfig(
    val port: Int,
    val secret: String,
    val peers: List<EncryptedPeer>,
    val hubIps: List<Ipv4>,
    val routes: List<ExternalRoute> = emptyList(),
)

private const val MAX_DNS_LABEL_LEN = 63
private const val MAX_DNS_DOMAIN_LEN = 253

private fun isAsciiAlphaNum(ch: Char): Boolean = ch in 'a'..'z' || ch in 'A'..'Z' || ch in '0'..'9'

private fun isValidDnsLabel(label: String): Boolean {
    if (label.isEmpty() || label.length > MAX_DNS_LABEL_LEN) return false
    if (!isAsciiAlphaNum(label.first()) || !isAsciiAlphaNum(label.last())) return false
    return label.all { isAsciiAlphaNum(it) || it == '-' }
}

internal fun normalizeDnsLabel(raw: String): String {
    val trimmed = raw.trim()
    require(isValidDnsLabel(trimmed))
    return trimmed.lowercase()
}

internal fun normalizeDnsDomain(raw: String): String {
    val trimmed = raw.trim()
    val stripped = trimmed.removeSuffix(".")
    require(stripped.isNotEmpty() && stripped.length <= MAX_DNS_DOMAIN_LEN)
    require(stripped.split('.').all(::isValidDnsLabel))
    return stripped.lowercase()
}

internal fun normalizeInternalDomain(raw: String): String {
    val domain = normalizeDnsDomain(raw)
    require('.' in domain)
    return domain
}

internal data class DnsNameserver(val ip: Ipv4, val port: Int = 53) {
    init { require(port in 1..65535) }

    override fun toString(): String = if (port == 53) ip.toString() else "$ip:$port"

    companion object {
        fun isValidNameserverIp(ip: Ipv4): Boolean {
            val a = (ip.bits ushr 24) and 0xff
            val b = (ip.bits ushr 16) and 0xff
            return !(a == 0 || a == 127 || (a == 169 && b == 254) || a >= 224)
        }

        fun parse(raw: String): DnsNameserver {
            val trimmed = raw.trim()
            val colon = trimmed.indexOf(':')
            val (ip, port) = if (colon >= 0) {
                require(colon == trimmed.lastIndexOf(':'))
                val ipStr = trimmed.substring(0, colon)
                val portStr = trimmed.substring(colon + 1)
                require(portStr.isNotEmpty() && !(portStr.length > 1 && portStr.startsWith('0')) && portStr.all { it in '0'..'9' })
                val parsedPort = portStr.toInt()
                require(parsedPort in 1..65535)
                Ipv4.parse(ipStr) to parsedPort
            } else {
                Ipv4.parse(trimmed) to 53
            }
            require(isValidNameserverIp(ip))
            return DnsNameserver(ip, port)
        }
    }
}

internal data class DnsRule(
    val domain: String,
    val nameservers: List<DnsNameserver>,
    val label: String? = null,
) {
    companion object {
        const val MAX_NAMESERVERS = 4

        fun parse(row: String): DnsRule {
            val space = row.indexOf(' ')
            require(space > 0)
            val domain = normalizeDnsDomain(row.substring(0, space))
            val rest = row.substring(space + 1)
            val labelSplit = rest.indexOf(' ')
            val nsPart = if (labelSplit >= 0) rest.substring(0, labelSplit) else rest
            val rawLabel = if (labelSplit >= 0) rest.substring(labelSplit + 1) else ""
            val nameservers = mutableListOf<DnsNameserver>()
            val seen = mutableSetOf<DnsNameserver>()
            for (part in nsPart.split(',')) {
                val ns = DnsNameserver.parse(part)
                require(seen.add(ns) && nameservers.size < MAX_NAMESERVERS)
                nameservers.add(ns)
            }
            require(nameservers.isNotEmpty())
            require(rawLabel.none(Char::isISOControl))
            val label = rawLabel.trim().takeIf { it.isNotEmpty() }
            require(label == null || label.codePointCount(0, label.length) <= 64)
            return DnsRule(domain, nameservers, label)
        }
    }
}

internal data class DnsHost(val name: String, val address: Ipv4) {
    companion object {
        fun parse(row: String): DnsHost {
            val parts = row.split(' ')
            require(parts.size == 2)
            return DnsHost(normalizeDnsLabel(parts[0]), Ipv4.parse(parts[1]))
        }
    }
}

internal data class DnsConfig(
    val domain: String? = null,
    val rules: List<DnsRule> = emptyList(),
    val hosts: List<DnsHost> = emptyList(),
) {
    val isEmpty: Boolean get() = domain == null && rules.isEmpty() && hosts.isEmpty()
    val hasContent: Boolean get() = domain != null || rules.isNotEmpty()
}

private fun Pairs.requiresEncryption() =
    all("e2ee") == listOf("1") || all("e2ee_required") == listOf("1") || all("relay_secret").isNotEmpty()

internal data class RoutePeer(val id: String, val address: Ipv4, val name: String?) {
    companion object {
        private val idPattern = Regex("[0-9a-f]{32}")

        fun parse(text: String): RoutePeer {
            val parts = text.split(' ', limit = 3)
            require(parts.size >= 2 && idPattern.matches(parts[0]))
            val name = parts.getOrNull(2)?.trim()?.takeIf { it.isNotEmpty() }
            require(name == null || (name.codePointCount(0, name.length) <= 64 && name.none(Char::isISOControl)))
            return RoutePeer(parts[0], Ipv4.parse(parts[1]), name)
        }
    }
}

internal class AgentConfig(
    val wire: String,
    val version: ULong,
    val deviceId: ULong,
    val name: String,
    val address: Prefix,
    val control: Endpoint,
    val hub: Peer,
    val lan: List<Peer>,
    val routePeers: List<RoutePeer>?,
    val routePage: RoutePage?,
    val relay: RelayConfig? = null,
    val dns: DnsConfig = DnsConfig(),
) {
    val requiresEncryption = relay != null || Pairs.parse(wire).requiresEncryption()
    val isBootstrap get() = version == BOOTSTRAP_VERSION

    // A legacy server can omit rows at its count or byte limit. At most
    // 317 bytes per row plus 19 version digits were reserved on that server.
    val legacyRoutesMayBeTruncated = routePeers != null &&
        (routePeers.size == ROUTE_PAGE_ROWS || wire.toByteArray(Charsets.UTF_8).size > MAX_RESPONSE - 317 - 19)

    companion object {
        // Warren's config versions are 63-bit hashes. A saved bootstrap must
        // force a fresh config response even when the server has not changed.
        private val BOOTSTRAP_VERSION = ULong.MAX_VALUE

        fun bootstrapWire(wire: String): String {
            val fields = Pairs.parse(wire)
            return Pairs.of(
                "version" to BOOTSTRAP_VERSION.toString(),
                "device_id" to fields.one("device_id"),
                "name" to fields.one("name"),
                "address" to fields.one("address"),
                "control" to fields.one("control"),
                "peer" to fields.one("peer"),
            ).encode() + if (fields.requiresEncryption()) {
                "e2ee_required=1\n"
            } else ""
        }

        fun parse(fields: Pairs): AgentConfig {
            val address = Prefix.parse(fields.one("address"))
            val control = Endpoint.parse(fields.one("control"))
            val controlIp = Ipv4.parse(control.host)
            val hub = Peer.parse(fields.one("peer"))
            require(controlIp != address.ip && hub.allowed.any { it.contains(controlIp) })
            require(hub.allowed.any { it.contains(address.ip) })
            val lan = fields.all("lan_peer_v2").map(Peer::parse)
            val addresses = lan.map { peer ->
                val route = peer.allowed.single()
                require(peer.key != hub.key && route.bits == 32 && route.ip != address.ip && route.ip != controlIp)
                require(hub.allowed.any { it.contains(route.ip) } && Ipv4.parse(peer.endpoint.host).isPrivate)
                route.ip
            }
            require(addresses.distinct().size == lan.size && lan.map(Peer::key).distinct().size == lan.size)
            val relay = if (listOf("relay_port", "relay_secret", "e2ee_peer", "e2ee_route", "hub_ip").any { fields.all(it).isNotEmpty() }) {
                val port = fields.one("relay_port").toInt().also { require(it in 1..65535) }
                val secret = fields.one("relay_secret").also { require(it.matches(Regex("[0-9a-f]{64}"))) }
                val peers = fields.all("e2ee_peer").map(EncryptedPeer::parse)
                val hubIps = fields.all("hub_ip").map(Ipv4::parse)
                val pins = peers.map { it.address }.toSet()
                require(pins.size == peers.size && peers.map { it.key }.distinct().size == peers.size)
                require(peers.none { it.key == hub.key || lan.any { l -> l.key == it.key } })
                require(pins.none { it in addresses || it in hubIps })
                require((pins + hubIps).all { ip -> ip != address.ip && ip != controlIp && hub.allowed.any { it.contains(ip) } })
                val allSubnets = peers.flatMap { peer -> peer.subnets.map { peer.address to it } }
                require(allSubnets.all { (_, cidr) -> hub.allowed.none { it.overlaps(cidr) } })
                for (i in allSubnets.indices) {
                    for (j in i + 1 until allSubnets.size) {
                        require(!allSubnets[i].second.overlaps(allSubnets[j].second))
                    }
                }
                val subnetKeys = allSubnets.toSet()
                val routeMeta = fields.all("e2ee_route").map(ExternalRoute::parse)
                val seenMeta = mutableSetOf<Pair<Ipv4, Prefix>>()
                for (meta in routeMeta) {
                    val key = meta.gatewayIp to meta.cidr
                    require(key in subnetKeys && seenMeta.add(key))
                }
                val labels = routeMeta.associate { (it.gatewayIp to it.cidr) to it.label }
                val routes = allSubnets.map { (gw, cidr) -> ExternalRoute(gw, cidr, labels[gw to cidr]) }
                RelayConfig(port, secret, peers, hubIps, routes)
            } else null
            val marker = fields.all("route_peers")
            require(marker in listOf(emptyList(), listOf("1"), listOf("2")))
            val targets = RouteTargets(address.ip, controlIp, hub.allowed)
            val routePeers = if (marker == listOf("1")) targets.parse(fields) else null
            val routePage = if (marker == listOf("2")) RoutePage.parse(fields, targets) else null
            require(marker.isNotEmpty() || fields.all("route_peer").isEmpty())
            val dns = parseDns(fields, address, controlIp)
            return AgentConfig(fields.encode("mac"), fields.one("version").toULong(),
                fields.one("device_id").toULong(), fields.one("name"), address, control, hub, lan, routePeers, routePage, relay, dns)
        }

        private fun parseDns(fields: Pairs, address: Prefix, controlIp: Ipv4): DnsConfig {
            val domainValues = fields.all("dns_domain")
            val ruleValues = fields.all("dns_rule")
            val hostValues = fields.all("dns_host")
            if (domainValues.isEmpty() && ruleValues.isEmpty() && hostValues.isEmpty()) {
                return DnsConfig()
            }
            require(domainValues.size <= 1)
            val domain = domainValues.singleOrNull()?.let(::normalizeInternalDomain)
            val overlay = Prefix(address.network(), address.bits)

            val rules = mutableListOf<DnsRule>()
            val seenDomains = mutableSetOf<String>()
            for (line in ruleValues) {
                val rule = DnsRule.parse(line)
                require(domain == null || (rule.domain != domain && !rule.domain.endsWith(".$domain")))
                require(seenDomains.add(rule.domain))
                require(rule.nameservers.none { it.ip == controlIp })
                rules.add(rule)
            }

            val hosts = mutableListOf<DnsHost>()
            val seenHosts = mutableSetOf<String>()
            for (line in hostValues) {
                require(domain != null)
                val host = DnsHost.parse(line)
                require(overlay.contains(host.address) && host.address != controlIp)
                require(seenHosts.add(host.name))
                hosts.add(host)
            }

            return DnsConfig(domain, rules, hosts)
        }
    }
}

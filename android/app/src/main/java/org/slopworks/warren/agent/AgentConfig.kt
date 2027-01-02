package org.slopworks.warren.agent

import androidx.compose.runtime.Immutable
import java.net.InetAddress
import java.util.Base64

internal data class Ipv4(val bits: Int) {
    override fun toString() = (24 downTo 0 step 8).joinToString(".") { ((bits ushr it) and 255).toString() }
    fun inet() = InetAddress.getByAddress(ByteArray(4) { (bits ushr (24 - it * 8)).toByte() })
    fun probeAddress() = "fd77:6172:7265:6e00::${(bits ushr 16).toString(16)}:${(bits and 65535).toString(16)}"

    val isPrivate: Boolean
        get() = bits ushr 24 == 10 || bits ushr 20 == 0xac1 || bits ushr 16 == 0xc0a8

    val isRoutableWan: Boolean
        get() = !isPrivate &&
            bits ushr 24 != 0 &&
            bits ushr 22 != 0x191 && // 100.64.0.0/10 (CGNAT)
            bits ushr 24 != 127 &&
            bits ushr 16 != 0xa9fe && // 169.254.0.0/16
            bits ushr 28 < 0xe // 224.0.0.0/4 and 240.0.0.0/4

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
    init { require(bits in 0..32) }

    val mask: Int get() = if (bits == 0) 0 else -1 shl (32 - bits)
    fun network(): Ipv4 = Ipv4(ip.bits and mask)
    fun isCanonical(): Boolean = (ip.bits and mask) == ip.bits
    fun contains(other: Ipv4) = (ip.bits and mask) == (other.bits and mask)

    fun overlaps(other: Prefix): Boolean {
        val minBits = minOf(bits, other.bits)
        val commonMask = if (minBits == 0) 0 else -1 shl (32 - minBits)
        return (ip.bits and commonMask) == (other.ip.bits and commonMask)
    }

    override fun toString() = "$ip/$bits"

    companion object {
        internal val IPV4_DEFAULT = Prefix(Ipv4(0), 0)
        internal val SPECIAL_RANGES = listOf("0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "240.0.0.0/4").map(::parse)

        fun parse(text: String): Prefix {
            val slash = text.indexOf('/')
            require(slash > 0 && slash == text.lastIndexOf('/'))
            val bits = text.substring(slash + 1).toInt()
            require(bits in 1..32)
            return Prefix(Ipv4.parse(text.substring(0, slash)), bits)
        }

        fun parseSubnet(text: String): Prefix = parse(text).also { p ->
            require(p.bits in 8..32 && p.isCanonical() && SPECIAL_RANGES.none { it.overlaps(p) })
        }
    }
}

internal fun isPrivateIpv4(host: String): Boolean =
    runCatching { Ipv4.parse(host).isPrivate }.getOrDefault(false)

internal fun parseIpv6Bytes(text: String): ByteArray? {
    if (text.isEmpty() || ':' !in text || text.contains(":::")) return null
    val doubleColon = text.indexOf("::")
    if (doubleColon >= 0 && text.indexOf("::", doubleColon + 2) >= 0) return null

    fun parseGroups(part: String, allowIpv4Tail: Boolean): List<Int>? {
        if (part.isEmpty()) return emptyList()
        val tokens = part.split(':')
        val groups = ArrayList<Int>(tokens.size + 1)
        for (i in tokens.indices) {
            val tok = tokens[i]
            if (tok.isEmpty()) return null
            if (allowIpv4Tail && i == tokens.lastIndex && '.' in tok) {
                val ipv4 = runCatching { Ipv4.parse(tok) }.getOrNull() ?: return null
                groups.add((ipv4.bits ushr 16) and 0xffff)
                groups.add(ipv4.bits and 0xffff)
            } else {
                if (tok.length > 4) return null
                var value = 0
                for (ch in tok) {
                    val digit = when (ch) {
                        in '0'..'9' -> ch - '0'
                        in 'a'..'f' -> ch - 'a' + 10
                        in 'A'..'F' -> ch - 'A' + 10
                        else -> return null
                    }
                    value = (value shl 4) or digit
                }
                groups.add(value)
            }
        }
        return groups
    }

    val groups = if (doubleColon >= 0) {
        val left = parseGroups(text.substring(0, doubleColon), allowIpv4Tail = false) ?: return null
        val right = parseGroups(text.substring(doubleColon + 2), allowIpv4Tail = true) ?: return null
        val missing = 8 - left.size - right.size
        if (missing < 1) return null
        buildList(8) {
            addAll(left)
            repeat(missing) { add(0) }
            addAll(right)
        }
    } else {
        val all = parseGroups(text, allowIpv4Tail = true) ?: return null
        if (all.size != 8) return null
        all
    }
    return ByteArray(16) { i ->
        val g = groups[i / 2]
        (if (i % 2 == 0) g ushr 8 else g and 0xff).toByte()
    }
}

internal fun isRoutableWanIp(host: String): Boolean {
    if (':' in host) {
        val bytes = parseIpv6Bytes(host) ?: return false
        return (bytes[0].toInt() and 0xe0) == 0x20
    }
    return runCatching { Ipv4.parse(host).isRoutableWan }.getOrDefault(false)
}

internal data class Endpoint(val host: String, val port: Int) {
    override fun toString(): String = if (':' in host) "[$host]:$port" else "$host:$port"

    companion object {
        fun parse(text: String): Endpoint {
            val (host, portText) = if (text.startsWith('[')) {
                val close = text.indexOf("]:")
                require(close > 1)
                val inner = text.substring(1, close)
                require(':' in inner && '[' !in inner && ']' !in inner)
                inner to text.substring(close + 2)
            } else {
                val colon = text.indexOf(':')
                require(colon > 0 && colon == text.lastIndexOf(':'))
                val inner = text.substring(0, colon)
                require('[' !in inner && ']' !in inner)
                inner to text.substring(colon + 1)
            }
            require(portText.isNotEmpty() && portText.all { it in '0'..'9' })
            val port = portText.toInt()
            require(host.isNotEmpty() && host.all { it.isLetterOrDigit() || it in ".:-_" } && port in 1..65535)
            return Endpoint(host, port)
        }
    }
}

private fun peerKey(encoded: String): String =
    Base64.getDecoder().decode(encoded).also { require(it.size == 32 && it.any { b -> b != 0.toByte() }) }.hex()

private fun validateOptionalLabel(raw: String?): String? {
    if (raw == null) return null
    require(raw.none(Char::isISOControl))
    return raw.trim().takeIf { it.isNotEmpty() }?.also { require(it.codePointCount(0, it.length) <= 64) }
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
            val direct = endpoint.takeUnless { it == "-" }?.let(Endpoint::parse)
            require(direct == null || isPrivateIpv4(direct.host) || isRoutableWanIp(direct.host))
            return EncryptedPeer(peerKey(key), host, direct, interval.toInt().also { require(it in 0..65535) },
                cidrs.drop(1).map(Prefix::parseSubnet))
        }
    }
}

internal data class ExternalRoute(val gatewayIp: Ipv4, val cidr: Prefix, val label: String? = null) {
    companion object {
        fun parse(row: String): ExternalRoute {
            val parts = row.split(' ', limit = 3)
            require(parts.size >= 2)
            return ExternalRoute(Ipv4.parse(parts[0]), Prefix.parseSubnet(parts[1]), validateOptionalLabel(parts.getOrNull(2)))
        }
    }
}

@Immutable
internal data class ExitNode(val overlayIp: String, val name: String) {
    companion object {
        fun parse(row: String): Pair<Ipv4, ExitNode> {
            val parts = row.split(' ', limit = 2)
            val ip = Ipv4.parse(parts[0])
            val name = validateOptionalLabel(parts.getOrNull(1)).orEmpty()
            return ip to ExitNode(ip.toString(), name)
        }
    }
}

internal class RelayConfig(
    val port: Int,
    val secret: String,
    val peers: List<EncryptedPeer>,
    val hubIps: List<Ipv4>,
    val routes: List<ExternalRoute> = emptyList(),
    val exitNodes: List<ExitNode> = emptyList(),
)

private fun isAsciiAlphaNum(ch: Char) = ch in 'a'..'z' || ch in 'A'..'Z' || ch in '0'..'9'

private fun isValidDnsLabel(label: String) =
    label.length in 1..63 && isAsciiAlphaNum(label.first()) && isAsciiAlphaNum(label.last()) &&
        label.all { isAsciiAlphaNum(it) || it == '-' }

internal fun normalizeDnsLabel(raw: String): String = raw.trim().also { require(isValidDnsLabel(it)) }.lowercase()

internal fun normalizeDnsDomain(raw: String): String =
    raw.trim().removeSuffix(".").also { require(it.length in 1..253 && it.split('.').all(::isValidDnsLabel)) }.lowercase()

internal data class DnsNameserver(val ip: Ipv4, val port: Int = 53) {
    init { require(port in 1..65535) }
    override fun toString(): String = if (port == 53) ip.toString() else "$ip:$port"

    companion object {
        fun parse(raw: String): DnsNameserver {
            val trimmed = raw.trim()
            val colon = trimmed.indexOf(':')
            val (ip, port) = if (colon >= 0) {
                require(colon == trimmed.lastIndexOf(':'))
                val portStr = trimmed.substring(colon + 1)
                require(portStr.isNotEmpty() && !(portStr.length > 1 && portStr[0] == '0') && portStr.all { it in '0'..'9' })
                Ipv4.parse(trimmed.substring(0, colon)) to portStr.toInt().also { require(it in 1..65535) }
            } else Ipv4.parse(trimmed) to 53
            require(Prefix.SPECIAL_RANGES.none { it.contains(ip) })
            return DnsNameserver(ip, port)
        }
    }
}

internal data class DnsRule(val domain: String, val nameservers: List<DnsNameserver>, val label: String? = null) {
    companion object {
        fun parse(row: String): DnsRule {
            val parts = row.split(' ', limit = 3)
            require(parts.size >= 2 && parts[0].isNotEmpty())
            val seen = mutableSetOf<DnsNameserver>()
            val nameservers = parts[1].split(',').map { ns ->
                DnsNameserver.parse(ns).also { require(seen.add(it) && seen.size <= 4) }
            }
            require(nameservers.isNotEmpty())
            return DnsRule(normalizeDnsDomain(parts[0]), nameservers, validateOptionalLabel(parts.getOrNull(2)))
        }
    }
}

internal data class DnsHost(val name: String, val address: Ipv4) {
    companion object {
        fun parse(row: String): DnsHost {
            val (name, ip) = row.split(' ').also { require(it.size == 2) }
            return DnsHost(normalizeDnsLabel(name), Ipv4.parse(ip))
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
            return RoutePeer(parts[0], Ipv4.parse(parts[1]), validateOptionalLabel(parts.getOrNull(2)))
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
    val exitNodes: List<ExitNode> = relay?.exitNodes.orEmpty(),
    val exitDns: List<String> = emptyList(),
) {
    val requiresEncryption = relay != null || Pairs.parse(wire).requiresEncryption()
    val isBootstrap get() = version == BOOTSTRAP_VERSION
    val legacyRoutesMayBeTruncated = routePeers != null &&
        (routePeers.size == ROUTE_PAGE_ROWS || wire.toByteArray(Charsets.UTF_8).size > MAX_RESPONSE - 317 - 19)

    companion object {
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
            ).encode() + if (fields.requiresEncryption()) "e2ee_required=1\n" else ""
        }

        fun parse(fields: Pairs): AgentConfig {
            val address = Prefix.parse(fields.one("address"))
            val control = Endpoint.parse(fields.one("control"))
            val controlIp = Ipv4.parse(control.host)
            val hub = Peer.parse(fields.one("peer"))
            require(controlIp != address.ip && hub.allowed.any { it.contains(controlIp) } && hub.allowed.any { it.contains(address.ip) })
            val lan = fields.all("lan_peer_v2").map(Peer::parse)
            val addresses = lan.map { peer ->
                val route = peer.allowed.single()
                require(peer.key != hub.key && route.bits == 32 && route.ip != address.ip && route.ip != controlIp)
                require(hub.allowed.any { it.contains(route.ip) } && Ipv4.parse(peer.endpoint.host).isPrivate)
                route.ip
            }
            require(addresses.distinct().size == lan.size && lan.map(Peer::key).distinct().size == lan.size)
            val relay = parseRelay(fields, address, controlIp, hub, lan, addresses)
            val marker = fields.all("route_peers")
            require(marker in listOf(emptyList(), listOf("1"), listOf("2")))
            val targets = RouteTargets(address.ip, controlIp, hub.allowed)
            val routePeers = if (marker == listOf("1")) targets.parse(fields) else null
            val routePage = if (marker == listOf("2")) RoutePage.parse(fields, targets) else null
            require(marker.isNotEmpty() || fields.all("route_peer").isEmpty())
            return AgentConfig(
                fields.encode("mac"), fields.one("version").toULong(), fields.one("device_id").toULong(),
                fields.one("name"), address, control, hub, lan, routePeers, routePage, relay,
                parseDns(fields, address, controlIp),
                relay?.exitNodes.orEmpty(),
                parseExitDns(fields, controlIp),
            )
        }

        private fun parseRelay(
            fields: Pairs, address: Prefix, controlIp: Ipv4, hub: Peer, lan: List<Peer>, lanIps: List<Ipv4>,
        ): RelayConfig? {
            if (listOf("relay_port", "relay_secret", "e2ee_peer", "e2ee_route", "e2ee_exit", "hub_ip").all { fields.all(it).isEmpty() }) return null
            val port = fields.one("relay_port").toInt().also { require(it in 1..65535) }
            val secret = fields.one("relay_secret").also { require(it.matches(Regex("[0-9a-f]{64}"))) }
            val peers = fields.all("e2ee_peer").map(EncryptedPeer::parse)
            val hubIps = fields.all("hub_ip").map(Ipv4::parse)
            val pins = peers.map { it.address }.toSet()
            require(pins.size == peers.size && peers.map { it.key }.distinct().size == peers.size)
            require(peers.none { it.key == hub.key || lan.any { l -> l.key == it.key } })
            require(pins.none { it in lanIps || it in hubIps })
            require((pins + hubIps).all { ip -> ip != address.ip && ip != controlIp && hub.allowed.any { it.contains(ip) } })
            val allSubnets = peers.flatMap { peer -> peer.subnets.map { peer.address to it } }
            require(allSubnets.all { (_, cidr) -> hub.allowed.none { it.overlaps(cidr) } })
            for (i in allSubnets.indices) for (j in i + 1 until allSubnets.size) {
                require(!allSubnets[i].second.overlaps(allSubnets[j].second))
            }
            val subnetKeys = allSubnets.toSet()
            val seenMeta = mutableSetOf<Pair<Ipv4, Prefix>>()
            val labels = fields.all("e2ee_route").map(ExternalRoute::parse).associate { meta ->
                val key = meta.gatewayIp to meta.cidr
                require(key in subnetKeys && seenMeta.add(key))
                key to meta.label
            }
            val seenExits = mutableSetOf<Ipv4>()
            val exitNodes = fields.all("e2ee_exit").map { line ->
                val (ip, node) = ExitNode.parse(line)
                require(ip in pins && seenExits.add(ip))
                ip to node
            }.sortedBy { it.first.bits.toUInt() }.map { it.second }
            return RelayConfig(
                port,
                secret,
                peers,
                hubIps,
                allSubnets.map { (gw, cidr) -> ExternalRoute(gw, cidr, labels[gw to cidr]) },
                exitNodes,
            )
        }

        private fun parseExitDns(fields: Pairs, controlIp: Ipv4): List<String> {
            val values = fields.all("exit_dns")
            if (values.isEmpty()) return emptyList()
            require(values.size == 1)
            val raw = values.single()
            require(raw.isNotEmpty())
            val seen = linkedSetOf<Ipv4>()
            for (part in raw.split(',')) {
                val ip = Ipv4.parse(part)
                require(Prefix.SPECIAL_RANGES.none { it.contains(ip) } && ip != controlIp && seen.add(ip) && seen.size <= 4)
            }
            return seen.map { it.toString() }
        }

        private fun parseDns(fields: Pairs, address: Prefix, controlIp: Ipv4): DnsConfig {
            val domainValues = fields.all("dns_domain")
            val ruleValues = fields.all("dns_rule")
            val hostValues = fields.all("dns_host")
            if (domainValues.isEmpty() && ruleValues.isEmpty() && hostValues.isEmpty()) return DnsConfig()
            require(domainValues.size <= 1)
            val domain = domainValues.singleOrNull()?.let { normalizeDnsDomain(it).also { d -> require('.' in d) } }
            val overlay = Prefix(address.network(), address.bits)
            val seenDomains = mutableSetOf<String>()
            val rules = ruleValues.map { line ->
                DnsRule.parse(line).also { rule ->
                    require(domain == null || (rule.domain != domain && !rule.domain.endsWith(".$domain")))
                    require(seenDomains.add(rule.domain) && rule.nameservers.none { it.ip == controlIp })
                }
            }
            val seenHosts = mutableSetOf<String>()
            val hosts = hostValues.map { line ->
                require(domain != null)
                DnsHost.parse(line).also { host ->
                    require(overlay.contains(host.address) && host.address != controlIp && seenHosts.add(host.name))
                }
            }
            return DnsConfig(domain, rules, hosts)
        }
    }
}

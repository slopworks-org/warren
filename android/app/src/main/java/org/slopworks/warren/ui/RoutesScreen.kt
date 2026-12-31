package org.slopworks.warren.ui

import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.GenericShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.ColorScheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.Shape
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.lerp
import androidx.compose.ui.layout.layout
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.unit.dp
import org.slopworks.warren.R
import org.slopworks.warren.agent.ExitNode
import org.slopworks.warren.vpn.DnsRuleStatus
import org.slopworks.warren.vpn.ExitNodeState
import org.slopworks.warren.vpn.ExternalRouteStatus
import org.slopworks.warren.vpn.PeerPath
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.sin

@Composable
internal fun RoutesScreen(
    routes: WarrenRoutes,
    acceptExternalRoutes: Boolean,
    acceptDns: Boolean,
    exitNodeState: ExitNodeState,
    availableExitNodes: List<ExitNode>,
    exitAllowLan: Boolean,
    onAction: (WarrenAction) -> Unit,
    onBack: () -> Unit,
) {
    val ready = routes as? WarrenRoutes.Ready
    val peers = ready?.peers.orEmpty()
    val externalRoutes = ready?.externalRoutes.orEmpty()
    val dns = ready?.dns?.takeIf { it.hasContent }
    val showExitSection = availableExitNodes.isNotEmpty() || exitNodeState != ExitNodeState.Off
    val colors = MaterialTheme.colorScheme
    val dark = isSystemInDarkTheme()
    val activeTile = colors.primary.copy(alpha = if (dark) 0.18f else 0.14f)
    var expandedId by rememberSaveable { mutableStateOf<String?>(null) }
    LaunchedEffect(routes) {
        if (routes != WarrenRoutes.Loading && peers.none { it.id == expandedId }) expandedId = null
    }
    Column(Modifier.fillMaxSize(), horizontalAlignment = Alignment.CenterHorizontally) {
        BackBar(onBack)
        LazyColumn(
            Modifier.widthIn(max = 560.dp).fillMaxWidth().padding(horizontal = 15.dp),
            verticalArrangement = Arrangement.spacedBy(5.dp),
        ) {
            item {
                Text(
                    stringResource(R.string.warren_ui_routes),
                    Modifier.padding(start = 5.dp, top = 16.dp, bottom = 14.dp).semantics { heading() },
                    style = MaterialTheme.typography.headlineLarge,
                )
            }
            item {
                PreferenceToggleCard(
                    stringResource(R.string.warren_ui_accept_external_routes),
                    stringResource(R.string.warren_ui_accept_external_routes_detail),
                    acceptExternalRoutes,
                ) { onAction(if (it) WarrenAction.ENABLE_EXTERNAL_ROUTES else WarrenAction.DISABLE_EXTERNAL_ROUTES) }
            }
            item {
                PreferenceToggleCard(
                    stringResource(R.string.warren_ui_accept_dns),
                    stringResource(R.string.warren_ui_accept_dns_detail),
                    acceptDns,
                ) { onAction(if (it) WarrenAction.ENABLE_DNS else WarrenAction.DISABLE_DNS) }
            }
            if (showExitSection) {
                item { SectionHeading(stringResource(R.string.warren_ui_exit_node)) }
                if (exitNodeState is ExitNodeState.Unavailable) {
                    item(key = "exit:unavailable") {
                        ExitNodeUnavailableCard(
                            selectedIp = exitNodeState.selectedIp,
                            onTurnOff = { onAction(WarrenAction.SelectExitNode(null)) },
                        )
                    }
                }
                val lastExitIndex = availableExitNodes.size
                item(key = "exit:off") {
                    ExitNodeOptionCard(
                        title = stringResource(R.string.warren_ui_exit_node_off),
                        subtitle = stringResource(R.string.warren_ui_exit_node_off_detail),
                        selected = exitNodeState is ExitNodeState.Off,
                        activeTile = activeTile,
                        shape = groupedShape(0, lastExitIndex),
                        onClick = { onAction(WarrenAction.SelectExitNode(null)) },
                    )
                }
                itemsIndexed(availableExitNodes, key = { _, node -> "exit:${node.overlayIp}" }) { index, node ->
                    val selected = exitNodeState is ExitNodeState.Active && exitNodeState.node.overlayIp == node.overlayIp
                    ExitNodeOptionCard(
                        title = node.name.ifBlank { node.overlayIp },
                        subtitle = node.overlayIp.takeIf { node.name.isNotBlank() },
                        selected = selected,
                        activeTile = activeTile,
                        shape = groupedShape(index + 1, lastExitIndex),
                        onClick = { onAction(WarrenAction.SelectExitNode(node.overlayIp)) },
                    )
                }
                if (exitNodeState != ExitNodeState.Off) {
                    item(key = "exit:allow-lan") {
                        Box(Modifier.padding(top = 6.dp)) {
                            PreferenceToggleCard(
                                stringResource(R.string.warren_ui_exit_allow_lan),
                                stringResource(R.string.warren_ui_exit_allow_lan_detail),
                                exitAllowLan,
                            ) { onAction(WarrenAction.SetExitAllowLan(it)) }
                        }
                    }
                }
            }
            if (dns != null) {
                item { SectionHeading(stringResource(R.string.warren_ui_private_dns)) }
                val hasDomain = dns.domain != null
                val lastDnsIndex = (if (hasDomain) 1 else 0) + dns.rules.size - 1
                if (hasDomain) {
                    item(key = "dns:domain") {
                        RouteItemCard(
                            icon = R.drawable.warren_ui_internet,
                            tileColor = if (dns.active) activeTile else colors.surfaceContainerHigh,
                            iconTint = if (dns.active) colors.primary else colors.onSurfaceVariant,
                            title = dns.domain,
                            subtitle = stringResource(R.string.warren_ui_dns_internal_domain),
                            statusText = stringResource(if (dns.active) R.string.warren_ui_route_active else R.string.warren_ui_route_opted_out),
                            statusColor = if (dns.active) colors.primary else colors.onSurfaceVariant,
                            shape = groupedShape(0, lastDnsIndex),
                        )
                    }
                }
                itemsIndexed(dns.rules, key = { _, rule -> "dns:${rule.domain}" }) { index, rule ->
                    val active = rule.status == DnsRuleStatus.ACTIVE
                    val ns = rule.nameservers.joinToString(", ")
                    RouteItemCard(
                        icon = R.drawable.warren_ui_internet,
                        tileColor = if (active) activeTile else colors.surfaceContainerHigh,
                        iconTint = if (active) colors.primary else colors.onSurfaceVariant,
                        title = rule.label ?: rule.domain,
                        subtitle = if (rule.label != null) stringResource(R.string.warren_ui_route_detail, rule.domain, ns) else ns,
                        statusText = stringResource(if (active) R.string.warren_ui_route_active else R.string.warren_ui_route_opted_out),
                        statusColor = if (active) colors.primary else colors.onSurfaceVariant,
                        shape = groupedShape(index + if (hasDomain) 1 else 0, lastDnsIndex),
                    )
                }
                if (dns.active) {
                    item(key = "dns:strict-note") {
                        Text(
                            stringResource(R.string.warren_ui_dns_private_dns_note),
                            Modifier.padding(horizontal = 5.dp, vertical = 4.dp),
                            color = colors.onSurfaceVariant,
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }
                }
            }
            if (externalRoutes.isNotEmpty()) {
                item { SectionHeading(stringResource(R.string.warren_ui_external_routes)) }
                itemsIndexed(externalRoutes, key = { _, route -> "ext:${route.gatewayIp}/${route.cidr}" }) { index, route ->
                    val (tileColor, iconTint, statusColor) = when (route.status) {
                        ExternalRouteStatus.ACTIVE -> Triple(activeTile, colors.primary, colors.primary)
                        ExternalRouteStatus.OPTED_OUT -> Triple(colors.surfaceContainerHigh, colors.onSurfaceVariant, colors.onSurfaceVariant)
                        ExternalRouteStatus.LOCAL_CONFLICT -> Triple(colors.errorContainer, colors.onErrorContainer, colors.error)
                    }
                    val gw = route.gatewayName?.let { stringResource(R.string.warren_ui_external_route_gateway_named, it, route.gatewayIp) } ?: route.gatewayIp
                    val via = stringResource(R.string.warren_ui_external_route_via, gw)
                    val statusText = when (route.status) {
                        ExternalRouteStatus.ACTIVE -> {
                            val e2ee = stringResource(R.string.warren_ui_e2ee_path, stringResource(pathLabelRes(route.direct, route.wifi, encrypted = true)))
                            stringResource(R.string.warren_ui_route_detail, stringResource(R.string.warren_ui_route_active), e2ee)
                        }
                        ExternalRouteStatus.OPTED_OUT -> stringResource(R.string.warren_ui_route_opted_out)
                        ExternalRouteStatus.LOCAL_CONFLICT -> stringResource(R.string.warren_ui_external_route_conflict)
                    }
                    RouteItemCard(
                        icon = R.drawable.warren_ui_lan,
                        tileColor = tileColor,
                        iconTint = iconTint,
                        title = route.label ?: route.cidr,
                        subtitle = if (route.label != null) stringResource(R.string.warren_ui_route_detail, route.cidr, via) else via,
                        statusText = statusText,
                        statusColor = statusColor,
                        shape = groupedShape(index, externalRoutes.lastIndex),
                    )
                }
            }
            if (peers.isEmpty() && externalRoutes.isEmpty() && dns == null && !showExitSection) {
                item {
                    val message = when (routes) {
                        WarrenRoutes.Loading -> R.string.warren_ui_routes_loading
                        WarrenRoutes.Unavailable -> R.string.warren_ui_routes_unavailable
                        is WarrenRoutes.Ready -> R.string.warren_ui_routes_empty
                    }
                    Text(
                        stringResource(message),
                        Modifier.padding(start = 5.dp, end = 5.dp, top = 12.dp).semantics { liveRegion = LiveRegionMode.Polite },
                        color = colors.onSurfaceVariant,
                    )
                }
            } else if (peers.isNotEmpty() && (externalRoutes.isNotEmpty() || dns != null || showExitSection)) {
                item { SectionHeading(stringResource(R.string.warren_ui_devices)) }
            }
            itemsIndexed(peers, key = { _, peer -> peer.id }) { index, peer ->
                val expanded = peer.id == expandedId
                PeerCard(peer, expanded, groupedShape(index, peers.lastIndex)) {
                    expandedId = if (expanded) null else peer.id
                }
            }
            item { Box(Modifier.height(16.dp)) }
        }
    }
}

private fun pathLabelRes(direct: Boolean, wifi: Boolean, encrypted: Boolean): Int = when {
    direct && wifi -> R.string.warren_ui_direct_wifi
    direct -> R.string.warren_ui_direct
    encrypted -> R.string.warren_ui_blind_relay
    else -> R.string.warren_ui_relay
}

@Composable
private fun ExitNodeUnavailableCard(selectedIp: String, onTurnOff: () -> Unit) {
    val colors = MaterialTheme.colorScheme
    Surface(
        modifier = Modifier.fillMaxWidth().padding(bottom = 4.dp).semantics { liveRegion = LiveRegionMode.Polite },
        shape = RoundedCornerShape(20.dp),
        color = colors.errorContainer,
        contentColor = colors.onErrorContainer,
    ) {
        Row(
            Modifier.fillMaxWidth().padding(start = 16.dp, end = 8.dp, top = 10.dp, bottom = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(stringResource(R.string.warren_ui_exit_node_unavailable_title), style = MaterialTheme.typography.titleSmall)
                Text(
                    stringResource(R.string.warren_ui_exit_node_unavailable_detail, selectedIp),
                    style = MaterialTheme.typography.bodySmall,
                )
            }
            TextButton(onClick = onTurnOff) {
                Text(stringResource(R.string.warren_ui_exit_node_turn_off), color = colors.onErrorContainer)
            }
        }
    }
}

@Composable
private fun ExitNodeOptionCard(
    title: String,
    subtitle: String?,
    selected: Boolean,
    activeTile: Color,
    shape: Shape,
    onClick: () -> Unit,
) {
    val colors = MaterialTheme.colorScheme
    Surface(
        modifier = Modifier.fillMaxWidth().clip(shape).selectable(selected = selected, role = Role.RadioButton, onClick = onClick),
        shape = shape,
        color = colors.surfaceContainer,
        contentColor = colors.onSurface,
    ) {
        Row(
            Modifier.fillMaxWidth().heightIn(min = 60.dp).padding(horizontal = 14.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            IconTile(
                icon = R.drawable.warren_ui_internet,
                containerColor = if (selected) activeTile else colors.surfaceContainerHigh,
                contentColor = if (selected) colors.primary else colors.onSurfaceVariant,
            )
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(title, style = MaterialTheme.typography.titleMedium)
                subtitle?.let { Text(it, color = colors.onSurfaceVariant, style = MaterialTheme.typography.bodySmall) }
            }
            if (selected) {
                WarrenIcon(R.drawable.warren_ui_check, Modifier.size(20.dp), tint = colors.primary)
            }
        }
    }
}

@Composable
private fun SectionHeading(title: String) {
    Text(
        title,
        Modifier.padding(start = 5.dp, top = 14.dp, bottom = 4.dp).semantics { heading() },
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        style = MaterialTheme.typography.titleSmall,
    )
}

@Composable
private fun PreferenceToggleCard(
    title: String,
    description: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
) {
    val colors = MaterialTheme.colorScheme
    val shape = RoundedCornerShape(24.dp)
    Surface(
        modifier = Modifier.fillMaxWidth().padding(bottom = 6.dp).clip(shape)
            .toggleable(value = checked, role = Role.Switch, onValueChange = onCheckedChange),
        shape = shape,
        color = colors.surfaceContainer,
        contentColor = colors.onSurface,
    ) {
        Row(
            Modifier.fillMaxWidth().heightIn(min = 64.dp).padding(horizontal = 16.dp, vertical = 12.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(title, style = MaterialTheme.typography.titleMedium)
                Text(description, color = colors.onSurfaceVariant, style = MaterialTheme.typography.bodySmall)
            }
            Switch(checked = checked, onCheckedChange = null, modifier = Modifier.clearAndSetSemantics {})
        }
    }
}

@Composable
private fun RouteItemCard(
    icon: Int,
    tileColor: Color,
    iconTint: Color,
    title: String,
    subtitle: String,
    statusText: String,
    statusColor: Color,
    shape: Shape,
) {
    val colors = MaterialTheme.colorScheme
    Surface(shape = shape, color = colors.surfaceContainer, contentColor = colors.onSurface) {
        Row(
            Modifier.fillMaxWidth().heightIn(min = 65.dp).padding(horizontal = 14.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            IconTile(icon, tileColor, iconTint)
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(title, style = MaterialTheme.typography.titleMedium)
                Text(subtitle, color = colors.onSurfaceVariant, style = MaterialTheme.typography.bodySmall)
                Text(statusText, color = statusColor, style = MaterialTheme.typography.bodySmall)
            }
        }
    }
}

internal fun expandedPeerFill(colors: ColorScheme, dark: Boolean): Color =
    lerp(colors.surfaceContainerHigh, colors.primary, if (dark) 0.08f else 0.06f)

@Composable
private fun PeerCard(peer: PeerPath, expanded: Boolean, shape: Shape, onToggle: () -> Unit) {
    val colors = MaterialTheme.colorScheme
    val dark = isSystemInDarkTheme()
    val fill = if (expanded) expandedPeerFill(colors, dark) else colors.surfaceContainer
    val border = if (expanded) BorderStroke(1.dp, colors.primary.copy(alpha = if (dark) 0.28f else 0.24f)) else null
    val description = stringResource(if (expanded) R.string.warren_ui_expanded else R.string.warren_ui_collapsed)
    Surface(shape = shape, color = fill, contentColor = colors.onSurface, border = border) {
        Column {
            Surface(
                onClick = onToggle,
                modifier = Modifier.semantics { stateDescription = description },
                color = Color.Transparent,
                contentColor = colors.onSurface,
            ) {
                Row(
                    Modifier.fillMaxWidth().heightIn(min = 65.dp).padding(horizontal = 14.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    val tile = if (expanded) colors.primary.copy(alpha = if (dark) 0.18f else 0.14f) else colors.surfaceContainerHigh
                    IconTile(R.drawable.warren_ui_storage, tile, if (expanded) colors.primary else colors.onSurfaceVariant)
                    Column(Modifier.weight(1f)) {
                        Text(peer.name ?: peer.address, style = MaterialTheme.typography.titleMedium)
                        peer.hostname?.let { Text(it, color = colors.primary, style = MaterialTheme.typography.bodySmall) }
                        val base = stringResource(pathLabelRes(peer.direct, peer.wifi, peer.encrypted))
                        val path = if (peer.encrypted) stringResource(R.string.warren_ui_e2ee_path, base) else base
                        val detail = if (peer.name == null) path else stringResource(R.string.warren_ui_route_detail, peer.address, path)
                        Text(detail, color = colors.onSurfaceVariant, style = MaterialTheme.typography.bodySmall)
                    }
                    val angle by animateFloatAsState(if (expanded) 180f else 0f, label = "Route chevron")
                    WarrenIcon(
                        R.drawable.warren_ui_expand,
                        Modifier.size(22.dp).rotate(angle),
                        tint = if (expanded) colors.primary else colors.onSurfaceVariant,
                    )
                }
            }
            if (expanded) {
                Box(Modifier.fillMaxWidth().padding(bottom = 12.dp), contentAlignment = Alignment.Center) {
                    PathDiagram(relay = !peer.direct)
                }
            }
        }
    }
}

@Composable
private fun PathDiagram(relay: Boolean) {
    val colors = MaterialTheme.colorScheme
    val live = colors.primary
    val dark = isSystemInDarkTheme()
    val idle = colors.onSurfaceVariant.copy(alpha = if (dark) 0.40f else 0.42f)
    val packet = if (dark) colors.tertiary else colors.tertiaryContainer
    Box(Modifier.widthIn(max = 270.dp).fillMaxWidth().height(152.dp)) {
        Canvas(Modifier.fillMaxSize()) {
            val left = size.width * 0.15f
            val right = size.width * 0.85f
            val middle = size.width / 2f
            val top = 26.dp.toPx()
            val base = 120.dp.toPx()
            val curve = Path().apply {
                moveTo(left, base)
                cubicTo(size.width * 0.27f, base - 8.dp.toPx(), size.width * 0.27f, top + 16.dp.toPx(), middle, top)
                cubicTo(size.width * 0.73f, top + 16.dp.toPx(), size.width * 0.73f, base - 8.dp.toPx(), right, base)
            }
            val activeStroke = Stroke(3.4.dp.toPx(), cap = StrokeCap.Round)
            val dashes = PathEffect.dashPathEffect(floatArrayOf(3.dp.toPx(), 5.dp.toPx()))
            val idleStroke = Stroke(1.6.dp.toPx(), cap = StrokeCap.Round, pathEffect = dashes)
            drawPath(curve, if (relay) live else idle, style = if (relay) activeStroke else idleStroke)
            drawLine(
                if (relay) idle else live, Offset(left, base), Offset(right, base),
                strokeWidth = if (relay) idleStroke.width else activeStroke.width,
                cap = StrokeCap.Round, pathEffect = if (relay) dashes else null,
            )
            val dot = if (relay) Offset(size.width * 0.324f, 57.dp.toPx()) else Offset(middle, base)
            drawCircle(colors.primary, 5.1.dp.toPx(), dot)
            drawCircle(packet, 3.8.dp.toPx(), dot)
        }
        RouteNode(R.drawable.warren_ui_cloud, active = relay, RoundedCornerShape(12.dp),
            Modifier.align(Alignment.TopCenter).offset(y = 8.dp).size(36.dp), small = true)
        RouteNode(R.drawable.warren_ui_phone, active = true, RoundedCornerShape(15.dp),
            Modifier.diagramEndpoint(0.15f).offset(y = 98.dp).size(43.dp))
        RouteNode(R.drawable.warren_ui_storage, active = true, PeerNodeShape,
            Modifier.diagramEndpoint(0.85f).offset(y = 98.dp).size(43.dp))
    }
}

private fun Modifier.diagramEndpoint(fraction: Float) = layout { measurable, constraints ->
    val node = measurable.measure(constraints)
    layout(constraints.maxWidth, node.height) {
        node.place((constraints.maxWidth * fraction - node.width / 2f).toInt(), 0)
    }
}

private val PeerNodeShape = GenericShape { size, _ ->
    repeat(48) { step ->
        val angle = step * 2 * PI / 48
        val radius = 0.455 + 0.043 * cos(8 * angle)
        val x = size.width * (0.5 + radius * cos(angle)).toFloat()
        val y = size.height * (0.5 + radius * sin(angle)).toFloat()
        if (step == 0) moveTo(x, y) else lineTo(x, y)
    }
    close()
}

@Composable
private fun RouteNode(icon: Int, active: Boolean, shape: Shape, modifier: Modifier, small: Boolean = false) {
    val colors = MaterialTheme.colorScheme
    val dark = isSystemInDarkTheme()
    Surface(
        modifier = modifier,
        shape = shape,
        color = if (active) colors.primary else colors.onSurface.copy(alpha = if (dark) 0.10f else 0.08f),
        contentColor = if (active) colors.onPrimary else colors.onSurfaceVariant,
    ) {
        Box(contentAlignment = Alignment.Center) {
            WarrenIcon(icon, Modifier.size(if (small) 19.dp else 22.dp))
        }
    }
}

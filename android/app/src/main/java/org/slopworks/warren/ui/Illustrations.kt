package org.slopworks.warren.ui

import androidx.compose.animation.animateColor
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.updateTransition
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.GenericShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.ColorScheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.rotate
import androidx.compose.ui.graphics.drawscope.translate
import androidx.compose.ui.graphics.drawscope.withTransform
import androidx.compose.ui.graphics.lerp
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.unit.dp
import org.slopworks.warren.R

internal enum class TunnelMood { ACTIVE, OFF, RECOVERING }

internal data class TunnelPalette(
    val backdrop: Color,
    val face: Color,
    val middle: Color,
    val back: Color,
    val edge: Color,
    val line: Color,
    val shadow: Color,
    val packet: Color,
    val archShadowAlpha: Float,
    val packetShadowAlpha: Float,
)

internal fun tunnelPalette(colors: ColorScheme, dark: Boolean, mood: TunnelMood): TunnelPalette {
    if (mood == TunnelMood.OFF) return TunnelPalette(
        colors.surfaceContainer, colors.outline, colors.outlineVariant, colors.surfaceContainerHigh,
        colors.outline, colors.outlineVariant, colors.onSurface, colors.outline, 0.06f, 0.14f,
    )
    val container = if (mood == TunnelMood.ACTIVE) colors.primaryContainer else colors.secondaryContainer
    val primary = colors.primary
    if (dark) {
        val backdrop = if (container.luminance() > 0.22f) lerp(colors.surfaceContainer, container, 0.27f) else container
        return TunnelPalette(
            backdrop, lerp(primary, colors.onSurface, 0.14f), lerp(primary, backdrop, 0.36f),
            lerp(primary, backdrop, 0.60f), lerp(backdrop, colors.surface, 0.32f),
            lerp(primary, backdrop, 0.24f), colors.surface, colors.tertiary, 0.24f, 0.28f,
        )
    }
    val middle = lerp(primary, colors.primaryContainer, 0.52f)
    return TunnelPalette(
        container, lerp(primary, colors.primaryContainer, 0.19f), middle,
        lerp(middle, colors.primaryContainer, 0.5f), lerp(primary, colors.onPrimaryContainer, 0.25f),
        lerp(primary, colors.outline, 0.35f), colors.onPrimaryContainer, colors.tertiaryContainer, 0.11f, 0.14f,
    )
}

private val ActiveFrame = GenericShape { size, _ ->
    val (w, h) = size.width to size.height
    moveTo(0f, 0.54f * h)
    cubicTo(0f, 0.17f * h, 0.22f * w, 0f, 0.46f * w, 0f)
    cubicTo(0.74f * w, 0f, w, 0.17f * h, w, 0.49f * h)
    cubicTo(w, 0.82f * h, 0.82f * w, h, 0.55f * w, h)
    cubicTo(0.25f * w, h, 0f, 0.84f * h, 0f, 0.54f * h)
    close()
}

@Composable
internal fun TunnelIllustration(status: WarrenVpnStatus) {
    val mood = when (status) {
        WarrenVpnStatus.OFF, WarrenVpnStatus.DISCONNECTING -> TunnelMood.OFF
        WarrenVpnStatus.CONNECTING, WarrenVpnStatus.RECOVERING -> TunnelMood.RECOVERING
        WarrenVpnStatus.CONNECTED -> TunnelMood.ACTIVE
    }
    val colors = MaterialTheme.colorScheme
    val dark = isSystemInDarkTheme()
    val frame = when (mood) {
        TunnelMood.OFF -> RoundedCornerShape(64.dp)
        TunnelMood.RECOVERING -> RoundedCornerShape(65.dp, 90.dp, 65.dp, 90.dp)
        TunnelMood.ACTIVE -> ActiveFrame
    }
    val transition = updateTransition(mood, label = "Tunnel")
    @Composable fun col(label: String, sel: (TunnelPalette) -> Color) =
        transition.animateColor(label = label) { sel(tunnelPalette(colors, dark, it)) }
    @Composable fun flt(label: String, sel: (TunnelMood) -> Float) =
        transition.animateFloat(label = label) { sel(it) }

    val backdrop by col("Backdrop", TunnelPalette::backdrop)
    val face by col("Front arch", TunnelPalette::face)
    val middle by col("Middle arch", TunnelPalette::middle)
    val back by col("Rear arch", TunnelPalette::back)
    val edge by col("Arch edge", TunnelPalette::edge)
    val line by col("Ground line", TunnelPalette::line)
    val shadow by col("Shadow", TunnelPalette::shadow)
    val packet by col("Packet", TunnelPalette::packet)
    val archShadowAlpha by flt("Arch shadow alpha") { tunnelPalette(colors, dark, it).archShadowAlpha }
    val packetShadowAlpha by flt("Packet shadow alpha") { tunnelPalette(colors, dark, it).packetShadowAlpha }
    val spread by flt("Arch spacing") { if (it == TunnelMood.RECOVERING) 1f else 0f }
    val packetX by flt("Packet X") { when (it) { TunnelMood.ACTIVE -> 121f; TunnelMood.RECOVERING -> 93f; TunnelMood.OFF -> 77f } }
    val packetY by flt("Packet Y") { when (it) { TunnelMood.ACTIVE -> 124f; TunnelMood.RECOVERING -> 138f; TunnelMood.OFF -> 145f } }
    val off = mood == TunnelMood.OFF

    Canvas(Modifier.widthIn(max = 294.dp).fillMaxWidth().aspectRatio(1.48f).clip(frame).background(backdrop)) {
        val scale = minOf(size.width / 330f, size.height / 170f)
        withTransform({
            translate((size.width - 330f * scale) / 2f, (size.height - 170f * scale) / 2f)
            scale(scale, scale, pivot = Offset.Zero)
        }) {
            tunnelGround(line, dashed = mood != TunnelMood.ACTIVE, off = off)
            val frontShift = if (off) 7f else 7f * spread
            tunnelArch(206f + 17f * spread, 96f, 41f, 19f, back, edge, shadow, archShadowAlpha)
            tunnelArch(168f + 7f * spread, 114f, 45f, 22f, middle, edge, shadow, archShadowAlpha)
            tunnelArch(124f - frontShift, 135f, 49f, 23f, face, edge, shadow, archShadowAlpha)
            val radius = if (off) 7.5f else 10f
            drawOval(shadow.copy(alpha = packetShadowAlpha), Offset(packetX + 3f - radius, packetY + radius - 4f), Size(radius * 2.2f, 6f))
            drawCircle(packet, radius, Offset(packetX, packetY))
            drawCircle(Color.White.copy(alpha = 0.22f), radius * 0.28f, Offset(packetX - 2f, packetY - 3f))
        }
    }
}

private fun DrawScope.tunnelGround(line: Color, dashed: Boolean, off: Boolean) {
    for (i in -9..13) for (j in -9..9) {
        val x = 164f + i * 12f + j * 10f
        val y = 102f + i * 3.4f - j * 5.8f
        val dx = (x - 166f) / 162f
        val dy = (y - 99f) / 60f
        val radius = dx * dx + dy * dy
        if (radius < 1f) drawCircle(line.copy(alpha = (1f - radius) * 0.34f), 0.8f, Offset(x, y))
    }
    val cable = Path().apply {
        moveTo(5f, 124f)
        cubicTo(36f, 117f, 48f, 154f, 84f, 146f)
        cubicTo(105f, 143f, 107f, 139f, 124f, 130f)
        lineTo(233f, 80f)
        cubicTo(259f, 65f, 271f, 69f, 283f, 75f)
        cubicTo(297f, 80f, 305f, 80f, 324f, 74f)
    }
    drawPath(cable, line, alpha = if (off) 0.6f else 0.95f,
        style = Stroke(2f, cap = StrokeCap.Round, pathEffect = if (dashed) CableDashes else null))
    drawCircle(line, 2.7f, Offset(12f, 124f))
    drawCircle(line, 3f, Offset(318f, 76f))
}

private val CableDashes = PathEffect.dashPathEffect(floatArrayOf(2.5f, 5.5f))

private fun DrawScope.tunnelArch(
    x: Float, y: Float, radius: Float, stem: Float,
    face: Color, edge: Color, shadow: Color, shadowAlpha: Float,
) {
    rotate(9f, pivot = Offset(x + 7f, y - 1f)) {
        drawOval(shadow.copy(alpha = shadowAlpha), Offset(x - radius, y - 9f), Size(2f * radius + 14f, 16f))
    }
    val arch = archFace(radius, stem)
    for (depth in 10 downTo 1) translate(x + depth, y - depth * 0.53f) { drawPath(arch, edge) }
    translate(x, y) { drawPath(arch, face) }
}

private fun archFace(outer: Float, stem: Float): Path {
    val inner = outer - 14f
    val ot = outer * 0.55228475f
    val it = inner * 0.55228475f
    fun y(x: Float, h: Float) = h + x * 0.17f
    return Path().apply {
        moveTo(-outer, y(-outer, 0f))
        lineTo(-outer, y(-outer, -stem))
        cubicTo(-outer, y(-outer, -stem - ot), -ot, y(-ot, -stem - outer), 0f, -stem - outer)
        cubicTo(ot, y(ot, -stem - outer), outer, y(outer, -stem - ot), outer, y(outer, -stem))
        lineTo(outer, y(outer, 0f))
        lineTo(inner, y(inner, 0f))
        lineTo(inner, y(inner, -stem))
        cubicTo(inner, y(inner, -stem - it), it, y(it, -stem - inner), 0f, -stem - inner)
        cubicTo(-it, y(-it, -stem - inner), -inner, y(-inner, -stem - it), -inner, y(-inner, -stem))
        lineTo(-inner, y(-inner, 0f))
        close()
    }
}

@Composable
internal fun EnrollmentIllustration() {
    val colors = MaterialTheme.colorScheme
    val dark = isSystemInDarkTheme()
    Box(
        Modifier.widthIn(max = 294.dp).fillMaxWidth().aspectRatio(1.48f)
            .clip(RoundedCornerShape(74.dp, 28.dp, 74.dp, 28.dp))
            .background(colors.primaryContainer),
        contentAlignment = Alignment.Center,
    ) {
        Canvas(Modifier.fillMaxSize()) {
            val ring = colors.primary.copy(alpha = 0.24f)
            rotate(-30f) {
                drawOval(ring, Offset(size.width * 0.04f, size.height * 0.05f), size * 0.91f, style = Stroke(1.dp.toPx()))
                drawOval(ring, Offset(-size.width * 0.09f, -size.height * 0.06f), size * 1.14f, style = Stroke(1.dp.toPx()))
            }
        }
        EnrollmentTicket(Modifier.align(Alignment.Center).padding(end = 65.dp, bottom = 17.dp).rotate(-17f),
            colors.primary, colors.onPrimary, R.drawable.warren_ui_arch, 58)
        EnrollmentTicket(Modifier.align(Alignment.Center).padding(start = 69.dp, top = 21.dp).rotate(14f),
            if (dark) colors.tertiary else colors.tertiaryContainer,
            if (dark) colors.onTertiary else colors.onTertiaryContainer, R.drawable.warren_ui_qr, 66)
    }
}

@Composable
private fun EnrollmentTicket(modifier: Modifier, color: Color, ink: Color, icon: Int, iconSize: Int) {
    Surface(modifier.size(width = 99.dp, height = 120.dp), color = color, contentColor = ink,
        shape = RoundedCornerShape(20.dp), shadowElevation = 4.dp) {
        Box(contentAlignment = Alignment.Center) { WarrenIcon(icon, Modifier.size(iconSize.dp)) }
    }
}

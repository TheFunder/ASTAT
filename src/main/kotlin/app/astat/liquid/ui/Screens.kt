package app.astat.liquid.ui

import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.SizeTransform
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.animateDpAsState
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInVertically
import androidx.compose.animation.slideOutVertically
import androidx.compose.animation.togetherWith
import androidx.compose.ui.draw.clipToBounds
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.detectHorizontalDragGestures
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.hoverable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsHoveredAsState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicText
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.compositionLocalOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.layout.onGloballyPositioned
import androidx.compose.ui.layout.positionInRoot
import androidx.compose.ui.platform.LocalDensity
import java.util.LinkedHashMap
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.input.pointer.PointerIcon
import androidx.compose.ui.input.pointer.pointerHoverIcon
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.astat.liquid.core.CitrusCoreEngine
import app.astat.liquid.core.BackupCrypto
import app.astat.liquid.core.PulseEngine
import app.astat.liquid.core.PulseStage
import app.astat.liquid.core.QrHelper
import app.astat.liquid.engine.GlassRect
import app.astat.liquid.model.ActiveConnection
import app.astat.liquid.model.AstatTab
import app.astat.liquid.model.BackdropPreset
import app.astat.liquid.model.BackdropShape
import app.astat.liquid.model.BypassRightTab
import app.astat.liquid.model.ClientFingerprint
import app.astat.liquid.model.ConnectionMode
import app.astat.liquid.model.CustomRule
import app.astat.liquid.model.DnsPreset
import app.astat.liquid.model.GraphicsMode
import app.astat.liquid.model.LogFilter
import app.astat.liquid.model.LogLevel
import app.astat.liquid.model.NodeHealth
import app.astat.liquid.model.NodeHealthFilter
import app.astat.liquid.model.NodeSort
import app.astat.liquid.model.RoutingMode
import app.astat.liquid.model.RuleAction
import app.astat.liquid.model.RuleKind
import app.astat.liquid.model.ServerNode
import app.astat.liquid.model.Subscription
import app.astat.liquid.model.TrafficSample
import app.astat.liquid.model.TunStack
import app.astat.liquid.model.VpnStatus
import app.astat.liquid.model.VpnUiState
import java.awt.BorderLayout
import java.awt.FileDialog
import java.awt.Frame
import java.nio.file.Path as FilePath
import java.time.LocalDate
import java.time.format.DateTimeFormatter
import java.time.temporal.ChronoUnit
import javax.swing.ImageIcon
import javax.swing.JButton
import javax.swing.JDialog
import javax.swing.JLabel
import javax.swing.JOptionPane
import javax.swing.JPanel
import javax.swing.JPasswordField
import javax.swing.SwingUtilities
import javax.swing.border.EmptyBorder
import kotlin.math.roundToInt

/** Place a composable locked to exact integer pixels of a GPU GlassRect (zero shimmer). */
@Composable
fun GlassSlot(
    rect: GlassRect,
    density: Float,
    padDp: Dp = 20.dp,
    content: @Composable () -> Unit,
) {
    if (!rect.isVisible()) return
    val xPx = rect.left.roundToInt()
    val yPx = rect.top.roundToInt()
    val wDp = (rect.width / density).dp
    val hDp = (rect.height / density).dp
    Box(
        modifier = Modifier
            .offset { IntOffset(xPx, yPx) }
            .size(wDp, hDp)
            .padding(padDp),
    ) {
        content()
    }
}

@Composable
fun ZeroRippleBox(
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    contentAlignment: Alignment = Alignment.Center,
    content: @Composable () -> Unit,
) {
    val inter = remember { MutableInteractionSource() }
    Box(
        modifier = modifier
            .hoverable(inter)
            .pointerHoverIcon(PointerIcon.Hand)
            .clickable(interactionSource = inter, indication = null, onClick = onClick),
        contentAlignment = contentAlignment,
    ) {
        content()
    }
}

@Composable
fun GlassActionButton(
    label: String,
    onClick: () -> Unit,
    accent: Color = LiquidPalette.TextPrimary,
    active: Boolean = false,
    modifier: Modifier = Modifier,
) {
    val inter = remember { MutableInteractionSource() }
    val hovered by inter.collectIsHoveredAsState()
    val bg = when {
        active -> Color(0x6205080F)
        hovered -> Color(0x680E1420)
        else -> Color(0x4E05080F)
    }
    val borderBrush = Brush.verticalGradient(
        listOf(
            if (active) accent.copy(alpha = 0.36f) else Color.White.copy(alpha = 0.18f),
            Color.White.copy(alpha = 0.07f),
            if (active) accent.copy(alpha = 0.28f) else Color.White.copy(alpha = 0.20f),
        ),
    )
    Box(
        modifier = modifier
            .height(29.dp)
            .clip(CircleShape)
            .background(bg)
            .border(0.75.dp, borderBrush, CircleShape)
            .hoverable(inter)
            .pointerHoverIcon(PointerIcon.Hand)
            .clickable(interactionSource = inter, indication = null, onClick = onClick)
            .padding(horizontal = 12.dp),
        contentAlignment = Alignment.Center,
    ) {
        BasicText(
            text = label,
            maxLines = 1,
            style = TextStyle(
                fontFamily = LiquidFonts.Sans,
                fontWeight = FontWeight.Medium,
                fontSize = 11.2.sp,
                color = if (active) accent else LiquidPalette.TextPrimary.copy(alpha = 0.92f),
            ),
        )
    }
}

/** Slim hairline toggle switch (zero puffy glow, calm critically damped slide). */
@Composable
fun GlassToggle(
    checked: Boolean,
    onToggle: () -> Unit,
    accent: Color = LiquidPalette.AccentConnected,
) {
    val thumbX by animateDpAsState(
        targetValue = if (checked) 16.dp else 2.dp,
        animationSpec = spring(stiffness = 380f, dampingRatio = 0.90f),
    )
    val trackColor by animateColorAsState(
        targetValue = if (checked) accent.copy(alpha = 0.22f) else Color.White.copy(alpha = 0.06f),
    )
    val borderBrush = Brush.verticalGradient(
        listOf(
            if (checked) accent.copy(alpha = 0.42f) else Color.White.copy(alpha = 0.22f),
            Color.White.copy(alpha = 0.08f),
            if (checked) accent.copy(alpha = 0.34f) else Color.White.copy(alpha = 0.26f),
        ),
    )
    val thumbColor by animateColorAsState(
        targetValue = if (checked) accent else Color.White.copy(alpha = 0.80f),
    )
    val inter = remember { MutableInteractionSource() }
    Box(
        modifier = Modifier
            .size(34.dp, 20.dp)
            .clip(CircleShape)
            .background(trackColor)
            .border(0.75.dp, borderBrush, CircleShape)
            .hoverable(inter)
            .pointerHoverIcon(PointerIcon.Hand)
            .clickable(interactionSource = inter, indication = null, onClick = onToggle),
        contentAlignment = Alignment.CenterStart,
    ) {
        Box(
            modifier = Modifier
                .offset(x = thumbX)
                .size(14.dp)
                .clip(CircleShape)
                .background(thumbColor),
        )
    }
}

/**
 * Lightweight zero-recomposition registry that feeds every visible LiquidSlimSwitch's
 * pixel-exact track + 180 Hz animated thumb coordinates directly into liquid_glass.sksl,
 * giving ALL switches the exact same GPU crystal material as the left Node Pill!
 */
class GlassSwitchEntry(
    var track: GlassRect = GlassRect.Empty,
    var count: Int = 2,
    var padPx: Float = 0f,
    var thumbIndexProvider: () -> Float = { 0f },
)

class GlassSwitchRegistry {
    private val entries = LinkedHashMap<Any, GlassSwitchEntry>()

    fun update(key: Any, track: GlassRect, count: Int, padPx: Float, thumbIndexProvider: () -> Float) {
        val e = entries.getOrPut(key) { GlassSwitchEntry() }
        e.track = track
        e.count = count.coerceAtLeast(1)
        e.padPx = padPx
        e.thumbIndexProvider = thumbIndexProvider
    }

    fun remove(key: Any) {
        entries.remove(key)
    }

    fun snapshot(maxCount: Int = 6): Pair<List<GlassRect>, List<GlassRect>> {
        if (entries.isEmpty()) return emptyList<GlassRect>() to emptyList()
        val tracks = ArrayList<GlassRect>(maxCount)
        val thumbs = ArrayList<GlassRect>(maxCount)
        for (e in entries.values) {
            if (tracks.size >= maxCount) break
            val tr = e.track
            if (!tr.isVisible()) continue
            val innerW = (tr.width - e.padPx * 2f).coerceAtLeast(2f)
            val innerH = (tr.height - e.padPx * 2f).coerceAtLeast(2f)
            val segW = innerW / e.count.toFloat()
            val idx = e.thumbIndexProvider().coerceIn(0f, (e.count - 1).toFloat())
            val cx = tr.left + e.padPx + (idx + 0.5f) * segW
            val th = GlassRect(cx = cx, cy = tr.cy, halfW = segW * 0.5f, halfH = innerH * 0.5f, radius = innerH * 0.5f)
            tracks.add(tr)
            thumbs.add(th)
        }
        return tracks to thumbs
    }
}

val LocalGlassSwitchRegistry = compositionLocalOf<GlassSwitchRegistry?> { null }
val LocalSwitchCaptureEnabled = compositionLocalOf { true }

/**
 * Unified GPU crystal segmented switch rendered by `liquid_glass.sksl` (`shadeGlassSwitch`),
 * sharing the exact same refractive bevel, dark-crystal interior, depth shadow, Cauchy edge
 * dispersion, and hairline catch-light as the left `NL Амстердам 18 мс` pill!
 */
@Composable
fun <T> LiquidSlimSwitch(
    options: List<Pair<T, String>>,
    selected: T,
    onSelect: (T) -> Unit,
    modifier: Modifier = Modifier,
    height: Dp = 36.dp,
    fontSizeSp: Float = 11.2f,
    selfContained: Boolean = false,
) {
    val selectedIdx = options.indexOfFirst { it.first == selected }.coerceAtLeast(0)
    val animIdxState = animateFloatAsState(
        targetValue = selectedIdx.toFloat(),
        animationSpec = spring(stiffness = 380f, dampingRatio = 0.90f),
    )
    val registry = LocalGlassSwitchRegistry.current
    val captureEnabled = LocalSwitchCaptureEnabled.current && !selfContained
    val key = remember { Any() }
    val densityPx = LocalDensity.current.density
    val padPx = 3f * densityPx

    DisposableEffect(registry, key, captureEnabled) {
        if (!captureEnabled) registry?.remove(key)
        onDispose { registry?.remove(key) }
    }

    Box(
        modifier = modifier
            .height(height)
            .clip(CircleShape)
            .then(
                if (!captureEnabled) {
                    Modifier
                        .background(Color(0x9E090E18), CircleShape)
                        .border(
                            0.75.dp,
                            Brush.verticalGradient(
                                listOf(Color.White.copy(alpha = 0.22f), Color.White.copy(alpha = 0.08f), Color.White.copy(alpha = 0.16f)),
                            ),
                            CircleShape,
                        )
                } else {
                    Modifier
                },
            )
            .onGloballyPositioned { coords ->
                if (registry != null && captureEnabled && coords.isAttached) {
                    val pos = coords.positionInRoot()
                    val sz = coords.size
                    val rect = GlassRect.fromLTRB(
                        left = pos.x,
                        top = pos.y,
                        right = pos.x + sz.width,
                        bottom = pos.y + sz.height,
                        radius = sz.height * 0.5f,
                    )
                    registry.update(key, rect, options.size, padPx) { animIdxState.value }
                }
            }
            .padding(3.dp),
    ) {
        if (!captureEnabled && options.isNotEmpty()) {
            androidx.compose.foundation.layout.BoxWithConstraints(modifier = Modifier.fillMaxSize()) {
                val segW = maxWidth / options.size.toFloat()
                Box(
                    modifier = Modifier
                        .offset(x = segW * animIdxState.value.coerceIn(0f, (options.size - 1).toFloat()))
                        .width(segW)
                        .fillMaxHeight()
                        .clip(CircleShape)
                        .background(
                            Brush.verticalGradient(
                                listOf(Color.White.copy(alpha = 0.22f), Color.White.copy(alpha = 0.10f)),
                            ),
                        )
                        .border(
                            0.7.dp,
                            Brush.verticalGradient(
                                listOf(Color.White.copy(alpha = 0.28f), Color.White.copy(alpha = 0.08f)),
                            ),
                            CircleShape,
                        ),
                )
            }
        }
        Row(modifier = Modifier.fillMaxSize(), verticalAlignment = Alignment.CenterVertically) {
            options.forEach { (value, label) ->
                val isSelected = value == selected
                val inter = remember { MutableInteractionSource() }
                Box(
                    modifier = Modifier
                        .weight(1f)
                        .fillMaxHeight()
                        .clip(CircleShape)
                        .hoverable(inter)
                        .pointerHoverIcon(PointerIcon.Hand)
                        .clickable(interactionSource = inter, indication = null) { onSelect(value) }
                        .padding(horizontal = 4.dp),
                    contentAlignment = Alignment.Center,
                ) {
                    BasicText(
                        text = label,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        style = TextStyle(
                            fontFamily = LiquidFonts.Sans,
                            fontWeight = if (isSelected) FontWeight.SemiBold else FontWeight.Medium,
                            fontSize = fontSizeSp.sp,
                            color = if (isSelected) LiquidPalette.TextPrimary else LiquidPalette.TextSecondary.copy(alpha = 0.78f),
                            shadow = LiquidPalette.ClearTextShadow,
                        ),
                    )
                }
            }
        }
    }
}

/** Slim hairline glass slider for Hue Shift, Backdrop Intensity & Fluted Reed Strength. */
@Composable
fun GlassSlimSlider(
    value: Float,
    valueRange: ClosedFloatingPointRange<Float>,
    onValueChange: (Float) -> Unit,
    accent: Color,
    modifier: Modifier = Modifier,
) {
    val span = (valueRange.endInclusive - valueRange.start).coerceAtLeast(0.001f)
    val frac = ((value - valueRange.start) / span).coerceIn(0f, 1f)
    BoxWithConstraints(
        modifier = modifier
            .height(22.dp)
            .fillMaxWidth()
            .pointerHoverIcon(PointerIcon.Hand)
            .pointerInput(valueRange) {
                detectTapGestures { offset ->
                    val nf = (offset.x / size.width.coerceAtLeast(1)).coerceIn(0f, 1f)
                    onValueChange(valueRange.start + nf * span)
                }
            }
            .pointerInput(valueRange) {
                detectHorizontalDragGestures { change, _ ->
                    change.consume()
                    val nf = (change.position.x / size.width.coerceAtLeast(1)).coerceIn(0f, 1f)
                    onValueChange(valueRange.start + nf * span)
                }
            },
        contentAlignment = Alignment.CenterStart,
    ) {
        val trackW = maxWidth
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .height(3.dp)
                .clip(CircleShape)
                .background(Color.White.copy(alpha = 0.12f)),
        ) {
            Box(
                modifier = Modifier
                    .fillMaxWidth(frac)
                    .height(3.dp)
                    .clip(CircleShape)
                    .background(accent.copy(alpha = 0.80f)),
            )
        }
        Box(
            modifier = Modifier
                .offset(x = (trackW - 14.dp) * frac)
                .size(14.dp)
                .clip(CircleShape)
                .background(Color.White.copy(alpha = 0.92f))
                .border(0.75.dp, Color.White.copy(alpha = 0.50f), CircleShape),
        )
    }
}

@Composable
fun GlassInputField(
    value: String,
    placeholder: String,
    onValueChange: (String) -> Unit,
    modifier: Modifier = Modifier,
) {
    Box(
        modifier = modifier
            .height(32.dp)
            .clip(CircleShape)
            .background(Color(0x5205080F))
            .border(0.75.dp, Color.White.copy(alpha = 0.18f), CircleShape)
            .padding(horizontal = 12.dp),
        contentAlignment = Alignment.CenterStart,
    ) {
        if (value.isEmpty()) {
            BasicText(
                placeholder,
                maxLines = 1,
                style = TextStyle(fontFamily = LiquidFonts.Sans, fontSize = 11.5.sp, color = LiquidPalette.TextMuted),
            )
        }
        BasicTextField(
            value = value,
            onValueChange = onValueChange,
            singleLine = true,
            textStyle = TextStyle(fontFamily = LiquidFonts.Sans, fontSize = 11.5.sp, color = LiquidPalette.TextPrimary),
            cursorBrush = SolidColor(LiquidPalette.TextPrimary),
            modifier = Modifier.fillMaxWidth(),
        )
    }
}

@Composable
fun SectionCap(text: String) {
    BasicText(
        text = text,
        style = TextStyle(
            fontFamily = LiquidFonts.Mono,
            fontWeight = FontWeight.Medium,
            fontSize = 9.8.sp,
            color = LiquidPalette.TextMuted,
            letterSpacing = 1.4.sp,
            shadow = LiquidPalette.ClearTextShadow,
        ),
    )
}

@Composable
fun MiniTag(text: String, color: Color = LiquidPalette.TextSecondary, bgAlpha: Float = 0.08f) {
    Box(
        modifier = Modifier
            .clip(RoundedCornerShape(6.dp))
            .background(Color(0x5A05080F))
            .border(0.6.dp, color.copy(alpha = 0.28f), RoundedCornerShape(6.dp))
            .padding(horizontal = 6.dp, vertical = 2.dp),
    ) {
        BasicText(
            text = text,
            maxLines = 1,
            style = TextStyle(
                fontFamily = LiquidFonts.Mono,
                fontWeight = FontWeight.Medium,
                fontSize = 9.2.sp,
                color = color,
            ),
        )
    }
}

/**
 * Vertical "drum-roll" numeric transition:
 *   - value increased -> rolls cleanly bottom-to-top
 *   - value decreased -> rolls cleanly top-to-bottom
 */
@Composable
fun RollingMetricText(
    numericValue: Float,
    displayText: String,
    style: TextStyle,
    modifier: Modifier = Modifier,
) {
    AnimatedContent(
        targetState = displayText to numericValue,
        transitionSpec = {
            val goingUp = targetState.second >= initialState.second
            val enterDir = if (goingUp) 1 else -1
            val exitDir = -enterDir
            (slideInVertically(tween(320, easing = FastOutSlowInEasing)) { (it * 0.85f * enterDir).roundToInt() } +
                fadeIn(tween(260, easing = FastOutSlowInEasing))) togetherWith
                (slideOutVertically(tween(260, easing = FastOutSlowInEasing)) { (it * 0.85f * exitDir).roundToInt() } +
                    fadeOut(tween(180))) using
                SizeTransform(clip = true)
        },
        modifier = modifier.clipToBounds(),
        contentKey = { it.first },
    ) { (text, _) ->
        BasicText(text = text, maxLines = 1, style = style)
    }
}

private fun buildSmoothSpline(
    path: Path,
    points: List<Offset>,
    baselineY: Float,
    minY: Float,
    closeFill: Boolean,
): Path {
    path.reset()
    if (points.isEmpty()) return path
    val first = points.first()
    if (closeFill) {
        path.moveTo(first.x, baselineY)
        path.lineTo(first.x, first.y)
    } else {
        path.moveTo(first.x, first.y)
    }
    if (points.size == 1) {
        if (closeFill) {
            path.lineTo(first.x, baselineY)
            path.close()
        }
        return path
    }
    for (i in 0 until points.size - 1) {
        val p0 = points[(i - 1).coerceAtLeast(0)]
        val p1 = points[i]
        val p2 = points[i + 1]
        val p3 = points[(i + 2).coerceAtMost(points.size - 1)]
        val cp1x = p1.x + (p2.x - p0.x) / 6f
        val cp1y = (p1.y + (p2.y - p0.y) / 6f).coerceIn(minY, baselineY)
        val cp2x = p2.x - (p3.x - p1.x) / 6f
        val cp2y = (p2.y - (p3.y - p1.y) / 6f).coerceIn(minY, baselineY)
        path.cubicTo(cp1x, cp1y, cp2x, cp2y, p2.x, p2.y)
    }
    if (closeFill) {
        val last = points.last()
        path.lineTo(last.x, baselineY)
        path.close()
    }
    return path
}

@Composable
fun SparklineChart(
    history: List<TrafficSample>,
    connected: Boolean,
    accentDown: Color,
    accentUp: Color,
    modifier: Modifier = Modifier,
) {
    // Gently smooth the newest target scale so curve breathes without jagged jumps
    val targetMax = maxOf(
        history.maxOfOrNull { maxOf(it.downMbps, it.upMbps) } ?: 1f,
        if (connected) 14f else 1f,
    ) * 1.18f
    val animMax by animateFloatAsState(
        targetValue = targetMax,
        animationSpec = tween(420, easing = FastOutSlowInEasing),
    )
    val downFillPath = remember { Path() }
    val downLinePath = remember { Path() }
    val upLinePath = remember { Path() }
    val downPts = remember { ArrayList<Offset>(64) }
    val upPts = remember { ArrayList<Offset>(64) }

    Canvas(modifier = modifier) {
        if (history.size < 2) return@Canvas
        val w = size.width
        val h = size.height
        val safeMax = animMax.coerceAtLeast(1f)
        val baseY = h - 3f
        val topY = 6f

        drawLine(Color.White.copy(alpha = 0.08f), Offset(0f, h * 0.35f), Offset(w, h * 0.35f), 1f)
        drawLine(Color.White.copy(alpha = 0.08f), Offset(0f, h * 0.72f), Offset(w, h * 0.72f), 1f)

        val stepX = w / (history.size - 1).toFloat()
        downPts.clear()
        upPts.clear()
        history.forEachIndexed { idx, s ->
            val x = idx * stepX
            val dy = baseY - (s.downMbps / safeMax).coerceIn(0f, 1f) * (baseY - topY)
            val uy = baseY - (s.upMbps / safeMax).coerceIn(0f, 1f) * (baseY - topY)
            downPts.add(Offset(x, dy))
            upPts.add(Offset(x, uy))
        }

        val downFill = buildSmoothSpline(downFillPath, downPts, baseY, topY, closeFill = true)
        val downLine = buildSmoothSpline(downLinePath, downPts, baseY, topY, closeFill = false)
        val upLine = buildSmoothSpline(upLinePath, upPts, baseY, topY, closeFill = false)

        drawPath(
            path = downFill,
            brush = Brush.verticalGradient(
                listOf(accentDown.copy(alpha = if (connected) 0.14f else 0.04f), Color.Transparent),
            ),
        )
        drawPath(
            path = downLine,
            color = accentDown.copy(alpha = if (connected) 0.76f else 0.28f),
            style = Stroke(width = 1.9.dp.toPx(), cap = StrokeCap.Round, join = StrokeJoin.Round),
        )
        drawPath(
            path = upLine,
            color = accentUp.copy(alpha = if (connected) 0.48f else 0.20f),
            style = Stroke(width = 1.25.dp.toPx(), cap = StrokeCap.Round, join = StrokeJoin.Round),
        )
    }
}

fun pingColor(ms: Int): Color = when {
    ms <= 0 -> LiquidPalette.TextMuted
    ms < 80 -> LiquidPalette.AccentConnected
    ms < 150 -> LiquidPalette.AccentWarn
    else -> LiquidPalette.AccentDanger
}

fun pingDisplayAndColor(health: NodeHealth): Pair<String, Color> = when (health) {
    is NodeHealth.Alive -> "${health.ms} мс" to pingColor(health.ms)
    is NodeHealth.Cached -> "~${health.ms} мс" to LiquidPalette.AccentConnecting
    is NodeHealth.Testing -> "тест…" to LiquidPalette.AccentConnecting
    is NodeHealth.Dead -> health.reason.ifBlank { "ошибка" } to LiquidPalette.AccentDanger
    is NodeHealth.Untested -> "—" to LiquidPalette.TextMuted
}

/**
 * Pure helper for Prism v7 node ordering:
 * - While `pingingAll` streams updates, locks rows to `pinnedOrder` (`_pinned`) so rows never jump.
 * - `NodeSort.Ping` places `<= 0` (`0` untested / `-1` dead) strictly at the END.
 */
internal fun sortNodesForPrism(
    nodes: List<ServerNode>,
    sort: NodeSort,
    pinnedOrder: List<String>,
    pingingAll: Boolean,
): List<ServerNode> {
    if (pingingAll && pinnedOrder.isNotEmpty()) {
        val rank = pinnedOrder.withIndex().associate { (i, id) -> id to i }
        return nodes.sortedBy { rank[it.id] ?: Int.MAX_VALUE }
    }
    return when (sort) {
        NodeSort.Default -> nodes
        NodeSort.Ping -> nodes.sortedWith(
            compareBy<ServerNode> { if (it.basePingMs > 0) 0 else 1 }
                .thenBy { if (it.basePingMs > 0) it.basePingMs else Int.MAX_VALUE }
                .thenBy { it.city },
        )
        NodeSort.Name -> nodes.sortedBy { it.city }
        NodeSort.Protocol -> nodes.sortedBy { it.protocolLabel }
    }
}

private val subExpireRegex = Regex("""(\d{2})\.(\d{2})\.(\d{4})""")
private val subExpireFmt = DateTimeFormatter.ofPattern("dd.MM.yyyy")

internal fun subscriptionWarningPill(sub: Subscription, today: LocalDate = LocalDate.now()): Pair<String, Color>? {
    if (sub.totalGb > 0f) {
        val pct = (sub.usedGb / sub.totalGb) * 100f
        if (pct >= 100f) return "исчерпан" to LiquidPalette.AccentDanger
        if (pct >= 85f) return "${pct.roundToInt()}%" to LiquidPalette.AccentWarn
    }
    val m = subExpireRegex.find(sub.expireLabel)
    if (m != null) {
        val exp = runCatching { LocalDate.parse(m.value, subExpireFmt) }.getOrNull()
        if (exp != null) {
            val days = ChronoUnit.DAYS.between(today, exp)
            if (days < 0) return "истекла" to LiquidPalette.AccentDanger
            if (days <= 7) return "ост. ${days}д" to LiquidPalette.AccentWarn
        }
    }
    return null
}

private fun pickNativeFileAsync(
    title: String,
    mode: Int,
    defaultFile: String? = null,
    allowedExtensions: Set<String>? = null,
    parent: Frame? = null,
    onPicked: (FilePath) -> Unit,
) {
    SwingUtilities.invokeLater {
        val dlg = FileDialog(parent, title, mode)
        if (!defaultFile.isNullOrBlank()) dlg.file = defaultFile
        if (!allowedExtensions.isNullOrEmpty()) {
            dlg.filenameFilter = java.io.FilenameFilter { _, name ->
                val lower = name.lowercase()
                allowedExtensions.any { lower.endsWith(".$it") }
            }
            if (mode == FileDialog.LOAD) {
                dlg.file = allowedExtensions.joinToString(";") { "*.$it" }
            }
        }
        dlg.isVisible = true
        val dir = dlg.directory
        val file = dlg.file
        if (dir != null && file != null) {
            onPicked(java.io.File(dir, file).toPath())
        }
    }
}

private fun pickQrImageFileAsync(onPicked: (FilePath) -> Unit) {
    pickNativeFileAsync(
        title = "Выберите изображение с QR-кодом",
        mode = FileDialog.LOAD,
        allowedExtensions = setOf("png", "jpg", "jpeg", "bmp", "gif"),
        onPicked = onPicked,
    )
}

private fun showQrExportDialogAsync(title: String, uri: String) {
    SwingUtilities.invokeLater {
        runCatching {
            val img = QrHelper.renderQr(uri, 340)
            val dlg = JDialog().apply {
                this.title = "QR — $title"
                isModal = false
                defaultCloseOperation = JDialog.DISPOSE_ON_CLOSE
                layout = BorderLayout(10, 10)
                runCatching {
                    val iconStream = Thread.currentThread().contextClassLoader.getResourceAsStream("icons/app_icon.png")
                    if (iconStream != null) {
                        setIconImage(iconStream.use { javax.imageio.ImageIO.read(it) })
                    }
                }
            }
            val panel = JPanel(BorderLayout(8, 8)).apply {
                background = java.awt.Color(12, 17, 26)
                border = EmptyBorder(14, 14, 14, 14)
                add(JLabel(ImageIcon(img)), BorderLayout.CENTER)
                val saveBtn = JButton("Сохранить PNG").apply {
                    addActionListener {
                        pickNativeFileAsync(
                            title = "Сохранить QR PNG",
                            mode = FileDialog.SAVE,
                            defaultFile = "astat-node-qr.png",
                            allowedExtensions = setOf("png"),
                            onPicked = { path -> QrHelper.saveQrPng(uri, path, 512) },
                        )
                    }
                }
                add(saveBtn, BorderLayout.SOUTH)
            }
            dlg.contentPane = panel
            dlg.pack()
            dlg.setLocationRelativeTo(null)
            dlg.isVisible = true
        }
    }
}

private fun promptBackupExportAsync(onExport: (FilePath, String) -> Unit) {
    SwingUtilities.invokeLater {
        val pw1 = JPasswordField(20)
        val pw2 = JPasswordField(20)
        val panel = JPanel(java.awt.GridLayout(0, 1, 4, 4)).apply {
            add(JLabel("Пароль резервной копии (мин. ${BackupCrypto.MIN_PASSPHRASE_LENGTH} символов):"))
            add(pw1)
            add(JLabel("Повторите пароль:"))
            add(pw2)
        }
        val ok = JOptionPane.showConfirmDialog(null, panel, "Экспорт ASTATBAK1", JOptionPane.OK_CANCEL_OPTION, JOptionPane.PLAIN_MESSAGE)
        if (ok != JOptionPane.OK_OPTION) return@invokeLater
        val p1 = String(pw1.password)
        val p2 = String(pw2.password)
        pw1.password.fill('\u0000')
        pw2.password.fill('\u0000')
        if (p1.length < BackupCrypto.MIN_PASSPHRASE_LENGTH || p1 != p2) {
            JOptionPane.showMessageDialog(null, "Пароли не совпадают или короче ${BackupCrypto.MIN_PASSPHRASE_LENGTH} символов.")
            return@invokeLater
        }
        pickNativeFileAsync(
            title = "Сохранить резервную копию ASTATBAK1",
            mode = FileDialog.SAVE,
            defaultFile = "astat-backup.astatbak",
            onPicked = { path -> onExport(path, p1) },
        )
    }
}

private fun promptBackupImportAsync(onImport: (FilePath, String) -> Unit) {
    pickNativeFileAsync(
        title = "Выберите файл резервной копии ASTATBAK1",
        mode = FileDialog.LOAD,
        onPicked = { path ->
            val pw = JPasswordField(20)
            val ok = JOptionPane.showConfirmDialog(null, pw, "Пароль резервной копии", JOptionPane.OK_CANCEL_OPTION, JOptionPane.PLAIN_MESSAGE)
            if (ok != JOptionPane.OK_OPTION) return@pickNativeFileAsync
            val pass = String(pw.password)
            pw.password.fill('\u0000')
            if (pass.isNotEmpty()) onImport(path, pass)
        },
    )
}

@Composable
fun NavGlyph(tab: AstatTab, tint: Color) {
    Canvas(modifier = Modifier.size(18.dp)) {
        val sw = 1.6.dp.toPx()
        val w = size.width
        val h = size.height
        when (tab) {
            AstatTab.Home -> {
                val p = Path().apply {
                    moveTo(w * 0.14f, h * 0.48f)
                    lineTo(w * 0.50f, h * 0.16f)
                    lineTo(w * 0.86f, h * 0.48f)
                    moveTo(w * 0.25f, h * 0.42f)
                    lineTo(w * 0.25f, h * 0.84f)
                    lineTo(w * 0.75f, h * 0.84f)
                    lineTo(w * 0.75f, h * 0.42f)
                }
                drawPath(p, tint, style = Stroke(sw, cap = StrokeCap.Round, join = StrokeJoin.Round))
            }
            AstatTab.Servers -> {
                drawRoundRect(tint, Offset(w * 0.16f, h * 0.16f), Size(w * 0.68f, h * 0.27f), CornerRadius(3f, 3f), Stroke(sw))
                drawRoundRect(tint, Offset(w * 0.16f, h * 0.56f), Size(w * 0.68f, h * 0.27f), CornerRadius(3f, 3f), Stroke(sw))
                drawCircle(tint, 1.3.dp.toPx(), Offset(w * 0.30f, h * 0.295f))
                drawCircle(tint, 1.3.dp.toPx(), Offset(w * 0.30f, h * 0.695f))
            }
            AstatTab.Bypass -> {
                val shield = Path().apply {
                    moveTo(w * 0.50f, h * 0.13f)
                    lineTo(w * 0.82f, h * 0.26f)
                    lineTo(w * 0.82f, h * 0.52f)
                    quadraticTo(w * 0.82f, h * 0.76f, w * 0.50f, h * 0.88f)
                    quadraticTo(w * 0.18f, h * 0.76f, w * 0.18f, h * 0.52f)
                    lineTo(w * 0.18f, h * 0.26f)
                    close()
                }
                drawPath(shield, tint, style = Stroke(sw, cap = StrokeCap.Round, join = StrokeJoin.Round))
                drawLine(tint, Offset(w * 0.36f, h * 0.52f), Offset(w * 0.46f, h * 0.62f), sw, StrokeCap.Round)
                drawLine(tint, Offset(w * 0.46f, h * 0.62f), Offset(w * 0.66f, h * 0.40f), sw, StrokeCap.Round)
            }
            AstatTab.Settings -> {
                drawCircle(tint, w * 0.16f, Offset(w * 0.5f, h * 0.5f), style = Stroke(sw))
                drawCircle(tint, w * 0.34f, Offset(w * 0.5f, h * 0.5f), style = Stroke(sw * 0.85f))
            }
        }
    }
}

// =====================================================================
// TAB 2: СЕРВЕРЫ, ПОДПИСКИ, ИМПОРТ И ДЕТАЛЬНАЯ КАРТОЧКА НОДЫ
// =====================================================================
@Composable
fun ServersTabContent(
    vpn: VpnUiState,
    card0: GlassRect,
    card1: GlassRect,
    card2: GlassRect,
    density: Float,
    onInspectNode: (ServerNode) -> Unit,
    onSelectAndConnect: (ServerNode) -> Unit,
    onToggleFavorite: (String) -> Unit,
    onDeleteNode: (String) -> Unit,
    onCopyNodeUri: (String) -> Unit,
    onRefreshSubscription: (String) -> Unit,
    onDeleteSubscription: (String) -> Unit,
    onToggleImportForm: () -> Unit,
    onImportName: (String) -> Unit,
    onImportValue: (String) -> Unit,
    onSubmitImport: () -> Unit,
    onImportClipboard: () -> Unit,
    onImportQrFile: (FilePath) -> Unit,
    onSearch: (String) -> Unit,
    onFilterSub: (String?) -> Unit,
    onToggleOnlyFavorites: () -> Unit,
    onHealthFilter: (NodeHealthFilter) -> Unit,
    onSort: (NodeSort) -> Unit,
    onPingAll: () -> Unit,
    onPickFastest: () -> Unit,
) {
    // Card 0: Подписки + импорт подписки/URI/буфера/QR
    GlassSlot(card0, density, padDp = 20.dp) {
        Column(modifier = Modifier.fillMaxSize()) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column {
                    SectionCap("ПОДПИСКИ (${vpn.subscriptions.size})")
                    Spacer(Modifier.height(3.dp))
                    BasicText(
                        "Серверы и провайдеры",
                        style = TextStyle(
                            fontFamily = LiquidFonts.Brand,
                            fontWeight = FontWeight.SemiBold,
                            fontSize = 18.sp,
                            color = LiquidPalette.TextPrimary,
                            letterSpacing = (-0.4).sp,
                        ),
                    )
                }
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    GlassActionButton(label = "Авто", onClick = onPickFastest, active = !vpn.manualNodePinned, accent = LiquidPalette.AccentConnected)
                    GlassActionButton(label = if (vpn.pingingAll) "Замер…" else "Пинг", onClick = onPingAll, active = vpn.pingingAll, accent = LiquidPalette.AccentConnecting)
                    GlassActionButton(label = "Из буфера", onClick = onImportClipboard)
                    GlassActionButton(label = "QR файл", onClick = { pickQrImageFileAsync(onImportQrFile) })
                    GlassActionButton(label = if (vpn.showImportForm) "Закрыть" else "+ Импорт", onClick = onToggleImportForm, active = vpn.showImportForm)
                    GlassActionButton(label = "Обновить", onClick = { vpn.subscriptions.forEach { onRefreshSubscription(it.id) } })
                }
            }

            Spacer(Modifier.height(12.dp))

            if (vpn.showImportForm) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    GlassInputField(vpn.importName, "Название (например, Backup EU)", onImportName, Modifier.weight(0.30f))
                    GlassInputField(vpn.importValue, "https://..., vless://, hy2://, anytls://, socks5://, awg://", onImportValue, Modifier.weight(0.57f))
                    GlassActionButton(label = "Добавить", onClick = onSubmitImport, active = true, accent = LiquidPalette.AccentConnected)
                }
                Spacer(Modifier.height(10.dp))
                BasicText(
                    "Импорт подписок (Base64 / YAML / JSON), URI (VLESS, Hy2, WebRTC, Trojan, SS, TUIC, AnyTLS, SOCKS5, HTTP, WG, AWG) и AmneziaWG INI.",
                    style = TextStyle(fontFamily = LiquidFonts.Sans, fontSize = 10.8.sp, color = LiquidPalette.TextSecondary),
                )
            } else {
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    if (vpn.subscriptions.isEmpty()) {
                        BasicText(
                            "Подписок пока нет — нажмите «+ Импорт», чтобы загрузить реальные узлы.",
                            style = TextStyle(fontFamily = LiquidFonts.Sans, fontSize = 12.sp, color = LiquidPalette.TextSecondary),
                        )
                    } else {
                        vpn.subscriptions.take(3).forEach { sub ->
                            SubscriptionTile(
                                sub = sub,
                                selected = vpn.nodeFilterSubId == sub.id,
                                onSelect = { onFilterSub(if (vpn.nodeFilterSubId == sub.id) null else sub.id) },
                                onRefresh = { onRefreshSubscription(sub.id) },
                                onDelete = { onDeleteSubscription(sub.id) },
                                modifier = Modifier.weight(1f),
                            )
                        }
                    }
                }
            }
        }
    }

    // Card 1: Поиск, здоровье, фильтры и список нод (_pinned при замере!)
    GlassSlot(card1, density, padDp = 18.dp) {
        val q = vpn.nodeSearch.trim().lowercase()
        val healthStats = remember(vpn.nodes, vpn.nodeHealthMap) {
            var alive = 0
            var dead = 0
            var testing = 0
            vpn.nodes.forEach { n ->
                when (vpn.healthOf(n)) {
                    is NodeHealth.Alive, is NodeHealth.Cached -> alive++
                    is NodeHealth.Dead -> dead++
                    is NodeHealth.Testing -> testing++
                    is NodeHealth.Untested -> Unit
                }
            }
            Triple(alive, dead, testing)
        }
        val aliveCount = healthStats.first
        val deadCount = healthStats.second
        val testingCount = healthStats.third
        val totalNodes = vpn.nodes.size.coerceAtLeast(1)

        val visibleNodes = remember(
            vpn.nodes,
            vpn.nodeFilterSubId,
            vpn.onlyFavorites,
            vpn.favoriteIds,
            vpn.nodeHealthFilter,
            vpn.nodeHealthMap,
            vpn.nodeSort,
            vpn.pinnedNodeOrder,
            vpn.pingingAll,
            q,
        ) {
            val base = vpn.nodes.filter { node ->
                val subOk = vpn.nodeFilterSubId == null || node.subscriptionId == vpn.nodeFilterSubId
                val favOk = !vpn.onlyFavorites || node.id in vpn.favoriteIds
                val h = vpn.healthOf(node)
                val healthOk = when (vpn.nodeHealthFilter) {
                    NodeHealthFilter.All -> true
                    NodeHealthFilter.Alive -> h.isAlive
                    NodeHealthFilter.HideDead -> h !is NodeHealth.Dead
                }
                val qOk = q.isEmpty() ||
                    node.city.lowercase().contains(q) ||
                    node.protocolLabel.lowercase().contains(q) ||
                    node.endpoint.lowercase().contains(q)
                subOk && favOk && healthOk && qOk
            }
            sortNodesForPrism(base, vpn.nodeSort, vpn.pinnedNodeOrder, vpn.pingingAll)
        }

        Column(modifier = Modifier.fillMaxSize()) {
            // Health summary + stacked progress bar
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                BasicText(
                    "$aliveCount / ${vpn.nodes.size} живых · $deadCount не отвечают · $testingCount тест…",
                    style = TextStyle(fontFamily = LiquidFonts.Mono, fontSize = 10.sp, color = LiquidPalette.TextSecondary),
                )
                if (!vpn.pingNotice.isNullOrBlank()) {
                    BasicText(
                        vpn.pingNotice,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        style = TextStyle(fontFamily = LiquidFonts.Sans, fontSize = 9.5.sp, color = LiquidPalette.AccentWarn),
                    )
                }
            }
            Spacer(Modifier.height(4.dp))
            Row(
                modifier = Modifier.fillMaxWidth().height(3.dp).clip(CircleShape).background(Color.White.copy(alpha = 0.08f)),
            ) {
                if (aliveCount > 0) {
                    Box(modifier = Modifier.weight(aliveCount.toFloat()).fillMaxHeight().background(LiquidPalette.AccentConnected.copy(alpha = 0.85f)))
                }
                if (testingCount > 0) {
                    Box(modifier = Modifier.weight(testingCount.toFloat()).fillMaxHeight().background(LiquidPalette.AccentConnecting.copy(alpha = 0.85f)))
                }
                if (deadCount > 0) {
                    Box(modifier = Modifier.weight(deadCount.toFloat()).fillMaxHeight().background(LiquidPalette.AccentDanger.copy(alpha = 0.72f)))
                }
                val rem = (totalNodes - aliveCount - testingCount - deadCount).coerceAtLeast(0)
                if (rem > 0) {
                    Box(modifier = Modifier.weight(rem.toFloat()).fillMaxHeight().background(Color.Transparent))
                }
            }

            Spacer(Modifier.height(9.dp))

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                GlassInputField(vpn.nodeSearch, "Поиск города, протокола, хоста…", onSearch, Modifier.weight(1f))
                LiquidSlimSwitch(
                    options = NodeHealthFilter.entries.map { it to it.label },
                    selected = vpn.nodeHealthFilter,
                    onSelect = onHealthFilter,
                    height = 29.dp,
                    fontSizeSp = 9.6f,
                    modifier = Modifier.width(232.dp),
                )
                GlassActionButton(
                    label = "★ ${vpn.favoriteIds.size}",
                    active = vpn.onlyFavorites,
                    accent = LiquidPalette.AccentConnected,
                    onClick = onToggleOnlyFavorites,
                )
            }
            Spacer(Modifier.height(8.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                SectionCap(if (vpn.pingingAll) "УЗЛЫ (${visibleNodes.size}) · ЗАКРЕПЛЕНЫ" else "УЗЛЫ (${visibleNodes.size})")
                LiquidSlimSwitch(
                    options = NodeSort.entries.map { it to it.label },
                    selected = vpn.nodeSort,
                    onSelect = onSort,
                    height = 28.dp,
                    fontSizeSp = 10.4f,
                    modifier = Modifier.width(276.dp),
                )
            }

            Spacer(Modifier.height(8.dp))

            LazyColumn(
                modifier = Modifier.fillMaxWidth().weight(1f),
                verticalArrangement = Arrangement.spacedBy(7.dp),
            ) {
                items(visibleNodes, key = { it.id }) { node ->
                    ServerNodeRow(
                        node = node,
                        health = vpn.healthOf(node),
                        selected = node.id == vpn.selectedNodeId,
                        active = node.id == vpn.selectedNodeId,
                        live = node.id == vpn.selectedNodeId && vpn.status == VpnStatus.Connected,
                        inUse = node.id in vpn.inUseNodeIds,
                        favorite = node.id in vpn.favoriteIds,
                        onClick = { onInspectNode(node) },
                        onToggleFavorite = { onToggleFavorite(node.id) },
                    )
                }
            }
        }
    }

    // Card 2: Детальная карточка выбранной ноды
    GlassSlot(card2, density, padDp = 20.dp) {
        val node = vpn.inspectedNode
        val isActive = node.id == vpn.selectedNodeId
        val isLive = isActive && vpn.status == VpnStatus.Connected
        Column(modifier = Modifier.fillMaxSize(), verticalArrangement = Arrangement.SpaceBetween) {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    SectionCap("ИНСПЕКТОР УЗЛА")
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        CountryFlagBadge(node.countryCode, widthDp = 22.dp, heightDp = 15.dp)
                        MiniTag(node.countryCode, LiquidPalette.TextPrimary)
                    }
                }
                BasicText(
                    node.city,
                    style = TextStyle(fontFamily = LiquidFonts.Brand, fontWeight = FontWeight.SemiBold, fontSize = 20.sp, color = LiquidPalette.TextPrimary),
                )
                BasicText(
                    node.country,
                    style = TextStyle(fontFamily = LiquidFonts.Sans, fontSize = 12.sp, color = LiquidPalette.TextSecondary),
                )
                val nodeIsAccent = node.obfsKind.equals("webrtc", ignoreCase = true) || node.protocolKind == "vkturn"
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    MiniTag(
                        node.protocolLabel,
                        if (nodeIsAccent) Color(0xFF5AE2E2) else LiquidPalette.TextSecondary,
                        bgAlpha = if (nodeIsAccent) 0.16f else 0.12f,
                    )
                    MiniTag(node.transport, LiquidPalette.TextSecondary)
                    if (node.skipCertVerify || node.insecure) {
                        MiniTag("TLS !", LiquidPalette.AccentWarn, bgAlpha = 0.18f)
                    }
                }

                Box(modifier = Modifier.fillMaxWidth().height(1.dp).background(Color.White.copy(alpha = 0.08f)))

                DetailKV("Адрес", node.endpoint)
                DetailKV("Защита", node.security)
                if (!node.congestionController.isNullOrBlank()) {
                    DetailKV("Контроль перегрузки", node.congestionController)
                }
                if (!node.backupPorts.isNullOrBlank()) {
                    DetailKV("Backup-порты", node.backupPorts)
                }
                DetailKV("SNI", node.sni)
                DetailKV("Задержка", if (node.basePingMs > 0) "${node.basePingMs} мс" else "—", LiquidPalette.TextPrimary)
            }

            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                GlassActionButton(
                    label = if (isLive) "Подключён сейчас" else "Подключить",
                    active = true,
                    accent = LiquidPalette.AccentConnected,
                    onClick = { onSelectAndConnect(node) },
                    modifier = Modifier.fillMaxWidth(),
                )
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    GlassActionButton(
                        label = if (vpn.uriCopiedId == node.id) "Скопировано" else "URI",
                        onClick = { onCopyNodeUri(node.id) },
                        modifier = Modifier.weight(1f),
                    )
                    GlassActionButton(
                        label = "QR",
                        onClick = {
                            val uri = node.rawUri ?: "${node.protocolKind}://${node.endpoint}"
                            showQrExportDialogAsync(node.city, uri)
                        },
                    )
                    GlassActionButton(
                        label = "Удалить",
                        accent = LiquidPalette.AccentDanger,
                        onClick = { onDeleteNode(node.id) },
                    )
                }
            }
        }
    }
}

@Composable
private fun DetailKV(label: String, value: String, valueColor: Color = LiquidPalette.TextPrimary) {
    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
        BasicText(label, style = TextStyle(fontFamily = LiquidFonts.Sans, fontSize = 11.sp, color = LiquidPalette.TextMuted, shadow = LiquidPalette.ClearTextShadow))
        BasicText(
            value,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            style = TextStyle(fontFamily = LiquidFonts.Mono, fontSize = 11.sp, color = valueColor, shadow = LiquidPalette.ClearTextShadow),
        )
    }
}

@Composable
private fun RefreshIconButton(
    isUpdating: Boolean,
    onClick: () -> Unit,
) {
    val inter = remember { MutableInteractionSource() }
    val hovered by inter.collectIsHoveredAsState()
    val rot by animateFloatAsState(
        targetValue = if (isUpdating) 360f else 0f,
        animationSpec = tween(durationMillis = if (isUpdating) 900 else 200, easing = FastOutSlowInEasing),
    )
    val tint = if (isUpdating) LiquidPalette.AccentConnecting else if (hovered) LiquidPalette.TextPrimary else LiquidPalette.TextSecondary
    Box(
        modifier = Modifier
            .size(28.dp)
            .clip(RoundedCornerShape(8.dp))
            .background(if (hovered || isUpdating) Color(0x660E1420) else Color(0x4E05080F))
            .border(
                0.75.dp,
                if (isUpdating) LiquidPalette.AccentConnecting.copy(alpha = 0.42f) else Color.White.copy(alpha = if (hovered) 0.24f else 0.14f),
                RoundedCornerShape(8.dp),
            )
            .hoverable(inter)
            .pointerHoverIcon(PointerIcon.Hand)
            .clickable(interactionSource = inter, indication = null, onClick = onClick),
        contentAlignment = Alignment.Center,
    ) {
        Canvas(modifier = Modifier.size(13.dp).graphicsLayer { rotationZ = rot }) {
            val sw = 1.55.dp.toPx()
            val inset = sw * 0.6f
            val arcSize = Size(size.width - inset * 2f, size.height - inset * 2f)
            drawArc(tint, startAngle = -35f, sweepAngle = 290f, useCenter = false, topLeft = Offset(inset, inset), size = arcSize, style = Stroke(sw, cap = StrokeCap.Round))
            // Arrowhead at top-right of arc
            val ax = size.width * 0.80f
            val ay = size.height * 0.24f
            drawLine(tint, Offset(ax, ay), Offset(ax - size.width * 0.24f, ay), sw, cap = StrokeCap.Round)
            drawLine(tint, Offset(ax, ay), Offset(ax, ay + size.height * 0.24f), sw, cap = StrokeCap.Round)
        }
    }
}

@Composable
private fun TrashIconButton(onClick: () -> Unit) {
    val inter = remember { MutableInteractionSource() }
    val hovered by inter.collectIsHoveredAsState()
    val tint = if (hovered) LiquidPalette.AccentDanger else LiquidPalette.TextMuted
    Box(
        modifier = Modifier
            .size(28.dp)
            .clip(RoundedCornerShape(8.dp))
            .background(if (hovered) Color(0x30EA747E) else Color(0x4E05080F))
            .border(
                0.75.dp,
                if (hovered) LiquidPalette.AccentDanger.copy(alpha = 0.45f) else Color.White.copy(alpha = 0.14f),
                RoundedCornerShape(8.dp),
            )
            .hoverable(inter)
            .pointerHoverIcon(PointerIcon.Hand)
            .clickable(interactionSource = inter, indication = null, onClick = onClick),
        contentAlignment = Alignment.Center,
    ) {
        Canvas(modifier = Modifier.size(13.dp)) {
            val sw = 1.4.dp.toPx()
            val w = size.width
            val h = size.height
            // Lid + handle
            drawLine(tint, Offset(w * 0.16f, h * 0.26f), Offset(w * 0.84f, h * 0.26f), sw, cap = StrokeCap.Round)
            drawLine(tint, Offset(w * 0.38f, h * 0.12f), Offset(w * 0.62f, h * 0.12f), sw, cap = StrokeCap.Round)
            drawLine(tint, Offset(w * 0.38f, h * 0.12f), Offset(w * 0.34f, h * 0.26f), sw, cap = StrokeCap.Round)
            drawLine(tint, Offset(w * 0.62f, h * 0.12f), Offset(w * 0.66f, h * 0.26f), sw, cap = StrokeCap.Round)
            // Body
            val bin = Path().apply {
                moveTo(w * 0.24f, h * 0.28f)
                lineTo(w * 0.30f, h * 0.88f)
                lineTo(w * 0.70f, h * 0.88f)
                lineTo(w * 0.76f, h * 0.28f)
            }
            drawPath(bin, tint, style = Stroke(sw, cap = StrokeCap.Round, join = StrokeJoin.Round))
            drawLine(tint, Offset(w * 0.44f, h * 0.44f), Offset(w * 0.44f, h * 0.74f), sw * 0.85f, cap = StrokeCap.Round)
            drawLine(tint, Offset(w * 0.56f, h * 0.44f), Offset(w * 0.56f, h * 0.74f), sw * 0.85f, cap = StrokeCap.Round)
        }
    }
}

@Composable
private fun SubscriptionTile(
    sub: Subscription,
    selected: Boolean,
    onSelect: () -> Unit,
    onRefresh: () -> Unit,
    onDelete: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val isUnlimited = sub.totalGb <= 0f
    val ratio = if (isUnlimited) 0f else (sub.usedGb / sub.totalGb).coerceIn(0.03f, 1f)
    Column(
        modifier = modifier
            .clip(RoundedCornerShape(14.dp))
            .background(if (selected) Color(0x540B1322) else Color(0x42060A13))
            .border(
                0.75.dp,
                if (selected) LiquidPalette.AccentConnected.copy(alpha = 0.38f) else Color.White.copy(alpha = 0.13f),
                RoundedCornerShape(14.dp),
            )
            .clickable(interactionSource = remember { MutableInteractionSource() }, indication = null, onClick = onSelect)
            .padding(12.dp),
    ) {
        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
            Column(modifier = Modifier.weight(1f)) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    BasicText(sub.name, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f, fill = false), style = TextStyle(fontFamily = LiquidFonts.Sans, fontWeight = FontWeight.SemiBold, fontSize = 13.sp, color = LiquidPalette.TextPrimary))
                    MiniTag("${sub.nodeCount} узл.", LiquidPalette.TextSecondary)
                    subscriptionWarningPill(sub)?.let { (warnLabel, warnCol) ->
                        MiniTag(warnLabel, warnCol, bgAlpha = 0.18f)
                    }
                }
                Spacer(Modifier.height(2.dp))
                val subMeta = if (!sub.lastError.isNullOrBlank()) {
                    "Ошибка: ${sub.lastError} (кэш)"
                } else {
                    "${sub.urlHint} · ${sub.updatedLabel}"
                }
                BasicText(
                    subMeta,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    style = TextStyle(
                        fontFamily = LiquidFonts.Mono,
                        fontSize = 9.5.sp,
                        color = if (!sub.lastError.isNullOrBlank()) LiquidPalette.AccentWarn else LiquidPalette.TextMuted,
                    ),
                )
            }
            Spacer(Modifier.width(8.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(5.dp), verticalAlignment = Alignment.CenterVertically) {
                RefreshIconButton(isUpdating = sub.isUpdating, onClick = onRefresh)
                TrashIconButton(onClick = onDelete)
            }
        }
        Spacer(Modifier.height(8.dp))
        Box(modifier = Modifier.fillMaxWidth().height(3.dp).clip(CircleShape).background(Color.White.copy(alpha = if (isUnlimited) 0.16f else 0.10f))) {
            if (!isUnlimited) {
                Box(modifier = Modifier.fillMaxWidth(ratio).height(3.dp).clip(CircleShape).background(LiquidPalette.AccentConnected.copy(alpha = 0.72f)))
            } else if (sub.usedGb > 0f) {
                Box(modifier = Modifier.fillMaxWidth().height(3.dp).clip(CircleShape).background(LiquidPalette.AccentConnected.copy(alpha = 0.25f)))
            }
        }
        Spacer(Modifier.height(5.dp))
        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
            BasicText(formatQuotaLabel(sub.usedGb, sub.totalGb), style = TextStyle(fontFamily = LiquidFonts.Mono, fontSize = 10.sp, color = LiquidPalette.TextSecondary))
            BasicText(sub.expireLabel, style = TextStyle(fontFamily = LiquidFonts.Sans, fontSize = 10.sp, color = LiquidPalette.TextMuted))
        }
    }
}

@Composable
private fun ServerNodeRow(
    node: ServerNode,
    health: NodeHealth,
    selected: Boolean,
    active: Boolean,
    live: Boolean,
    inUse: Boolean,
    favorite: Boolean,
    onClick: () -> Unit,
    onToggleFavorite: () -> Unit,
) {
    val inter = remember { MutableInteractionSource() }
    val hovered by inter.collectIsHoveredAsState()
    val (pText, pCol) = pingDisplayAndColor(health)
    val pingMs = health.pingMsOrNull ?: 0
    val barFrac = if (pingMs > 0) (1f - (pingMs / 350f)).coerceIn(0.14f, 1f) else 0f
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .height(48.dp)
            .clip(RoundedCornerShape(12.dp))
            .background(
                when {
                    selected -> Color(0x46101B2D)
                    hovered -> Color(0x3E0E1522)
                    else -> Color(0x38060A13)
                },
            )
            .border(
                0.7.dp,
                when {
                    inUse || live -> LiquidPalette.AccentConnected.copy(alpha = 0.44f)
                    active -> Color.White.copy(alpha = 0.24f)
                    selected -> Color.White.copy(alpha = 0.18f)
                    else -> Color.White.copy(alpha = 0.08f)
                },
                RoundedCornerShape(12.dp),
            )
            .hoverable(inter)
            .pointerHoverIcon(PointerIcon.Hand)
            .clickable(interactionSource = inter, indication = null, onClick = onClick)
            .padding(horizontal = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween,
    ) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.weight(1f)) {
            CountryFlagBadge(node.countryCode, widthDp = 24.dp, heightDp = 16.dp)
            Column(modifier = Modifier.weight(1f)) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    BasicText(node.city, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f, fill = false), style = TextStyle(fontFamily = LiquidFonts.Sans, fontWeight = if (selected || active) FontWeight.SemiBold else FontWeight.Medium, fontSize = 12.8.sp, color = LiquidPalette.TextPrimary))
                    val rowIsAccent = node.obfsKind.equals("webrtc", ignoreCase = true) || node.protocolKind == "vkturn"
                    MiniTag(
                        node.protocolLabel,
                        if (rowIsAccent) Color(0xFF5AE2E2) else LiquidPalette.TextSecondary,
                        bgAlpha = if (rowIsAccent) 0.16f else 0.08f,
                    )
                    if (node.skipCertVerify || node.insecure) {
                        MiniTag("TLS !", LiquidPalette.AccentWarn, bgAlpha = 0.18f)
                    }
                }
                BasicText(node.endpoint, maxLines = 1, overflow = TextOverflow.Ellipsis, style = TextStyle(fontFamily = LiquidFonts.Mono, fontSize = 9.5.sp, color = LiquidPalette.TextMuted))
            }
        }
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            if (inUse || live) {
                Box(modifier = Modifier.size(7.dp).clip(CircleShape).background(LiquidPalette.AccentConnected))
            }
            Column(horizontalAlignment = Alignment.End, verticalArrangement = Arrangement.spacedBy(3.dp)) {
                BasicText(
                    pText,
                    style = TextStyle(fontFamily = LiquidFonts.Mono, fontWeight = FontWeight.Medium, fontSize = 10.6.sp, color = pCol),
                )
                if (barFrac > 0f) {
                    Box(modifier = Modifier.width(36.dp).height(2.5.dp).clip(CircleShape).background(Color.White.copy(alpha = 0.09f))) {
                        Box(modifier = Modifier.fillMaxWidth(barFrac).fillMaxHeight().clip(CircleShape).background(pCol.copy(alpha = 0.85f)))
                    }
                }
            }
            ZeroRippleBox(onClick = onToggleFavorite, modifier = Modifier.size(22.dp)) {
                BasicText(if (favorite) "★" else "☆", style = TextStyle(fontSize = 13.sp, color = if (favorite) LiquidPalette.TextPrimary else LiquidPalette.TextMuted))
            }
        }
    }
}

// =====================================================================
// TAB 3: МАРШРУТИЗАЦИЯ / ОБХОД / ZAPRET 2.0 / ПРАВИЛА / СОЕДИНЕНИЯ
// =====================================================================
@Composable
fun BypassTabContent(
    vpn: VpnUiState,
    card0: GlassRect,
    card1: GlassRect,
    card2: GlassRect,
    density: Float,
    onRoutingMode: (RoutingMode) -> Unit,
    onToggleZapret: () -> Unit,
    onSelectPreset: (String) -> Unit,
    onRightTab: (BypassRightTab) -> Unit,
    onToggleAppPicker: () -> Unit,
    onRefreshRunningApps: () -> Unit,
    onAppPickerSearch: (String) -> Unit,
    onSetProcessRule: (String, RuleAction?) -> Unit,
    onRunPulse: () -> Unit,
    onTogglePulseDrawer: () -> Unit,
    onCopyPulseReport: () -> Unit,
    onNewRuleValue: (String) -> Unit,
    onNewRuleAction: (RuleAction) -> Unit,
    onAddRule: () -> Unit,
    onToggleRule: (String) -> Unit,
    onRemoveRule: (String) -> Unit,
    onQuickConnRule: (ActiveConnection, RuleAction) -> Unit,
    onCloseAllConnections: () -> Unit,
) {
    GlassSlot(card0, density, padDp = 20.dp) {
        Column(modifier = Modifier.fillMaxSize(), verticalArrangement = Arrangement.SpaceBetween) {
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                Column {
                    SectionCap("МАРШРУТИЗАЦИЯ И ЛОКАЛЬНЫЙ ОБХОД")
                    Spacer(Modifier.height(3.dp))
                    BasicText(
                        "Обход и правила",
                        style = TextStyle(fontFamily = LiquidFonts.Brand, fontWeight = FontWeight.SemiBold, fontSize = 18.sp, color = LiquidPalette.TextPrimary, letterSpacing = (-0.4).sp),
                    )
                }
                LiquidSlimSwitch(
                    options = RoutingMode.entries.map { it to it.label },
                    selected = vpn.routingMode,
                    onSelect = onRoutingMode,
                    modifier = Modifier.width(340.dp),
                )
            }
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp), verticalAlignment = Alignment.CenterVertically) {
                SwitchTileCard(
                    "Zapret Local DPI",
                    if (vpn.zapretEnabled) "winws2.exe активен (порты 1024-65535)" else "Остановлен (взаимоисключим с VPN)",
                    vpn.zapretEnabled,
                    onToggleZapret,
                    Modifier.weight(1.1f),
                )
                Row(
                    modifier = Modifier
                        .weight(0.9f)
                        .clip(RoundedCornerShape(13.dp))
                        .background(Color(0x3C060A13))
                        .border(0.7.dp, Color.White.copy(alpha = 0.12f), RoundedCornerShape(13.dp))
                        .padding(horizontal = 12.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        BasicText("Pulse · STUN аудит", style = TextStyle(fontFamily = LiquidFonts.Sans, fontWeight = FontWeight.SemiBold, fontSize = 12.2.sp, color = LiquidPalette.TextPrimary))
                        val v = vpn.pulseUiState.verdict
                        BasicText(
                            if (vpn.pulseUiState.stage == PulseStage.RUNNING_SAMPLE) "${vpn.pulseUiState.progressPct}% · ${vpn.pulseUiState.currentStep}"
                            else if (v != null) "${v.score}/10 · ${v.grade}"
                            else "Проверка скорости и утечек",
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            style = TextStyle(fontFamily = LiquidFonts.Sans, fontSize = 10.4.sp, color = LiquidPalette.TextSecondary),
                        )
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        GlassActionButton(
                            label = if (vpn.pulseUiState.stage == PulseStage.RUNNING_SAMPLE) "Идёт…" else "Запуск",
                            active = true,
                            accent = LiquidPalette.AccentConnected,
                            onClick = onRunPulse,
                        )
                        GlassActionButton(
                            label = if (vpn.showPulseDrawer) "Правила" else "Отчёт",
                            onClick = onTogglePulseDrawer,
                        )
                    }
                }
            }
        }
    }

    GlassSlot(card1, density, padDp = 20.dp) {
        Column(modifier = Modifier.fillMaxSize()) {
            SectionCap("СТРАТЕГИИ ZAPRET 2.0")
            Spacer(Modifier.height(12.dp))
            Column(
                modifier = Modifier.fillMaxWidth().weight(1f).verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                if (vpn.zapretPresets.isEmpty()) {
                    BasicText("Профили zapret/*.bat не найдены", style = TextStyle(fontFamily = LiquidFonts.Sans, fontSize = 11.5.sp, color = LiquidPalette.TextSecondary))
                }
                vpn.zapretPresets.forEach { preset ->
                    val selected = preset.id == vpn.selectedZapretPreset
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(50.dp)
                            .clip(RoundedCornerShape(12.dp))
                            .background(if (selected) Color(0x580C1524) else Color(0x42060A13))
                            .border(0.7.dp, if (selected) LiquidPalette.AccentConnected.copy(alpha = 0.40f) else Color.White.copy(alpha = 0.11f), RoundedCornerShape(12.dp))
                            .pointerHoverIcon(PointerIcon.Hand)
                            .clickable(interactionSource = remember { MutableInteractionSource() }, indication = null) { onSelectPreset(preset.id) }
                            .padding(horizontal = 12.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Column {
                            BasicText(preset.name, style = TextStyle(fontFamily = LiquidFonts.Mono, fontWeight = FontWeight.Medium, fontSize = 11.2.sp, color = LiquidPalette.TextPrimary))
                            BasicText(preset.note, style = TextStyle(fontFamily = LiquidFonts.Sans, fontSize = 10.8.sp, color = LiquidPalette.TextSecondary))
                        }
                        Box(modifier = Modifier.size(8.dp).clip(CircleShape).background(if (selected) LiquidPalette.AccentConnected else Color.White.copy(alpha = 0.18f)))
                    }
                }
            }
        }
    }

    GlassSlot(card2, density, padDp = 20.dp) {
        Column(modifier = Modifier.fillMaxSize()) {
            if (vpn.showPulseDrawer) {
                val pState = vpn.pulseUiState
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    SectionCap("PULSE И АУДИТ УТЕЧЕК (STUN)")
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        if (pState.verdict != null) {
                            GlassActionButton(label = "Копировать отчёт", onClick = onCopyPulseReport)
                        }
                        GlassActionButton(label = "Закрыть", onClick = onTogglePulseDrawer)
                    }
                }
                Spacer(Modifier.height(10.dp))
                when (pState.stage) {
                    PulseStage.IDLE -> BasicText(
                        "Нажмите «Запуск», чтобы проверить скорость, пинг, джиттер, сервисы РФ/Global и STUN UDP утечки.",
                        style = TextStyle(fontFamily = LiquidFonts.Sans, fontSize = 11.8.sp, color = LiquidPalette.TextSecondary),
                    )
                    PulseStage.RUNNING_SAMPLE -> Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        BasicText(pState.currentStep, style = TextStyle(fontFamily = LiquidFonts.Sans, fontSize = 12.sp, color = LiquidPalette.TextPrimary))
                        Box(modifier = Modifier.fillMaxWidth().height(4.dp).clip(CircleShape).background(Color.White.copy(alpha = 0.12f))) {
                            Box(modifier = Modifier.fillMaxWidth((pState.progressPct / 100f).coerceIn(0.04f, 1f)).fillMaxHeight().clip(CircleShape).background(LiquidPalette.AccentConnected))
                        }
                    }
                    PulseStage.ERROR -> BasicText(
                        pState.errorMessage ?: "Ошибка диагностики Pulse",
                        style = TextStyle(fontFamily = LiquidFonts.Sans, fontSize = 11.8.sp, color = LiquidPalette.AccentDanger),
                    )
                    PulseStage.COMPLETED -> {
                        val s = pState.sample
                        val v = pState.verdict
                        val leak = v?.leakAudit
                        if (s != null && v != null) {
                            Column(
                                modifier = Modifier.fillMaxWidth().weight(1f).verticalScroll(rememberScrollState()),
                                verticalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                    BasicText(v.headline, style = TextStyle(fontFamily = LiquidFonts.Sans, fontWeight = FontWeight.SemiBold, fontSize = 13.sp, color = LiquidPalette.TextPrimary))
                                    MiniTag("${v.score}/10 · ${v.grade}", if (v.score >= 7.0) LiquidPalette.AccentConnected else LiquidPalette.AccentWarn, bgAlpha = 0.16f)
                                }
                                BasicText(v.summary, style = TextStyle(fontFamily = LiquidFonts.Mono, fontSize = 10.sp, color = LiquidPalette.TextSecondary))
                                if (leak != null) {
                                    val leakText = when {
                                        leak.hasLeak -> "Возможна утечка STUN UDP"
                                        leak.dnsLeakWarning -> "Неполный STUN/IP ответ"
                                        else -> "Утечек STUN/IP не обнаружено"
                                    }
                                    val leakCol = if (leak.hasLeak) LiquidPalette.AccentDanger else if (leak.dnsLeakWarning) LiquidPalette.AccentWarn else LiquidPalette.AccentConnected
                                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                                        MiniTag(leakText, leakCol, bgAlpha = 0.16f)
                                        MiniTag("IPv4: ${PulseEngine.maskIp(leak.ipv4)}", LiquidPalette.TextSecondary)
                                    }
                                }
                                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    MiniTag("↓ ${s.downloadMbps ?: "—"} Мбит/с", LiquidPalette.AccentConnected)
                                    MiniTag("↑ ${s.uploadMbps ?: "—"} Мбит/с", LiquidPalette.AccentConnecting)
                                    MiniTag("Loss ${s.packetLossPct}%", if (s.packetLossPct > 0) LiquidPalette.AccentWarn else LiquidPalette.TextSecondary)
                                }
                                s.services.forEach { svc ->
                                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                                        BasicText("${svc.label} (${svc.category.uppercase()})", style = TextStyle(fontFamily = LiquidFonts.Sans, fontSize = 11.sp, color = LiquidPalette.TextPrimary))
                                        BasicText(
                                            if (svc.reachable) "OK · ${svc.latencyMs ?: 0} мс" else svc.detail,
                                            style = TextStyle(fontFamily = LiquidFonts.Mono, fontSize = 10.sp, color = if (svc.reachable) LiquidPalette.AccentConnected else LiquidPalette.AccentDanger),
                                        )
                                    }
                                }
                            }
                        }
                    }
                }
            } else if (vpn.showAppPicker) {
                val aq = vpn.appPickerSearch.trim().lowercase()
                val processRulesByExe = remember(vpn.rules) {
                    vpn.rules.filter { it.kind == RuleKind.ProcessName }
                        .associateBy { it.value.lowercase() }
                }
                val filteredApps = remember(vpn.runningApps, aq) {
                    if (aq.isEmpty()) vpn.runningApps
                    else vpn.runningApps.filter { it.exeName.lowercase().contains(aq) }
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    SectionCap("ПРИЛОЖЕНИЯ (${filteredApps.size})")
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        GlassActionButton(
                            label = if (vpn.runningAppsLoading) "Поиск…" else "Обновить",
                            active = vpn.runningAppsLoading,
                            accent = LiquidPalette.AccentConnecting,
                            onClick = onRefreshRunningApps,
                        )
                        GlassActionButton(label = "Назад", onClick = onToggleAppPicker)
                    }
                }
                Spacer(Modifier.height(8.dp))
                GlassInputField(vpn.appPickerSearch, "Поиск .exe (chrome, Discord, Steam…)", onAppPickerSearch, Modifier.fillMaxWidth())
                Spacer(Modifier.height(8.dp))
                LazyColumn(
                    modifier = Modifier.fillMaxWidth().weight(1f),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    if (vpn.runningAppsLoading && filteredApps.isEmpty()) {
                        item {
                            BasicText("Сканирование запущенных процессов…", style = TextStyle(fontFamily = LiquidFonts.Sans, fontSize = 11.5.sp, color = LiquidPalette.TextSecondary))
                        }
                    } else if (filteredApps.isEmpty()) {
                        item {
                            BasicText("Подходящих .exe процессов не найдено", style = TextStyle(fontFamily = LiquidFonts.Sans, fontSize = 11.5.sp, color = LiquidPalette.TextSecondary))
                        }
                    } else {
                        items(filteredApps, key = { it.exeName.lowercase() }) { app ->
                            val existing = processRulesByExe[app.exeName.lowercase()]
                            val isActiveDirect = existing?.enabled == true && existing.action == RuleAction.Direct
                            val isActiveProxy = existing?.enabled == true && existing.action == RuleAction.Proxy
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .height(42.dp)
                                    .clip(RoundedCornerShape(11.dp))
                                    .background(
                                        when {
                                            isActiveDirect -> LiquidPalette.AccentConnected.copy(alpha = 0.12f)
                                            isActiveProxy -> LiquidPalette.AccentConnecting.copy(alpha = 0.12f)
                                            else -> Color(0x3C060A13)
                                        },
                                    )
                                    .border(
                                        0.7.dp,
                                        when {
                                            isActiveDirect -> LiquidPalette.AccentConnected.copy(alpha = 0.42f)
                                            isActiveProxy -> LiquidPalette.AccentConnecting.copy(alpha = 0.42f)
                                            else -> Color.White.copy(alpha = 0.11f)
                                        },
                                        RoundedCornerShape(11.dp),
                                    )
                                    .padding(horizontal = 10.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween,
                            ) {
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                                    modifier = Modifier.weight(1f),
                                ) {
                                    MiniTag(
                                        if (app.isProtectedCore) "CORE" else "EXE",
                                        if (app.isProtectedCore) LiquidPalette.AccentWarn else LiquidPalette.TextSecondary,
                                    )
                                    BasicText(
                                        app.exeName,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                        style = TextStyle(fontFamily = LiquidFonts.Mono, fontSize = 11.sp, color = LiquidPalette.TextPrimary),
                                    )
                                }
                                if (app.isProtectedCore) {
                                    BasicText("защищено", style = TextStyle(fontFamily = LiquidFonts.Sans, fontSize = 10.sp, color = LiquidPalette.AccentWarn))
                                } else {
                                    Row(horizontalArrangement = Arrangement.spacedBy(5.dp), verticalAlignment = Alignment.CenterVertically) {
                                        GlassActionButton(
                                            label = "DIR",
                                            active = isActiveDirect,
                                            accent = LiquidPalette.AccentConnected,
                                            onClick = { onSetProcessRule(app.exeName, if (isActiveDirect) null else RuleAction.Direct) },
                                            modifier = Modifier.height(25.dp),
                                        )
                                        GlassActionButton(
                                            label = "PRX",
                                            active = isActiveProxy,
                                            accent = LiquidPalette.AccentConnecting,
                                            onClick = { onSetProcessRule(app.exeName, if (isActiveProxy) null else RuleAction.Proxy) },
                                            modifier = Modifier.height(25.dp),
                                        )
                                        if (existing != null) {
                                            ZeroRippleBox(
                                                onClick = { onSetProcessRule(app.exeName, null) },
                                                modifier = Modifier.size(20.dp),
                                            ) {
                                                BasicText("×", style = TextStyle(fontSize = 14.sp, color = LiquidPalette.TextMuted))
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            } else {
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                LiquidSlimSwitch(
                    options = BypassRightTab.entries.map { it to it.label },
                    selected = vpn.bypassRightTab,
                    onSelect = onRightTab,
                    height = 29.dp,
                    fontSizeSp = 10.8f,
                    modifier = Modifier.width(210.dp),
                )
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                    GlassActionButton(
                        label = "Приложения",
                        accent = LiquidPalette.AccentConnected,
                        onClick = onToggleAppPicker,
                    )
                    if (vpn.bypassRightTab == BypassRightTab.Connections) {
                        GlassActionButton(label = "Закрыть все", accent = LiquidPalette.AccentDanger, onClick = onCloseAllConnections)
                    }
                }
            }
            Spacer(Modifier.height(10.dp))

            if (vpn.bypassRightTab == BypassRightTab.Rules) {
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                    GlassInputField(vpn.newRuleValue, "example.com / 10.0.0.0/8", onNewRuleValue, Modifier.weight(1f))
                    LiquidSlimSwitch(
                        options = listOf(RuleAction.Direct to "DIR", RuleAction.Proxy to "PRX", RuleAction.Reject to "REJ"),
                        selected = vpn.newRuleAction,
                        onSelect = onNewRuleAction,
                        height = 30.dp,
                        fontSizeSp = 10f,
                        modifier = Modifier.width(126.dp),
                    )
                    GlassActionButton(label = "+", active = true, accent = LiquidPalette.AccentConnected, onClick = onAddRule)
                }
                Spacer(Modifier.height(10.dp))
                LazyColumn(
                    modifier = Modifier.fillMaxWidth().weight(1f),
                    verticalArrangement = Arrangement.spacedBy(7.dp),
                ) {
                    items(vpn.rules, key = { it.id }) { rule ->
                        RuleRowItem(rule, { onToggleRule(rule.id) }, { onRemoveRule(rule.id) })
                    }
                }
            } else {
                LazyColumn(
                    modifier = Modifier.fillMaxWidth().weight(1f),
                    verticalArrangement = Arrangement.spacedBy(7.dp),
                ) {
                    if (vpn.connections.isEmpty()) {
                        item {
                            BasicText("Активных соединений нет", style = TextStyle(fontFamily = LiquidFonts.Sans, fontSize = 12.sp, color = LiquidPalette.TextSecondary))
                        }
                    } else {
                        items(vpn.connections, key = { it.id }) { conn ->
                            ConnectionRowItem(conn, onQuickConnRule)
                        }
                    }
                }
            }
            }
        }
    }
}

@Composable
private fun SwitchTileCard(title: String, subtitle: String, checked: Boolean, onToggle: () -> Unit, modifier: Modifier = Modifier) {
    Row(
        modifier = modifier
            .clip(RoundedCornerShape(13.dp))
            .background(Color(0x3C060A13))
            .border(0.7.dp, Color.White.copy(alpha = 0.12f), RoundedCornerShape(13.dp))
            .padding(horizontal = 12.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween,
    ) {
        Column(modifier = Modifier.weight(1f)) {
            BasicText(title, style = TextStyle(fontFamily = LiquidFonts.Sans, fontWeight = FontWeight.SemiBold, fontSize = 12.2.sp, color = LiquidPalette.TextPrimary))
            Spacer(Modifier.height(2.dp))
            BasicText(subtitle, style = TextStyle(fontFamily = LiquidFonts.Sans, fontSize = 10.5.sp, color = LiquidPalette.TextSecondary))
        }
        Spacer(Modifier.width(8.dp))
        GlassToggle(checked, onToggle)
    }
}

@Composable
private fun RuleRowItem(rule: CustomRule, onToggle: () -> Unit, onRemove: () -> Unit) {
    val actionColor = when (rule.action) {
        RuleAction.Direct -> LiquidPalette.AccentConnected
        RuleAction.Proxy -> LiquidPalette.AccentConnecting
        RuleAction.Reject -> LiquidPalette.AccentDanger
    }
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .height(44.dp)
            .clip(RoundedCornerShape(11.dp))
            .background(if (rule.enabled) Color(0x3E060A13) else Color(0x28060A13))
            .border(0.7.dp, Color.White.copy(alpha = 0.11f), RoundedCornerShape(11.dp))
            .padding(horizontal = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween,
    ) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.weight(1f)) {
            MiniTag(rule.kind.label, LiquidPalette.TextSecondary)
            BasicText(rule.value, maxLines = 1, overflow = TextOverflow.Ellipsis, style = TextStyle(fontFamily = LiquidFonts.Mono, fontSize = 11.2.sp, color = if (rule.enabled) LiquidPalette.TextPrimary else LiquidPalette.TextMuted))
        }
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            MiniTag(rule.action.label, actionColor, bgAlpha = 0.14f)
            GlassToggle(rule.enabled, onToggle, accent = actionColor)
            ZeroRippleBox(onClick = onRemove, modifier = Modifier.size(20.dp)) {
                BasicText("×", style = TextStyle(fontSize = 14.sp, color = LiquidPalette.TextMuted))
            }
        }
    }
}

@Composable
private fun ConnectionRowItem(conn: ActiveConnection, onQuickRule: (ActiveConnection, RuleAction) -> Unit) {
    val actionColor = when (conn.action) {
        RuleAction.Direct -> LiquidPalette.AccentConnected
        RuleAction.Proxy -> LiquidPalette.AccentConnecting
        RuleAction.Reject -> LiquidPalette.AccentDanger
    }
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .height(46.dp)
            .clip(RoundedCornerShape(11.dp))
            .background(Color(0x3C060A13))
            .border(0.7.dp, Color.White.copy(alpha = 0.11f), RoundedCornerShape(11.dp))
            .padding(horizontal = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween,
    ) {
        Column(modifier = Modifier.weight(1f)) {
            BasicText(conn.host, maxLines = 1, overflow = TextOverflow.Ellipsis, style = TextStyle(fontFamily = LiquidFonts.Mono, fontSize = 11.sp, color = LiquidPalette.TextPrimary))
            BasicText("${conn.process} · ${conn.proto} · ${"%.1f".format(conn.trafficMb)} МБ", style = TextStyle(fontFamily = LiquidFonts.Mono, fontSize = 9.5.sp, color = LiquidPalette.TextMuted))
        }
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            MiniTag(conn.action.label, actionColor, bgAlpha = 0.14f)
            GlassActionButton(label = "DIR", onClick = { onQuickRule(conn, RuleAction.Direct) }, modifier = Modifier.height(24.dp))
            GlassActionButton(label = "PRX", onClick = { onQuickRule(conn, RuleAction.Proxy) }, modifier = Modifier.height(24.dp))
        }
    }
}

// =====================================================================
// TAB 4: НАСТРОЙКИ + ЖИВАЯ ПАЛИТРА ФОНА + ЛОГИ
// =====================================================================
@Composable
fun SettingsTabContent(
    vpn: VpnUiState,
    card0: GlassRect,
    card1: GlassRect,
    card2: GlassRect,
    density: Float,
    onSetAdvanced: (Boolean) -> Unit,
    onBackdropPreset: (BackdropPreset) -> Unit,
    onBackdropShape: (BackdropShape) -> Unit,
    onGraphicsMode: (GraphicsMode) -> Unit,
    onHueShift: (Float) -> Unit,
    onIntensity: (Float) -> Unit,
    onFluteStrength: (Float) -> Unit,
    onConnectionMode: (ConnectionMode) -> Unit,
    onDnsPreset: (DnsPreset) -> Unit,
    onCustomDoh: (String) -> Unit,
    onTunStack: (TunStack) -> Unit,
    onFingerprint: (ClientFingerprint) -> Unit,
    onToggleFakeIp: () -> Unit,
    onToggleKillSwitch: () -> Unit,
    onToggleAllowLanKs: () -> Unit,
    onSetFixedMixedPort: (Int) -> Unit,
    onToggleAllowLan: () -> Unit,
    onSetLanPort: (Int) -> Unit,
    onToggleShowLanPassword: () -> Unit,
    onCopyLanPassword: () -> Unit,
    onRegenerateLanPassword: () -> Unit,
    onToggleFragment: () -> Unit,
    onToggleSingMux: () -> Unit,
    onToggleTransferCheck: () -> Unit,
    onExportBackup: (FilePath, String) -> Unit,
    onImportBackup: (FilePath, String) -> Unit,
    onToggleAdblock: () -> Unit,
    onToggleRejectInsecure: () -> Unit,
    onToggleAllowInsecureHttp: () -> Unit,
    onToggleAutoUpdateSubscriptions: () -> Unit,
    onToggleAutoConnect: () -> Unit,
    onToggleAutoStart: () -> Unit,
    onToggleAutoFastest: () -> Unit,
    onCopyDiag: () -> Unit,
    onCheckUpdates: () -> Unit,
    onToggleLogs: () -> Unit,
    onLogFilter: (LogFilter) -> Unit,
    onLogSearch: (String) -> Unit,
    onCopyFilteredLogs: () -> Unit,
    onClearLogs: () -> Unit,
) {
    var dohDraft by remember(vpn.customDohUrl) { mutableStateOf(vpn.customDohUrl) }
    var mixedPortDraft by remember(vpn.fixedMixedPort) { mutableStateOf(if (vpn.fixedMixedPort > 0) vpn.fixedMixedPort.toString() else "") }
    var lanPortDraft by remember(vpn.lanPort) { mutableStateOf(if (vpn.lanPort > 0) vpn.lanPort.toString() else "") }
    var confirmDisableKs by remember { mutableStateOf(false) }

    GlassSlot(card0, density, padDp = 18.dp) {
        Row(modifier = Modifier.fillMaxSize(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
            Column {
                SectionCap("КОНФИГУРАЦИЯ КЛИЕНТА")
                Spacer(Modifier.height(3.dp))
                BasicText(
                    "Настройки",
                    style = TextStyle(fontFamily = LiquidFonts.Brand, fontWeight = FontWeight.SemiBold, fontSize = 18.sp, color = LiquidPalette.TextPrimary, letterSpacing = (-0.4).sp),
                )
            }
            LiquidSlimSwitch(
                options = listOf(false to "Простой", true to "Расширенный"),
                selected = vpn.advancedSettings,
                onSelect = onSetAdvanced,
                modifier = Modifier.width(230.dp),
            )
        }
    }

    // Card 1: Сеть / DNS / Kill Switch (WFP) / Allow LAN / Ядро (ALL core toggles ALWAYS visible!)
    GlassSlot(card1, density, padDp = 22.dp) {
        Column(
            modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            SectionCap(if (vpn.advancedSettings) "ЯДРО, СЕТЬ И РАСШИРЕННЫЕ" else "СЕТЬ И ЗАЩИТА")

            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                BasicText("Режим подключения", style = TextStyle(fontFamily = LiquidFonts.Sans, fontWeight = FontWeight.Medium, fontSize = 12.6.sp, color = LiquidPalette.TextPrimary))
                LiquidSlimSwitch(
                    options = ConnectionMode.entries.map { it to it.label },
                    selected = vpn.connectionMode,
                    onSelect = onConnectionMode,
                    selfContained = true,
                    modifier = Modifier.width(250.dp),
                )
            }
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                BasicText("DNS-пресет (DoH)", style = TextStyle(fontFamily = LiquidFonts.Sans, fontWeight = FontWeight.Medium, fontSize = 12.6.sp, color = LiquidPalette.TextPrimary))
                LiquidSlimSwitch(
                    options = DnsPreset.entries.map { it to it.label },
                    selected = vpn.dnsPreset,
                    onSelect = onDnsPreset,
                    selfContained = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                    GlassInputField(dohDraft, "Свой DoH (https://dns.example/dns-query)", { dohDraft = it }, Modifier.weight(1f))
                    GlassActionButton(label = "Применить", onClick = { onCustomDoh(dohDraft) })
                }
            }

            // Core toggles — NEVER hidden when switching to advancedSettings!
            Box(modifier = Modifier.fillMaxWidth().height(1.dp).background(Color.White.copy(alpha = 0.08f)))
            SettingSwitchRow("Автоподключение при старте", "Поднимать выбранный узел сразу", vpn.autoConnectOnStart, onToggleAutoConnect)
            SettingSwitchRow("Запускать с Windows", "Тихий старт в системном трее", vpn.autoStartWindows, onToggleAutoStart)
            SettingSwitchRow("Автообновление подписок", "Раз в 6 ч (через туннель при подключении)", vpn.autoUpdateSubscriptions, onToggleAutoUpdateSubscriptions)
            SettingSwitchRow("Автовыбор быстрого узла", "Балансировщик AUTO по выбранной цели", vpn.autoFastestEnabled, onToggleAutoFastest)

            // Real OS-level Windows Kill Switch (WFP) block
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(12.dp))
                    .background(Color(0x4605080F))
                    .border(0.7.dp, if (vpn.killSwitchEngaged) LiquidPalette.AccentConnected.copy(alpha = 0.42f) else Color.White.copy(alpha = 0.12f), RoundedCornerShape(12.dp))
                    .padding(10.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    BasicText("Kill Switch (WFP)", style = TextStyle(fontFamily = LiquidFonts.Sans, fontWeight = FontWeight.SemiBold, fontSize = 12.6.sp, color = LiquidPalette.TextPrimary))
                    val ksLabel = when {
                        vpn.killSwitchEngaged -> "Активен"
                        !vpn.killSwitchEnabled -> "Выкл."
                        vpn.connectionMode != ConnectionMode.VpnTun || vpn.zapretEnabled -> "Только TUN"
                        else -> "Ожидает TUN"
                    }
                    MiniTag(ksLabel, if (vpn.killSwitchEngaged) LiquidPalette.AccentConnected else LiquidPalette.TextSecondary)
                }
                SettingSwitchRow(
                    "Блокировать трафик вне VPN",
                    "Постоянные фильтры WFP (устойчивы к сбою)",
                    vpn.killSwitchEnabled,
                    onToggle = {
                        if (vpn.killSwitchEngaged && vpn.killSwitchEnabled) {
                            confirmDisableKs = true
                        } else {
                            confirmDisableKs = false
                            onToggleKillSwitch()
                        }
                    },
                )
                if (confirmDisableKs && vpn.killSwitchEngaged) {
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                        BasicText("Снять защиту WFP сейчас?", style = TextStyle(fontFamily = LiquidFonts.Sans, fontSize = 10.6.sp, color = LiquidPalette.AccentWarn))
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            GlassActionButton(label = "Отмена", onClick = { confirmDisableKs = false })
                            GlassActionButton(
                                label = "Снять",
                                active = true,
                                accent = LiquidPalette.AccentDanger,
                                onClick = {
                                    confirmDisableKs = false
                                    onToggleKillSwitch()
                                },
                            )
                        }
                    }
                }
                SettingSwitchRow("Разрешить LAN в Kill Switch", "Доступ к локальной сети 10/172.16/192.168", vpn.allowLanInKillSwitch, onToggleAllowLanKs)
            }

            SettingSwitchRow("AdBlock (MRS)", "Фильтрация рекламы и трекеров", vpn.adblockEnabled, onToggleAdblock)
            SettingSwitchRow("Отклонять insecure TLS", "Принудительно проверять сертификаты", vpn.rejectInsecureTls, onToggleRejectInsecure)

            if (vpn.advancedSettings) {
                Box(modifier = Modifier.fillMaxWidth().height(1.dp).background(Color.White.copy(alpha = 0.08f)))
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    BasicText("TUN Stack", style = TextStyle(fontFamily = LiquidFonts.Sans, fontWeight = FontWeight.Medium, fontSize = 12.6.sp, color = LiquidPalette.TextPrimary))
                    LiquidSlimSwitch(
                        options = TunStack.entries.map { it to it.label },
                        selected = vpn.tunStack,
                        onSelect = onTunStack,
                        selfContained = true,
                        modifier = Modifier.width(240.dp),
                    )
                }
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    BasicText("Client Fingerprint", style = TextStyle(fontFamily = LiquidFonts.Sans, fontWeight = FontWeight.Medium, fontSize = 12.6.sp, color = LiquidPalette.TextPrimary))
                    LiquidSlimSwitch(
                        options = ClientFingerprint.entries.map { it to it.label },
                        selected = vpn.fingerprint,
                        onSelect = onFingerprint,
                        selfContained = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
                SettingSwitchRow("Fake-IP", "Быстрый резолвинг внутри туннеля", vpn.fakeIpEnabled, onToggleFakeIp)
                SettingSwitchRow("HTTP-подписки", "Небезопасный режим (только по доверию)", vpn.allowInsecureHttpSubscriptions, onToggleAllowInsecureHttp)

                // Fixed mixed-port + Allow LAN (mandatory CSPRNG password!)
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(12.dp))
                        .background(Color(0x4605080F))
                        .border(0.7.dp, Color.White.copy(alpha = 0.12f), RoundedCornerShape(12.dp))
                        .padding(10.dp),
                    verticalArrangement = Arrangement.spacedBy(7.dp),
                ) {
                    SectionCap("ПОРТ И ALLOW LAN (АВТОРИЗАЦИЯ)")
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                        GlassInputField(mixedPortDraft, "Mixed-port (0=авто)", { mixedPortDraft = it.filter(Char::isDigit).take(5) }, Modifier.weight(1f))
                        GlassActionButton(label = "OK", onClick = { onSetFixedMixedPort(mixedPortDraft.toIntOrNull() ?: 0) })
                    }
                    SettingSwitchRow("Allow LAN", "Обязателен CSPRNG-пароль; System Proxy — IPv4 127.0.0.1", vpn.allowLanEnabled, onToggleAllowLan)
                    if (vpn.allowLanEnabled) {
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                            GlassInputField(lanPortDraft, "LAN порт (0=авто)", { lanPortDraft = it.filter(Char::isDigit).take(5) }, Modifier.weight(1f))
                            GlassActionButton(label = "OK", onClick = { onSetLanPort(lanPortDraft.toIntOrNull() ?: 0) })
                        }
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                            val masked = if (vpn.showLanPassword) "${app.astat.liquid.core.CitrusConfigBuilder.LAN_AUTH_USERNAME}:${vpn.lanPassword}" else "${app.astat.liquid.core.CitrusConfigBuilder.LAN_AUTH_USERNAME}:••••••••••••"
                            BasicText(masked, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f), style = TextStyle(fontFamily = LiquidFonts.Mono, fontSize = 10.sp, color = LiquidPalette.TextPrimary))
                            Row(horizontalArrangement = Arrangement.spacedBy(5.dp)) {
                                GlassActionButton(label = if (vpn.showLanPassword) "Скр." else "Пок.", onClick = onToggleShowLanPassword)
                                GlassActionButton(label = "Коп.", onClick = onCopyLanPassword)
                                GlassActionButton(label = "Нов.", onClick = onRegenerateLanPassword)
                            }
                        }
                    }
                }

                // Citrus fragment-opts / desync + SingMux (skipped automatically on Hy2/WebRTC)
                SettingSwitchRow(
                    "Fragment / Desync (TLS)",
                    if (vpn.zapretEnabled) "Внимание: Zapret активен (двойная фрагментация!)" else "Выкл. по умолчанию; пропускается на Hy2/WebRTC",
                    vpn.fragmentEnabled,
                    onToggleFragment,
                )
                SettingSwitchRow("SingMux (h2mux)", "Мультиплексирование TCP; пропуск на Hy2/WebRTC", vpn.singMuxEnabled, onToggleSingMux)
                SettingSwitchRow("transfer_check (AUTO)", "Opt-in проверка пропускной способности (Streaming)", vpn.transferCheckEnabled, onToggleTransferCheck)

                // ASTATBAK1 encrypted backup
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    GlassActionButton(
                        label = "Экспорт ASTATBAK1",
                        onClick = { promptBackupExportAsync(onExportBackup) },
                        modifier = Modifier.weight(1f),
                    )
                    GlassActionButton(
                        label = "Импорт ASTATBAK1",
                        onClick = { promptBackupImportAsync(onImportBackup) },
                        modifier = Modifier.weight(1f),
                    )
                }
            }
        }
    }

    // Card 2: Живая палитра фона, настройка рифления + диагностика/логи
    val accent = Color(0xFF000000.toInt() or vpn.backdropPreset.accentHex)
    GlassSlot(card2, density, padDp = 22.dp) {
        Column(modifier = Modifier.fillMaxSize(), verticalArrangement = Arrangement.SpaceBetween) {
            if (vpn.showLogsDrawer) {
                val lq = vpn.logSearch.trim().lowercase()
                val filteredLogs = remember(vpn.logs, vpn.logFilter, lq) {
                    vpn.logs.filter { log ->
                        val lvlOk = when (vpn.logFilter) {
                            LogFilter.All -> true
                            LogFilter.Info -> log.level == LogLevel.INFO
                            LogFilter.Warn -> log.level == LogLevel.WARN
                        }
                        val qOk = lq.isEmpty() ||
                            log.message.lowercase().contains(lq) ||
                            log.source.lowercase().contains(lq)
                        lvlOk && qOk
                    }
                }
                Column(verticalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.weight(1f)) {
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                        SectionCap("ЛОГИ (${filteredLogs.size}/${vpn.logs.size})")
                        Row(horizontalArrangement = Arrangement.spacedBy(5.dp)) {
                            GlassActionButton(
                                label = if (vpn.logsCopied) "Готово" else "Копировать",
                                active = vpn.logsCopied,
                                accent = LiquidPalette.AccentConnected,
                                onClick = onCopyFilteredLogs,
                            )
                            GlassActionButton(label = "Очистить", onClick = onClearLogs)
                            GlassActionButton(label = "Назад", onClick = onToggleLogs)
                        }
                    }
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                        GlassInputField(vpn.logSearch, "Фильтр по тексту / модулю…", onLogSearch, Modifier.weight(1f).height(28.dp))
                        LiquidSlimSwitch(
                            options = LogFilter.entries.map { it to it.label },
                            selected = vpn.logFilter,
                            onSelect = onLogFilter,
                            height = 28.dp,
                            fontSizeSp = 9.8f,
                            modifier = Modifier.width(156.dp),
                        )
                    }
                    LazyColumn(
                        modifier = Modifier.fillMaxWidth().weight(1f),
                        verticalArrangement = Arrangement.spacedBy(5.dp),
                    ) {
                        if (filteredLogs.isEmpty()) {
                            item {
                                BasicText("Логи пусты", style = TextStyle(fontFamily = LiquidFonts.Mono, fontSize = 11.sp, color = LiquidPalette.TextMuted))
                            }
                        } else {
                            items(filteredLogs) { log ->
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .clip(RoundedCornerShape(9.dp))
                                        .background(Color.White.copy(alpha = 0.04f))
                                        .padding(horizontal = 9.dp, vertical = 6.dp),
                                    horizontalArrangement = Arrangement.spacedBy(7.dp),
                                    verticalAlignment = Alignment.Top,
                                ) {
                                    BasicText(log.time, style = TextStyle(fontFamily = LiquidFonts.Mono, fontSize = 9.2.sp, color = LiquidPalette.TextMuted))
                                    MiniTag(log.level.name, if (log.level == LogLevel.WARN) LiquidPalette.AccentWarn else LiquidPalette.TextSecondary)
                                    BasicText(log.message, maxLines = 4, overflow = TextOverflow.Ellipsis, style = TextStyle(fontFamily = LiquidFonts.Sans, fontSize = 10.6.sp, color = LiquidPalette.TextPrimary))
                                }
                            }
                        }
                    }
                }
            } else {
                Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    SectionCap("ЦВЕТ И РИФЛЁНОЕ СТЕКЛО")
                    // 12 curated deep color presets (clean 4x3 grid, zero Hue/Intensity clutter!)
                    Column(verticalArrangement = Arrangement.spacedBy(5.dp)) {
                        BackdropPreset.entries.chunked(3).forEach { rowPresets ->
                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(5.dp)) {
                                rowPresets.forEach { preset ->
                                    PresetChip(preset, preset == vpn.backdropPreset, { onBackdropPreset(preset) }, Modifier.weight(1f))
                                }
                            }
                        }
                    }

                    Spacer(Modifier.height(2.dp))

                    SliderRow("Рифление стекла", "${(vpn.fluteStrength * 100).roundToInt()}%", vpn.fluteStrength, 0f..1f, onFluteStrength, accent)

                    Column(verticalArrangement = Arrangement.spacedBy(5.dp)) {
                        SectionCap("ГРАФИКА")
                        LiquidSlimSwitch(
                            options = GraphicsMode.entries.map { it to it.label },
                            selected = vpn.graphicsMode,
                            onSelect = onGraphicsMode,
                            height = 30.dp,
                            fontSizeSp = 10.6f,
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }

                    Spacer(Modifier.height(2.dp))
                    SectionCap("3D-ФИГУРА ФОНА")
                    Column(verticalArrangement = Arrangement.spacedBy(5.dp)) {
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(5.dp)) {
                            BackdropShape.entries.take(4).forEach { shape ->
                                ShapeChip(shape, shape == vpn.backdropShape, accent, { onBackdropShape(shape) }, Modifier.weight(1f))
                            }
                        }
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(5.dp)) {
                            BackdropShape.entries.drop(4).forEach { shape ->
                                ShapeChip(shape, shape == vpn.backdropShape, accent, { onBackdropShape(shape) }, Modifier.weight(1f))
                            }
                        }
                    }
                }
            }

            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(13.dp))
                    .background(Color(0x5205080F))
                    .border(0.7.dp, Color.White.copy(alpha = 0.14f), RoundedCornerShape(13.dp))
                    .padding(horizontal = 12.dp, vertical = 10.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    BasicText("ASTAT v${CitrusCoreEngine.APP_VERSION} · ${CitrusCoreEngine.APP_CODENAME}", maxLines = 1, style = TextStyle(fontFamily = LiquidFonts.Sans, fontWeight = FontWeight.SemiBold, fontSize = 12.sp, color = LiquidPalette.TextPrimary))
                    BasicText(
                        vpn.updateStatus,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        style = TextStyle(
                            fontFamily = LiquidFonts.Sans,
                            fontSize = 10.5.sp,
                            color = if (vpn.updateAvailableTag != null) LiquidPalette.AccentConnected else LiquidPalette.TextSecondary,
                        ),
                    )
                }
                Row(horizontalArrangement = Arrangement.spacedBy(5.dp), verticalAlignment = Alignment.CenterVertically) {
                    GlassActionButton(
                        label = when {
                            vpn.updateChecking -> "Проверка…"
                            vpn.updateAvailableTag != null -> "Открыть ${vpn.updateAvailableTag}"
                            else -> "Обновления"
                        },
                        active = vpn.updateAvailableTag != null || vpn.updateChecking,
                        accent = if (vpn.updateAvailableTag != null) LiquidPalette.AccentConnected else LiquidPalette.AccentConnecting,
                        onClick = onCheckUpdates,
                    )
                    GlassActionButton(label = if (vpn.showLogsDrawer) "Палитра" else "Логи", onClick = onToggleLogs)
                    GlassActionButton(
                        label = if (vpn.diagCopied) "Готово" else "Отчёт",
                        active = vpn.diagCopied,
                        accent = LiquidPalette.AccentConnected,
                        onClick = onCopyDiag,
                    )
                }
            }
        }
    }
}

@Composable
private fun ShapeChip(shape: BackdropShape, selected: Boolean, accent: Color, onClick: () -> Unit, modifier: Modifier = Modifier) {
    val bg by animateColorAsState(if (selected) Color.White.copy(alpha = 0.16f) else Color.White.copy(alpha = 0.05f), tween(220))
    val borderCol by animateColorAsState(if (selected) accent.copy(alpha = 0.72f) else Color.White.copy(alpha = 0.14f), tween(220))
    Box(
        modifier = modifier
            .height(29.dp)
            .clip(RoundedCornerShape(10.dp))
            .background(bg)
            .border(0.75.dp, borderCol, RoundedCornerShape(10.dp))
            .pointerHoverIcon(PointerIcon.Hand)
            .clickable(interactionSource = remember { MutableInteractionSource() }, indication = null, onClick = onClick)
            .padding(horizontal = 4.dp),
        contentAlignment = Alignment.Center,
    ) {
        BasicText(
            shape.label,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            style = TextStyle(
                fontFamily = LiquidFonts.Sans,
                fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
                fontSize = 10.5.sp,
                color = if (selected) LiquidPalette.TextPrimary else LiquidPalette.TextSecondary,
            ),
        )
    }
}

@Composable
private fun PresetChip(preset: BackdropPreset, selected: Boolean, onClick: () -> Unit, modifier: Modifier = Modifier) {
    val c1 = Color(0xFF000000.toInt() or preset.primaryHex)
    val c2 = Color(0xFF000000.toInt() or preset.highlightHex)
    Row(
        modifier = modifier
            .height(34.dp)
            .clip(RoundedCornerShape(11.dp))
            .background(if (selected) Color(0x580C1524) else Color(0x42060A13))
            .border(
                0.75.dp,
                if (selected) Color.White.copy(alpha = 0.36f) else Color.White.copy(alpha = 0.12f),
                RoundedCornerShape(11.dp),
            )
            .pointerHoverIcon(PointerIcon.Hand)
            .clickable(interactionSource = remember { MutableInteractionSource() }, indication = null, onClick = onClick)
            .padding(horizontal = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Box(
            modifier = Modifier
                .size(14.dp)
                .clip(CircleShape)
                .background(Brush.linearGradient(listOf(c1, c2))),
        )
        BasicText(
            preset.label,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            style = TextStyle(
                fontFamily = LiquidFonts.Sans,
                fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
                fontSize = 11.2.sp,
                color = if (selected) LiquidPalette.TextPrimary else LiquidPalette.TextSecondary,
            ),
        )
    }
}

@Composable
private fun SliderRow(label: String, valueText: String, value: Float, range: ClosedFloatingPointRange<Float>, onChange: (Float) -> Unit, accent: Color) {
    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
            BasicText(label, style = TextStyle(fontFamily = LiquidFonts.Sans, fontWeight = FontWeight.Medium, fontSize = 12.sp, color = LiquidPalette.TextPrimary))
            BasicText(valueText, style = TextStyle(fontFamily = LiquidFonts.Mono, fontSize = 11.sp, color = LiquidPalette.TextSecondary))
        }
        GlassSlimSlider(value, range, onChange, accent)
    }
}

@Composable
private fun SettingSwitchRow(title: String, subtitle: String, checked: Boolean, onToggle: () -> Unit) {
    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
        Column(modifier = Modifier.weight(1f)) {
            BasicText(title, style = TextStyle(fontFamily = LiquidFonts.Sans, fontWeight = FontWeight.Medium, fontSize = 12.6.sp, color = LiquidPalette.TextPrimary, shadow = LiquidPalette.ClearTextShadow))
            BasicText(subtitle, style = TextStyle(fontFamily = LiquidFonts.Sans, fontSize = 10.6.sp, color = LiquidPalette.TextSecondary, shadow = LiquidPalette.ClearTextShadow))
        }
        Spacer(Modifier.width(10.dp))
        GlassToggle(checked, onToggle)
    }
}

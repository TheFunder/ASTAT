package app.astat.liquid.ui

import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.SizeTransform
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.animateDpAsState
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInVertically
import androidx.compose.animation.slideOutVertically
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.layout.requiredHeight
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.hoverable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsHoveredAsState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicText
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.withFrameNanos
import androidx.compose.ui.Alignment
import androidx.compose.ui.ExperimentalComposeUiApi
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.painter.Painter
import androidx.compose.ui.input.pointer.PointerEventType
import androidx.compose.ui.input.pointer.PointerIcon
import androidx.compose.ui.input.pointer.onPointerEvent
import androidx.compose.ui.input.pointer.pointerHoverIcon
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.astat.liquid.core.CitrusCoreEngine
import app.astat.liquid.core.PulseEngine
import app.astat.liquid.core.QrHelper
import app.astat.liquid.engine.GlassFrame
import app.astat.liquid.engine.GlassRect
import app.astat.liquid.engine.LiquidGlassRenderer
import app.astat.liquid.engine.ShaderLibrary
import app.astat.liquid.engine.evaluateShapeTransition
import app.astat.liquid.model.AstatTab
import app.astat.liquid.model.AutoGoal
import app.astat.liquid.model.BackdropShape
import app.astat.liquid.model.ConnectionMode
import app.astat.liquid.model.CustomRule
import app.astat.liquid.model.EngineLogLine
import app.astat.liquid.model.GraphicsMode
import app.astat.liquid.model.LogFilter
import app.astat.liquid.model.LogLevel
import app.astat.liquid.model.NodeHealth
import app.astat.liquid.model.NodeHealthFilter
import app.astat.liquid.model.RoutingMode
import app.astat.liquid.model.RuleAction
import app.astat.liquid.model.RuleKind
import app.astat.liquid.model.ServerNode
import app.astat.liquid.model.Subscription
import app.astat.liquid.model.TrafficSample
import app.astat.liquid.model.VpnStatus
import app.astat.liquid.model.VpnUiState
import app.astat.liquid.physics.Spring1D
import app.astat.liquid.physics.Spring2D
import kotlinx.coroutines.delay
import java.util.concurrent.atomic.AtomicLong
import kotlin.math.PI
import kotlin.math.abs
import kotlin.math.cos
import kotlin.math.roundToInt
import kotlin.math.sin
import kotlin.random.Random

@OptIn(ExperimentalComposeUiApi::class)
@Composable
fun LiquidVpnScreen(
    engine: CitrusCoreEngine,
    shaders: ShaderLibrary?,
    shadersCompiling: Boolean,
    effectiveLiteMode: Boolean,
    appIconPainter: Painter? = null,
    wakeEpoch: Int,
    showDiagnostics: Boolean,
    isMinimized: Boolean,
    isFocused: Boolean,
    renderApiLabel: String,
    fpsValue: Float,
    ramMb: Long,
    lastResizeNanos: AtomicLong,
    onMinimize: () -> Unit,
    onClose: () -> Unit,
    onForceLiteMode: () -> Unit,
    onSelectGraphicsMode: ((GraphicsMode) -> Unit)? = null,
    onRenderError: (Throwable) -> Unit,
    onFirstFrameReady: () -> Unit,
    draggableChrome: @Composable (content: @Composable () -> Unit) -> Unit,
    onFrameRendered: () -> Unit,
) {
    val activeShaders = if (effectiveLiteMode) null else shaders
    val renderer = remember(activeShaders) { activeShaders?.let { LiquidGlassRenderer(it) } }
    val switchRegistry = remember { GlassSwitchRegistry() }
    val vpn by engine.state.collectAsState()
    LaunchedEffect(isMinimized) {
        engine.setWindowMinimized(isMinimized)
    }
    DisposableEffect(renderer) {
        onDispose {
            renderer?.close()
        }
    }

    var elapsedSec by remember { mutableLongStateOf(0L) }

    // Live session timer (only increments while real Citrus core is Connected)
    LaunchedEffect(vpn.status, vpn.connectedSinceSec) {
        if (vpn.status == VpnStatus.Connected && vpn.connectedSinceSec > 0L) {
            while (true) {
                elapsedSec = (System.currentTimeMillis() / 1000L - vpn.connectedSinceSec).coerceAtLeast(0L)
                delay(1000L)
            }
        } else {
            elapsedSec = 0L
        }
    }

    // Transient notices reset
    LaunchedEffect(vpn.statusNotice) {
        if (vpn.statusNotice == null) return@LaunchedEffect
        delay(2800L)
        engine.updateUi { it.copy(statusNotice = null) }
    }
    LaunchedEffect(vpn.uriCopiedId) {
        if (vpn.uriCopiedId == null) return@LaunchedEffect
        delay(1600L)
        engine.updateUi { it.copy(uriCopiedId = null) }
    }
    LaunchedEffect(vpn.diagCopied) {
        if (!vpn.diagCopied) return@LaunchedEffect
        delay(1800L)
        engine.updateUi { it.copy(diagCopied = false) }
    }
    LaunchedEffect(vpn.logsCopied) {
        if (!vpn.logsCopied) return@LaunchedEffect
        delay(1800L)
        engine.updateUi { it.copy(logsCopied = false) }
    }

    // Calm damped spring physics (zero rubbery overshoot!)
    val pointerSpring = remember { Spring2D(0f, 0f, stiffness = 150f, dampingRatio = 0.90f) }
    val pointerActiveSpring = remember { Spring1D(0f, stiffness = 110f, dampingRatio = 0.95f) }
    val orbPullSpring = remember { Spring2D(0f, 0f, stiffness = 240f, dampingRatio = 0.90f) }
    val orbScaleSpring = remember { Spring1D(1f, stiffness = 300f, dampingRatio = 0.92f) }
    val orbHoverSpring = remember { Spring1D(0f, stiffness = 220f, dampingRatio = 0.92f) }
    val orbPressSpring = remember { Spring1D(0f, stiffness = 380f, dampingRatio = 0.92f) }
    // 5-second temporary emerald tint on Connected, then smoothly fades back to the chosen preset!
    var showConnectedGreen by remember { mutableStateOf(false) }
    LaunchedEffect(vpn.status) {
        if (vpn.status == VpnStatus.Connected) {
            showConnectedGreen = true
            delay(5000L)
            showConnectedGreen = false
        } else {
            showConnectedGreen = false
        }
    }

    // Serene slow springs so 3D sculpture gracefully flows into sapphire (Connecting) / emerald (Connected 5s)
    val connectMixSpring = remember { Spring1D(0f, stiffness = 22f, dampingRatio = 0.96f) }
    val connectingPulseSpring = remember { Spring1D(0f, stiffness = 34f, dampingRatio = 0.95f) }
    // Critically-damped drawer spring: ZERO overshoot onto neighboring cards!
    val drawerSpring = remember { Spring1D(0f, stiffness = 380f, dampingRatio = 1.0f) }

    // Smooth animated backdrop preset & slider transitions (liquid color lerp instead of instant snap!)
    val targetPreset = vpn.backdropPreset
    val animBaseColor by animateColorAsState(Color(0xFF000000.toInt() or targetPreset.baseHex), tween(520, easing = FastOutSlowInEasing))
    val animPrimaryColor by animateColorAsState(Color(0xFF000000.toInt() or targetPreset.primaryHex), tween(520, easing = FastOutSlowInEasing))
    val animSecondaryColor by animateColorAsState(Color(0xFF000000.toInt() or targetPreset.secondaryHex), tween(520, easing = FastOutSlowInEasing))
    val animHighlightColor by animateColorAsState(Color(0xFF000000.toInt() or targetPreset.highlightHex), tween(520, easing = FastOutSlowInEasing))
    val animBgSeed by animateFloatAsState(targetPreset.seed, tween(520, easing = FastOutSlowInEasing))
    val animHueDeg by animateFloatAsState(vpn.backdropHueShiftDeg, spring(stiffness = 180f, dampingRatio = 0.92f))
    val animIntensity by animateFloatAsState(vpn.backdropIntensity, spring(stiffness = 180f, dampingRatio = 0.92f))
    val animFluteStrength by animateFloatAsState(vpn.fluteStrength, spring(stiffness = 180f, dampingRatio = 0.92f))

    // Smooth unified Home fade for Home-only glass elements (orb, nodePill, drawer, wordmark)
    val homeAlpha by animateFloatAsState(
        targetValue = if (vpn.activeTab == AstatTab.Home) 1f else 0f,
        animationSpec = tween(280, easing = FastOutSlowInEasing),
    )

    // Smooth two-phase 3D backdrop shape transition (~460ms): single shape rendered per frame!
    var fromShape by remember { mutableStateOf(vpn.backdropShape) }
    var toShape by remember { mutableStateOf(vpn.backdropShape) }
    val shapeAnimProgress = remember { Animatable(1f) }
    LaunchedEffect(vpn.backdropShape) {
        if (vpn.backdropShape == toShape) return@LaunchedEffect
        val currentEval = evaluateShapeTransition(fromShape.shaderIndex, toShape.shaderIndex, shapeAnimProgress.value)
        fromShape = BackdropShape.entries.firstOrNull { it.shaderIndex == currentEval.shapeId } ?: toShape
        toShape = vpn.backdropShape
        shapeAnimProgress.snapTo(0f)
        shapeAnimProgress.animateTo(1f, tween(durationMillis = 460, easing = FastOutSlowInEasing))
        fromShape = toShape
    }
    val shapeFrame = evaluateShapeTransition(fromShape.shaderIndex, toShape.shaderIndex, shapeAnimProgress.value)

    // Smooth card geometry interpolation synchronized with AnimatedContent (tween 280ms FastOutSlowInEasing)
    var cardFromTab by remember { mutableStateOf(vpn.activeTab) }
    var cardToTab by remember { mutableStateOf(vpn.activeTab) }
    val cardTransition = remember { Animatable(1f) }
    LaunchedEffect(vpn.activeTab) {
        if (vpn.activeTab == cardToTab) return@LaunchedEffect
        cardFromTab = cardToTab
        cardToTab = vpn.activeTab
        cardTransition.snapTo(0f)
        cardTransition.animateTo(1f, tween(durationMillis = 280, easing = FastOutSlowInEasing))
        cardFromTab = cardToTab
    }

    fun colorToRgb24(c: Color): Int {
        val r = (c.red * 255f).roundToInt().coerceIn(0, 255)
        val g = (c.green * 255f).roundToInt().coerceIn(0, 255)
        val b = (c.blue * 255f).roundToInt().coerceIn(0, 255)
        return (r shl 16) or (g shl 8) or b
    }

    var rawPointer by remember { mutableStateOf(Offset.Zero) }
    var pointerInside by remember { mutableStateOf(false) }
    var orbHovered by remember { mutableStateOf(false) }
    var orbPressed by remember { mutableStateOf(false) }
    var timeSec by remember { mutableStateOf(0f) }
    var lastDt by remember { mutableStateOf(1f / 60f) }
    var frameTick by remember { mutableLongStateOf(0L) }
    var initialized by remember { mutableStateOf(false) }
    val lastInteractionNanos = remember { AtomicLong(System.nanoTime()) }

    LaunchedEffect(vpn.activeTab, vpn.backdropPreset, vpn.backdropShape, vpn.isNodePickerOpen, vpn.status, showConnectedGreen) {
        lastInteractionNanos.set(System.nanoTime())
    }

    // Adaptive vsync loop:
    // - Full monitor refresh during pointer input, hover/press, tab/preset/drawer transitions, or Connecting.
    // - Calm ~30 FPS breathing while focused and idle (>1.5s) — virtually identical visuals on 720p & 4K, 3-6x lower GPU burn.
    // - ~15 FPS when unfocused, 0 FPS when minimized/hidden in tray.
    LaunchedEffect(isMinimized, isFocused, activeShaders, wakeEpoch) {
        if (isMinimized) return@LaunchedEffect
        lastDt = 1f / 60f
        var lastNanos = 0L
        while (true) {
            val nowWall = System.nanoTime()
            val resizeAge = nowWall - lastResizeNanos.get()
            val activelyAnimating =
                orbHovered ||
                orbPressed ||
                vpn.isNodePickerOpen ||
                vpn.status == VpnStatus.Connecting ||
                showConnectedGreen ||
                shapeAnimProgress.isRunning ||
                cardTransition.isRunning ||
                (resizeAge in 0L..250_000_000L) ||
                (nowWall - lastInteractionNanos.get()) < 1_500_000_000L
            when {
                !isFocused -> delay(60L)
                activeShaders == null -> delay(33L)
                !activelyAnimating -> delay(28L)
            }
            withFrameNanos { now ->
                val dt = if (lastNanos == 0L) 1f / 60f else ((now - lastNanos) / 1_000_000_000f).coerceIn(0.001f, 0.05f)
                lastNanos = now
                val resizingNow = (System.nanoTime() - lastResizeNanos.get()) < 120_000_000L
                if (!resizingNow) {
                    lastDt = dt
                    timeSec += dt
                    frameTick++
                }
            }
        }
    }

    val density = LocalDensity.current

    BoxWithConstraints(
        modifier = Modifier
            .fillMaxSize()
            .background(Color(0xFF000000.toInt() or vpn.backdropPreset.baseHex))
            .onPointerEvent(PointerEventType.Move) { event ->
                val pos = event.changes.firstOrNull()?.position ?: return@onPointerEvent
                rawPointer = pos
                pointerInside = true
                lastInteractionNanos.set(System.nanoTime())
            }
            .onPointerEvent(PointerEventType.Enter) {
                pointerInside = true
                lastInteractionNanos.set(System.nanoTime())
            }
            .onPointerEvent(PointerEventType.Exit) {
                pointerInside = false
                lastInteractionNanos.set(System.nanoTime())
            },
    ) {
        val widthPx = with(density) { maxWidth.toPx() }
        val heightPx = with(density) { maxHeight.toPx() }
        val scale = density.density.coerceAtLeast(1f)
        val isResizingFast = (System.nanoTime() - lastResizeNanos.get()) < 120_000_000L

        if (!initialized && widthPx > 10f && heightPx > 10f) {
            pointerSpring.snapTo(widthPx * 0.62f, heightPx * 0.36f)
            rawPointer = Offset(widthPx * 0.62f, heightPx * 0.36f)
            initialized = true
        }

        @Suppress("UNUSED_EXPRESSION")
        frameTick
        val frameDt = lastDt.coerceIn(0.001f, 0.033f)

        val targetPtrX = if (pointerInside) rawPointer.x else widthPx * (0.62f + 0.04f * sin(timeSec * 0.25f))
        val targetPtrY = if (pointerInside) rawPointer.y else heightPx * (0.36f + 0.03f * cos(timeSec * 0.22f))
        pointerSpring.setTarget(targetPtrX, targetPtrY)
        pointerSpring.step(frameDt)
        pointerActiveSpring.target = if (pointerInside) 1f else 0.30f
        pointerActiveSpring.step(frameDt)

        connectMixSpring.target = if (showConnectedGreen) 1f else 0f
        connectMixSpring.step(frameDt)
        connectingPulseSpring.target = if (vpn.status == VpnStatus.Connecting) 1f else 0f
        connectingPulseSpring.step(frameDt)

        drawerSpring.target = if (vpn.isNodePickerOpen && vpn.activeTab == AstatTab.Home) 1f else 0f
        drawerSpring.step(frameDt)

        // ============================================================
        // PIXEL-SNAPPED SYMMETRIC DESKTOP BENTO LAYOUT
        // ============================================================
        fun snap(v: Float): Float = v.roundToInt().toFloat()

        val outerPad = snap(26f * scale)
        val topBarH = snap(48f * scale)
        val gap = snap(16f * scale)

        val railW = snap(82f * scale)
        val railTop = topBarH + snap(10f * scale)
        val railBottom = heightPx - outerPad
        val navRailRect = GlassRect.fromLTRB(outerPad, railTop, outerPad + railW, railBottom, 24f * scale)

        val stageLeft = navRailRect.right + gap
        val stageRight = widthPx - outerPad
        val stageW = (stageRight - stageLeft).coerceAtLeast(620f * scale)
        val stageTop = railTop
        val stageBottom = railBottom

        var card0 = GlassRect.Empty
        var card1 = GlassRect.Empty
        var card2 = GlassRect.Empty
        var orbRect = GlassRect.Empty
        var satX = 0f
        var satY = 0f
        var satRadius = 0f
        var satMergeK = 0f
        var nodePillRect = GlassRect.Empty
        var drawerRect = GlassRect.Empty
        var wordCenterX = (stageLeft + stageRight) * 0.5f
        var wordBaselineY = stageBottom - 36f * scale
        var showHeroWord = false

        val openAmt = drawerSpring.value.coerceIn(0f, 1f)

        fun calcTabCards(t: AstatTab): Triple<GlassRect, GlassRect, GlassRect> = when (t) {
            AstatTab.Home -> {
                val leftColW = snap(stageW * 0.61f)
                val botLeftRight = stageLeft + leftColW
                val sparkH = snap(162f * scale)
                val topCardsBottom = stageBottom - sparkH - gap
                Triple(
                    GlassRect.fromLTRB(stageLeft, stageTop, botLeftRight, topCardsBottom, 32f * scale),
                    GlassRect.fromLTRB(botLeftRight + gap, stageTop, stageRight, topCardsBottom, 30f * scale),
                    GlassRect.fromLTRB(stageLeft, topCardsBottom + gap, botLeftRight, stageBottom, 26f * scale),
                )
            }
            AstatTab.Servers -> {
                val topH = snap(190f * scale)
                val detailW = snap(318f * scale)
                val c0 = GlassRect.fromLTRB(stageLeft, stageTop, stageRight, stageTop + topH, 28f * scale)
                val c1 = GlassRect.fromLTRB(stageLeft, c0.bottom + gap, stageRight - detailW - gap, stageBottom, 28f * scale)
                val c2 = GlassRect.fromLTRB(c1.right + gap, c0.bottom + gap, stageRight, stageBottom, 28f * scale)
                Triple(c0, c1, c2)
            }
            AstatTab.Bypass -> {
                val topH = snap(174f * scale)
                val leftW = snap(stageW * 0.45f)
                val c0 = GlassRect.fromLTRB(stageLeft, stageTop, stageRight, stageTop + topH, 28f * scale)
                val c1 = GlassRect.fromLTRB(stageLeft, c0.bottom + gap, stageLeft + leftW, stageBottom, 28f * scale)
                val c2 = GlassRect.fromLTRB(c1.right + gap, c0.bottom + gap, stageRight, stageBottom, 28f * scale)
                Triple(c0, c1, c2)
            }
            AstatTab.Settings -> {
                val headerH = snap(82f * scale)
                val leftW = snap(stageW * 0.50f)
                val c0 = GlassRect.fromLTRB(stageLeft, stageTop, stageRight, stageTop + headerH, 24f * scale)
                val c1 = GlassRect.fromLTRB(stageLeft, c0.bottom + gap, stageLeft + leftW, stageBottom, 28f * scale)
                val c2 = GlassRect.fromLTRB(c1.right + gap, c0.bottom + gap, stageRight, stageBottom, 28f * scale)
                Triple(c0, c1, c2)
            }
        }

        val fromCards = calcTabCards(cardFromTab)
        val toCards = calcTabCards(cardToTab)
        val morphT = cardTransition.value
        card0 = GlassRect.lerp(fromCards.first, toCards.first, morphT)
        card1 = GlassRect.lerp(fromCards.second, toCards.second, morphT)
        card2 = GlassRect.lerp(fromCards.third, toCards.third, morphT)

        val homeCards = calcTabCards(AstatTab.Home)
        val hc0 = homeCards.first
        val hc1 = homeCards.second
        wordCenterX = (hc1.left + hc1.right) * 0.5f
        wordBaselineY = (hc1.bottom + stageBottom) * 0.5f + snap(22f * scale)
        showHeroWord = homeAlpha > 0.005f

        if (homeAlpha > 0.005f) {
            val orbBaseCx = snap(hc0.right - snap(126f * scale))
            val orbBaseCy = snap(hc0.cy - snap(16f * scale))
            val orbBaseR = snap(70f * scale)

            val dxOrb = pointerSpring.x - orbBaseCx
            val dyOrb = pointerSpring.y - orbBaseCy
            val distOrb = kotlin.math.sqrt(dxOrb * dxOrb + dyOrb * dyOrb)
            val maxPull = 2.0f * scale
            val pullWeight = if (pointerInside && distOrb < orbBaseR * 2.1f) {
                (1f - distOrb / (orbBaseR * 2.1f)).coerceIn(0f, 1f)
            } else {
                0f
            }
            orbPullSpring.setTarget(
                (dxOrb * 0.025f * pullWeight).coerceIn(-maxPull, maxPull),
                (dyOrb * 0.025f * pullWeight).coerceIn(-maxPull, maxPull),
            )
            orbPullSpring.step(frameDt)
            orbHoverSpring.target = if (orbHovered) 1f else 0f
            orbHoverSpring.step(frameDt)
            orbPressSpring.target = if (orbPressed) 1f else 0f
            orbPressSpring.step(frameDt)

            val targetOrbScale = when {
                orbPressed -> 0.985f
                orbHovered -> 1.008f
                vpn.status == VpnStatus.Connected -> 1.004f + 0.003f * sin(timeSec * 1.8f)
                else -> 1f
            }
            orbScaleSpring.target = targetOrbScale
            orbScaleSpring.step(frameDt)

            val orbHalfW = orbBaseR * orbScaleSpring.value
            val orbHalfH = orbBaseR * orbScaleSpring.value
            orbRect = GlassRect(
                cx = orbBaseCx + orbPullSpring.x,
                cy = orbBaseCy + orbPullSpring.y,
                halfW = orbHalfW,
                halfH = orbHalfH,
                radius = orbHalfW,
            )

            val satActive = connectingPulseSpring.value
            val satAngle = timeSec * 0.85f
            val satOrbitDist = orbBaseR * (0.98f + 0.18f * sin(timeSec * 0.65f))
            satRadius = orbBaseR * 0.22f * satActive
            satX = orbRect.cx + cos(satAngle) * satOrbitDist
            satY = orbRect.cy + sin(satAngle) * satOrbitDist
            satMergeK = 24f * scale * satActive

            val pillY = snap(hc0.bottom - snap(44f * scale))
            val padX = snap(26f * scale)
            val availBottomW = (hc0.width - padX * 2f).coerceAtLeast(360f * scale)
            val pillW = snap((availBottomW * 0.42f).coerceIn(170f * scale, 240f * scale))
            val pillH = snap(40f * scale)
            nodePillRect = GlassRect(hc0.left + padX + pillW * 0.5f, pillY, pillW * 0.5f, pillH * 0.5f, pillH * 0.5f)

            val drawerFullH = snap(252f * scale)
            val drawerH = (drawerFullH * openAmt).coerceAtLeast(0f)
            val drawerW = snap((332f * scale).coerceAtMost((hc0.width - padX * 2f).coerceAtLeast(240f * scale)))
            drawerRect = GlassRect(
                cx = nodePillRect.left + drawerW * 0.5f,
                cy = nodePillRect.top - snap(10f * scale) * openAmt - drawerH * 0.5f,
                halfW = drawerW * 0.5f,
                halfH = drawerH * 0.5f,
                radius = 20f * scale,
            )
        }

        val frame = GlassFrame(
            widthPx = widthPx,
            heightPx = heightPx,
            scale = scale,
            timeSec = timeSec,
            pointerX = pointerSpring.x,
            pointerY = pointerSpring.y,
            pointerActive = pointerActiveSpring.value,
            connectMix = connectMixSpring.value.coerceIn(0f, 1f),
            connectingPulse = connectingPulseSpring.value.coerceIn(0f, 1f),
            bgBaseRgb = colorToRgb24(animBaseColor),
            bgPrimaryRgb = colorToRgb24(animPrimaryColor),
            bgSecondaryRgb = colorToRgb24(animSecondaryColor),
            bgHighlightRgb = colorToRgb24(animHighlightColor),
            bgSeed = animBgSeed,
            bgHueShiftRad = (animHueDeg * PI / 180.0).toFloat(),
            bgIntensity = animIntensity,
            bgShapeId = shapeFrame.shapeId,
            bgShapeFade = shapeFrame.fade,
            bgShapeScale = shapeFrame.scale,
            bgShapeTwist = shapeFrame.twistRad,
            fluteStrength = animFluteStrength,
            isResizingFast = isResizingFast,
            navRail = navRailRect,
            card0 = card0,
            card1 = card1,
            card2 = card2,
            orb = orbRect,
            orbHover = orbHoverSpring.value.coerceIn(0f, 1f),
            orbPress = orbPressSpring.value.coerceIn(0f, 1f),
            satX = satX,
            satY = satY,
            satRadius = satRadius,
            satMergeK = satMergeK,
            nodePill = nodePillRect,
            drawer = drawerRect,
            drawerOpen = openAmt.coerceIn(0f, 1f),
            homeAlpha = homeAlpha,
            wordCenterX = wordCenterX,
            wordBaselineY = wordBaselineY,
            showHeroWord = showHeroWord,
        )

        // GPU PASS 1–3: Pure Obsidian 3D Sculpture + Broad Fluted Glass + Unified Crystal Switches
        Canvas(modifier = Modifier.fillMaxSize()) {
            @Suppress("UNUSED_EXPRESSION")
            frameTick
            val activeRenderer = renderer
            val (swTracks, swThumbs) = switchRegistry.snapshot(maxCount = 6)
            if (activeRenderer != null) {
                try {
                    activeRenderer.render(
                        drawScope = this,
                        frame = frame.copy(switchTracks = swTracks, switchThumbs = swThumbs),
                        connected = vpn.status == VpnStatus.Connected,
                        connecting = vpn.status == VpnStatus.Connecting,
                    )
                } catch (err: Throwable) {
                    onRenderError(err)
                }
            } else {
                // Rich zero-shader obsidian aurora / Lite mode surface (fast on weak GPUs, never flat!)
                val baseCol = Color(0xFF000000.toInt() or vpn.backdropPreset.baseHex)
                val primaryCol = Color(0xFF000000.toInt() or vpn.backdropPreset.primaryHex)
                val secondaryCol = Color(0xFF000000.toInt() or vpn.backdropPreset.secondaryHex)
                val highlightCol = Color(0xFF000000.toInt() or vpn.backdropPreset.highlightHex)
                val moodAccent = when (vpn.status) {
                    VpnStatus.Connected -> LiquidPalette.AccentConnected
                    VpnStatus.Connecting -> LiquidPalette.AccentConnecting
                    VpnStatus.Disconnected -> primaryCol
                }
                val borderStroke = Stroke(width = (1f * scale).coerceAtLeast(1f))
                val innerStroke = Stroke(width = (0.75f * scale).coerceAtLeast(0.75f))

                // Deep multi-layered obsidian aurora backdrop
                drawRect(
                    brush = Brush.linearGradient(
                        colors = listOf(
                            Color(0xFF05080E),
                            baseCol,
                            Color(0xFF070C16),
                        ),
                        start = Offset.Zero,
                        end = Offset(size.width, size.height),
                    ),
                )
                drawRect(
                    brush = Brush.radialGradient(
                        colors = listOf(primaryCol.copy(alpha = 0.40f), primaryCol.copy(alpha = 0.12f), Color.Transparent),
                        center = Offset(size.width * 0.68f, size.height * 0.34f),
                        radius = size.maxDimension * 0.56f,
                    ),
                )
                drawRect(
                    brush = Brush.radialGradient(
                        colors = listOf(secondaryCol.copy(alpha = 0.30f), Color.Transparent),
                        center = Offset(size.width * 0.16f, size.height * 0.82f),
                        radius = size.maxDimension * 0.48f,
                    ),
                )
                drawRect(
                    brush = Brush.radialGradient(
                        colors = listOf(moodAccent.copy(alpha = if (vpn.status == VpnStatus.Connected) 0.22f else 0.14f), Color.Transparent),
                        center = Offset(size.width * 0.84f, size.height * 0.84f),
                        radius = size.maxDimension * 0.36f,
                    ),
                )
                // Soft ambient highlight streak evoking sculptural depth without shaders
                drawRect(
                    brush = Brush.linearGradient(
                        colors = listOf(Color.Transparent, highlightCol.copy(alpha = 0.08f), Color.Transparent),
                        start = Offset(size.width * 0.10f, 0f),
                        end = Offset(size.width * 0.86f, size.height),
                    ),
                )

                fun drawLiteGlassCard(rect: GlassRect, alphaMul: Float = 1f) {
                    if (rect.width <= 4f || rect.height <= 4f || alphaMul <= 0.01f) return
                    val cr = CornerRadius(rect.radius, rect.radius)
                    val tl = Offset(rect.left, rect.top)
                    val sz = Size(rect.width, rect.height)
                    // Subtle smoked-glass fill with gentle top catch-light
                    drawRoundRect(
                        brush = Brush.verticalGradient(
                            colors = listOf(
                                Color(0xFF161F2E).copy(alpha = 0.72f * alphaMul),
                                Color(0xFF0C121C).copy(alpha = 0.78f * alphaMul),
                                Color(0xFF0A0F18).copy(alpha = 0.82f * alphaMul),
                            ),
                            startY = rect.top,
                            endY = rect.top + rect.height,
                        ),
                        topLeft = tl,
                        size = sz,
                        cornerRadius = cr,
                    )
                    // Crisp specular hairline border (brighter at top & bottom)
                    drawRoundRect(
                        brush = Brush.verticalGradient(
                            colors = listOf(
                                Color.White.copy(alpha = 0.19f * alphaMul),
                                Color.White.copy(alpha = 0.06f * alphaMul),
                                Color.White.copy(alpha = 0.13f * alphaMul),
                            ),
                            startY = rect.top,
                            endY = rect.top + rect.height,
                        ),
                        topLeft = tl,
                        size = sz,
                        cornerRadius = cr,
                        style = borderStroke,
                    )
                }

                drawLiteGlassCard(navRailRect)
                drawLiteGlassCard(card0)
                drawLiteGlassCard(card1)
                drawLiteGlassCard(card2)
                if (homeAlpha > 0.02f) {
                    val ha = homeAlpha.coerceIn(0f, 1f)
                    drawLiteGlassCard(nodePillRect, alphaMul = ha)
                    if (openAmt > 0.04f) {
                        drawLiteGlassCard(drawerRect, alphaMul = (openAmt * ha).coerceIn(0f, 1f))
                    }
                    if (orbRect.width > 12f) {
                        val orbCenter = Offset(orbRect.cx, orbRect.cy)
                        val orbR = orbRect.halfW.coerceAtMost(orbRect.halfH)
                        // Soft ambient halo around orb
                        drawCircle(
                            brush = Brush.radialGradient(
                                colors = listOf(
                                    moodAccent.copy(alpha = (if (vpn.status != VpnStatus.Disconnected) 0.28f else 0.14f) * ha),
                                    Color.Transparent,
                                ),
                                center = orbCenter,
                                radius = orbR * 1.48f,
                            ),
                            radius = orbR * 1.48f,
                            center = orbCenter,
                        )
                        drawCircle(
                            brush = Brush.verticalGradient(
                                colors = listOf(
                                    Color(0xFF1F2B3F).copy(alpha = 0.90f * ha),
                                    Color(0xFF0D1420).copy(alpha = 0.94f * ha),
                                ),
                                startY = orbCenter.y - orbR,
                                endY = orbCenter.y + orbR,
                            ),
                            radius = orbR,
                            center = orbCenter,
                        )
                        drawCircle(
                            color = moodAccent.copy(alpha = (if (vpn.status != VpnStatus.Disconnected) 0.56f else 0.24f) * ha),
                            radius = orbR,
                            center = orbCenter,
                            style = Stroke(width = (1.6f * scale).coerceAtLeast(1f)),
                        )
                    }
                }

                swTracks.forEach { tr ->
                    if (tr.width > 4f && tr.height > 4f) {
                        val cr = CornerRadius(tr.height * 0.5f, tr.height * 0.5f)
                        val tl = Offset(tr.left, tr.top)
                        val sz = Size(tr.width, tr.height)
                        drawRoundRect(Color(0xFF0D131F).copy(alpha = 0.72f), tl, sz, cr)
                        drawRoundRect(Color.White.copy(alpha = 0.14f), tl, sz, cr, style = innerStroke)
                    }
                }
                swThumbs.forEach { th ->
                    if (th.width > 4f && th.height > 4f) {
                        val cr = CornerRadius(th.height * 0.5f, th.height * 0.5f)
                        val tl = Offset(th.left, th.top)
                        val sz = Size(th.width, th.height)
                        drawRoundRect(
                            brush = Brush.verticalGradient(
                                listOf(Color.White.copy(alpha = 0.22f), Color.White.copy(alpha = 0.11f)),
                                startY = th.top,
                                endY = th.top + th.height,
                            ),
                            topLeft = tl,
                            size = sz,
                            cornerRadius = cr,
                        )
                        drawRoundRect(Color.White.copy(alpha = 0.24f), tl, sz, cr, style = innerStroke)
                    }
                }
            }
            onFirstFrameReady()
            onFrameRendered()
        }

        CompositionLocalProvider(LocalGlassSwitchRegistry provides switchRegistry) {
        // Top frameless draggable window chrome (Unbounded lowercase brand!)
        draggableChrome {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .height((topBarH / scale).dp)
                    .padding(horizontal = 26.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    val dotColor = when (vpn.status) {
                        VpnStatus.Connected -> LiquidPalette.AccentConnected
                        VpnStatus.Connecting -> LiquidPalette.AccentConnecting
                        VpnStatus.Disconnected -> LiquidPalette.TextMuted
                    }
                    Box(modifier = Modifier.size(6.dp).clip(CircleShape).background(dotColor))
                    Spacer(Modifier.width(9.dp))
                    BasicText(
                        text = "astat",
                        style = TextStyle(
                            fontFamily = LiquidFonts.Brand,
                            fontWeight = FontWeight.Bold,
                            fontSize = 13.sp,
                            color = LiquidPalette.TextPrimary,
                            letterSpacing = (-0.5).sp,
                        ),
                    )
                    BasicText(
                        text = "core",
                        modifier = Modifier.padding(start = 3.dp, bottom = 5.dp),
                        style = TextStyle(
                            fontFamily = LiquidFonts.Brand,
                            fontWeight = FontWeight.SemiBold,
                            fontSize = 7.5.sp,
                            color = LiquidPalette.TextSecondary,
                        ),
                    )
                }

                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    WindowControlGlyph(isClose = false, onClick = onMinimize)
                    WindowControlGlyph(isClose = true, onClick = onClose)
                }
            }
        }

        // Left Fluted-Glass Navigation Rail (calm slim Inbox/Draft-style active capsule!)
        val navItemH = 62.dp
        val navItemGap = 8.dp
        val navCapsuleY by animateDpAsState(
            targetValue = (navItemH + navItemGap) * vpn.activeTab.ordinal,
            animationSpec = spring(stiffness = 380f, dampingRatio = 0.90f),
        )
        Column(
            modifier = Modifier
                .offset { IntOffset(navRailRect.left.roundToInt(), navRailRect.top.roundToInt()) }
                .size((navRailRect.width / scale).dp, (navRailRect.height / scale).dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Box(modifier = Modifier.height(70.dp).fillMaxWidth(), contentAlignment = Alignment.Center) {
                Box(
                    modifier = Modifier
                        .size(36.dp)
                        .clip(RoundedCornerShape(10.dp))
                        .background(Color(0xFF0D1117))
                        .border(0.75.dp, Color.White.copy(alpha = 0.16f), RoundedCornerShape(10.dp)),
                    contentAlignment = Alignment.Center,
                ) {
                    if (appIconPainter != null) {
                        Image(
                            painter = appIconPainter,
                            contentDescription = "ASTAT",
                            contentScale = ContentScale.Crop,
                            modifier = Modifier.fillMaxSize().clip(RoundedCornerShape(10.dp)),
                        )
                    } else {
                        BasicText(
                            "a",
                            style = TextStyle(
                                fontFamily = LiquidFonts.Brand,
                                fontWeight = FontWeight.Bold,
                                fontSize = 15.5.sp,
                                color = LiquidPalette.TextPrimary,
                            ),
                        )
                    }
                }
            }

            Box(modifier = Modifier.fillMaxWidth().padding(horizontal = 8.dp)) {
                Box(
                    modifier = Modifier
                        .offset(y = navCapsuleY)
                        .fillMaxWidth()
                        .height(navItemH)
                        .clip(RoundedCornerShape(15.dp))
                        .background(Color.White.copy(alpha = 0.12f))
                        .border(
                            0.7.dp,
                            Brush.verticalGradient(listOf(Color.White.copy(alpha = 0.22f), Color.White.copy(alpha = 0.05f), Color.White.copy(alpha = 0.22f))),
                            RoundedCornerShape(15.dp),
                        ),
                )
                Column(modifier = Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(navItemGap)) {
                    AstatTab.entries.forEach { tab ->
                        val selected = vpn.activeTab == tab
                        val tint = if (selected) LiquidPalette.TextPrimary else LiquidPalette.TextSecondary.copy(alpha = 0.80f)
                        ZeroRippleBox(
                            onClick = { engine.updateUi { it.copy(activeTab = tab, isNodePickerOpen = false) } },
                            modifier = Modifier.fillMaxWidth().height(navItemH).clip(RoundedCornerShape(15.dp)),
                        ) {
                            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                                NavGlyph(tab, tint)
                                Spacer(Modifier.height(5.dp))
                                BasicText(
                                    tab.label,
                                    style = TextStyle(fontFamily = LiquidFonts.Sans, fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium, fontSize = 9.8.sp, color = tint),
                                )
                            }
                        }
                    }
                }
            }

            Spacer(Modifier.weight(1f))
        }

        // Helper giving exact pixel-snapped card geometry per tab (keeps exiting tabs locked to their own cards!)
        fun tabCards(t: AstatTab): Triple<GlassRect, GlassRect, GlassRect> = when (t) {
            AstatTab.Home -> {
                val leftColW = snap(stageW * 0.61f)
                val botLeftRight = stageLeft + leftColW
                val sparkH = snap(162f * scale)
                val topCardsBottom = stageBottom - sparkH - gap
                Triple(
                    GlassRect.fromLTRB(stageLeft, stageTop, botLeftRight, topCardsBottom, 32f * scale),
                    GlassRect.fromLTRB(botLeftRight + gap, stageTop, stageRight, topCardsBottom, 30f * scale),
                    GlassRect.fromLTRB(stageLeft, topCardsBottom + gap, botLeftRight, stageBottom, 26f * scale),
                )
            }
            AstatTab.Servers -> {
                val topH = snap(190f * scale)
                val detailW = snap(318f * scale)
                val c0 = GlassRect.fromLTRB(stageLeft, stageTop, stageRight, stageTop + topH, 28f * scale)
                val c1 = GlassRect.fromLTRB(stageLeft, c0.bottom + gap, stageRight - detailW - gap, stageBottom, 28f * scale)
                val c2 = GlassRect.fromLTRB(c1.right + gap, c0.bottom + gap, stageRight, stageBottom, 28f * scale)
                Triple(c0, c1, c2)
            }
            AstatTab.Bypass -> {
                val topH = snap(174f * scale)
                val leftW = snap(stageW * 0.45f)
                val c0 = GlassRect.fromLTRB(stageLeft, stageTop, stageRight, stageTop + topH, 28f * scale)
                val c1 = GlassRect.fromLTRB(stageLeft, c0.bottom + gap, stageLeft + leftW, stageBottom, 28f * scale)
                val c2 = GlassRect.fromLTRB(c1.right + gap, c0.bottom + gap, stageRight, stageBottom, 28f * scale)
                Triple(c0, c1, c2)
            }
            AstatTab.Settings -> {
                val headerH = snap(82f * scale)
                val leftW = snap(stageW * 0.50f)
                val c0 = GlassRect.fromLTRB(stageLeft, stageTop, stageRight, stageTop + headerH, 24f * scale)
                val c1 = GlassRect.fromLTRB(stageLeft, c0.bottom + gap, stageLeft + leftW, stageBottom, 28f * scale)
                val c2 = GlassRect.fromLTRB(c1.right + gap, c0.bottom + gap, stageRight, stageBottom, 28f * scale)
                Triple(c0, c1, c2)
            }
        }

        // Active Tab Screens with unified calm vertical-fade transition synced 1:1 with card morph (280ms)!
        AnimatedContent(
            targetState = vpn.activeTab,
            transitionSpec = {
                val forward = targetState.ordinal >= initialState.ordinal
                val dir = if (forward) 1 else -1
                (fadeIn(tween(280, easing = FastOutSlowInEasing)) +
                    slideInVertically(tween(280, easing = FastOutSlowInEasing)) { (it * 0.025f * dir).roundToInt() }) togetherWith
                    (fadeOut(tween(180, easing = FastOutSlowInEasing)) +
                        slideOutVertically(tween(200, easing = FastOutSlowInEasing)) { (-it * 0.02f * dir).roundToInt() }) using
                    SizeTransform(clip = false)
            },
            modifier = Modifier.fillMaxSize(),
        ) { tab ->
        val (tc0, tc1, tc2) = tabCards(tab)
        CompositionLocalProvider(LocalSwitchCaptureEnabled provides (tab == vpn.activeTab)) {
        Box(modifier = Modifier.fillMaxSize()) {
        when (tab) {
            AstatTab.Home -> HomeTabContent(
                vpn = vpn,
                elapsedSec = elapsedSec,
                card0 = tc0,
                card1 = tc1,
                card2 = tc2,
                orbRect = orbRect,
                orbBaseCx = snap(tc0.right - snap(126f * scale)),
                orbBaseCy = snap(tc0.cy - snap(16f * scale)),
                nodePillRect = nodePillRect,
                drawerRect = drawerRect,
                drawerOpen = openAmt,
                density = scale,
                timeSec = timeSec,
                onOrbHover = { orbHovered = it },
                onOrbPress = { orbPressed = it },
                onToggleConnect = { engine.toggleConnect() },
                onAutoFix = { engine.autoFixPickFastest() },
                onSwitchToAuto = { goal -> engine.switchToAuto(goal) },
                onSetAutoGoal = { goal -> engine.setAutoGoal(goal) },
                onDrawerSearch = { q -> engine.updateUi { it.copy(homeDrawerSearch = q) } },
                onFetchExitIp = { engine.fetchExitIp() },
                onToggleRevealExitIp = { engine.updateUi { it.copy(exitIpRevealed = !it.exitIpRevealed) } },
                onToggleFavorite = { id -> engine.toggleFavorite(id) },
                onToggleNodePicker = { engine.updateUi { it.copy(isNodePickerOpen = !it.isNodePickerOpen) } },
                onSelectNode = { node -> engine.selectNode(node, autoConnectIfDisconnected = false) },
                onRoutingMode = { engine.setRoutingMode(it) },
                onToggleTun = {
                    val next = if (vpn.connectionMode == ConnectionMode.VpnTun) ConnectionMode.SystemProxy else ConnectionMode.VpnTun
                    engine.setConnectionMode(next)
                },
                onToggleSmart = {
                    val next = if (vpn.routingMode == RoutingMode.AllExceptRu) RoutingMode.Global else RoutingMode.AllExceptRu
                    engine.setRoutingMode(next)
                },
                onToggleZapret = { engine.toggleZapret() },
                onNavigateTab = { t -> engine.updateUi { it.copy(activeTab = t, isNodePickerOpen = false) } },
            )

            AstatTab.Servers -> ServersTabContent(
                vpn = vpn,
                card0 = tc0,
                card1 = tc1,
                card2 = tc2,
                density = scale,
                onInspectNode = { node -> engine.selectNode(node, autoConnectIfDisconnected = false) },
                onSelectAndConnect = { node -> engine.selectNode(node, autoConnectIfDisconnected = true) },
                onToggleFavorite = { id -> engine.toggleFavorite(id) },
                onDeleteNode = { id -> engine.deleteNode(id) },
                onCopyNodeUri = { id -> engine.copyNodeUri(id) },
                onRefreshSubscription = { subId -> engine.refreshSubscription(subId) },
                onDeleteSubscription = { subId -> engine.deleteSubscription(subId) },
                onToggleImportForm = { engine.updateUi { it.copy(showImportForm = !it.showImportForm) } },
                onImportName = { v -> engine.updateUi { it.copy(importName = v) } },
                onImportValue = { v -> engine.updateUi { it.copy(importValue = v) } },
                onSubmitImport = { engine.submitImport() },
                onImportClipboard = { engine.importFromClipboard() },
                onImportQrFile = { path -> engine.importQrFromFile(path) },
                onSearch = { q -> engine.updateUi { it.copy(nodeSearch = q) } },
                onFilterSub = { subId -> engine.updateUi { it.copy(nodeFilterSubId = subId) } },
                onToggleOnlyFavorites = { engine.updateUi { it.copy(onlyFavorites = !it.onlyFavorites) } },
                onHealthFilter = { hf -> engine.updateUi { it.copy(nodeHealthFilter = hf) } },
                onSort = { sort -> engine.updateUi { it.copy(nodeSort = sort) } },
                onPingAll = { engine.pingAllNodes() },
                onPickFastest = { engine.switchToAuto() },
            )

            AstatTab.Bypass -> BypassTabContent(
                vpn = vpn,
                card0 = tc0,
                card1 = tc1,
                card2 = tc2,
                density = scale,
                onRoutingMode = { engine.setRoutingMode(it) },
                onToggleZapret = { engine.toggleZapret() },
                onSelectPreset = { engine.selectZapretPreset(it) },
                onRightTab = { t -> engine.updateUi { it.copy(bypassRightTab = t, showPulseDrawer = false, showAppPicker = false) } },
                onToggleAppPicker = {
                    val opening = !vpn.showAppPicker
                    engine.updateUi { it.copy(showAppPicker = opening, showPulseDrawer = false) }
                    if (opening) engine.refreshRunningApps()
                },
                onRefreshRunningApps = { engine.refreshRunningApps() },
                onAppPickerSearch = { q -> engine.updateUi { it.copy(appPickerSearch = q) } },
                onSetProcessRule = { exe, action -> engine.setProcessRule(exe, action) },
                onRunPulse = { engine.runPulseDiagnostic() },
                onTogglePulseDrawer = { engine.updateUi { it.copy(showPulseDrawer = !it.showPulseDrawer, showAppPicker = false) } },
                onCopyPulseReport = { engine.copyPulseReport() },
                onNewRuleValue = { v -> engine.updateUi { it.copy(newRuleValue = v) } },
                onNewRuleAction = { a -> engine.updateUi { it.copy(newRuleAction = a) } },
                onAddRule = { engine.addRule() },
                onToggleRule = { id -> engine.toggleRule(id) },
                onRemoveRule = { id -> engine.removeRule(id) },
                onQuickConnRule = { conn, action -> engine.addQuickRule(conn, action) },
                onCloseAllConnections = { engine.closeAllConnections() },
            )

            AstatTab.Settings -> SettingsTabContent(
                vpn = vpn,
                card0 = tc0,
                card1 = tc1,
                card2 = tc2,
                density = scale,
                onSetAdvanced = { v -> engine.updateUi { it.copy(advancedSettings = v) } },
                onBackdropPreset = { p -> engine.setBackdropAndSave { it.copy(backdropPreset = p, backdropHueShiftDeg = 0f) } },
                onBackdropShape = { sh -> engine.setBackdropAndSave { it.copy(backdropShape = sh) } },
                onGraphicsMode = { gm -> onSelectGraphicsMode?.invoke(gm) ?: engine.setGraphicsMode(gm) },
                onHueShift = { h -> engine.setBackdropAndSave { it.copy(backdropHueShiftDeg = h) } },
                onIntensity = { k -> engine.setBackdropAndSave { it.copy(backdropIntensity = k) } },
                onFluteStrength = { f -> engine.setBackdropAndSave { it.copy(fluteStrength = f) } },
                onConnectionMode = { engine.setConnectionMode(it) },
                onDnsPreset = { engine.setDnsPreset(it) },
                onCustomDoh = { url -> engine.setCustomDohUrl(url) },
                onTunStack = { engine.setTunStack(it) },
                onFingerprint = { engine.setFingerprint(it) },
                onToggleFakeIp = { engine.toggleSetting({ it.copy(fakeIpEnabled = !it.fakeIpEnabled) }, requiresRestart = true) },
                onToggleKillSwitch = { engine.setKillSwitchEnabled(!vpn.killSwitchEnabled) },
                onToggleAllowLanKs = { engine.setAllowLanInKillSwitch(!vpn.allowLanInKillSwitch) },
                onSetFixedMixedPort = { p -> engine.setFixedMixedPort(p) },
                onToggleAllowLan = { engine.setAllowLanEnabled(!vpn.allowLanEnabled) },
                onSetLanPort = { p -> engine.setLanPort(p) },
                onToggleShowLanPassword = { engine.updateUi { it.copy(showLanPassword = !it.showLanPassword) } },
                onCopyLanPassword = { engine.copyLanPassword() },
                onRegenerateLanPassword = { engine.regenerateLanPassword() },
                onToggleFragment = { engine.toggleSetting({ it.copy(fragmentEnabled = !it.fragmentEnabled) }, requiresRestart = true) },
                onToggleSingMux = { engine.toggleSetting({ it.copy(singMuxEnabled = !it.singMuxEnabled) }, requiresRestart = true) },
                onToggleTransferCheck = { engine.toggleSetting({ it.copy(transferCheckEnabled = !it.transferCheckEnabled) }, requiresRestart = true) },
                onExportBackup = { dest, pw -> engine.exportEncryptedBackup(dest, pw) },
                onImportBackup = { src, pw -> engine.importEncryptedBackup(src, pw) },
                onToggleAdblock = { engine.toggleSetting({ it.copy(adblockEnabled = !it.adblockEnabled) }, requiresRestart = true) },
                onToggleRejectInsecure = { engine.toggleSetting({ it.copy(rejectInsecureTls = !it.rejectInsecureTls) }, requiresRestart = true) },
                onToggleAllowInsecureHttp = { engine.toggleSetting({ it.copy(allowInsecureHttpSubscriptions = !it.allowInsecureHttpSubscriptions) }) },
                onToggleAutoUpdateSubscriptions = { engine.toggleSetting({ it.copy(autoUpdateSubscriptions = !it.autoUpdateSubscriptions) }) },
                onToggleAutoConnect = { engine.toggleSetting({ it.copy(autoConnectOnStart = !it.autoConnectOnStart) }) },
                onToggleAutoStart = { engine.toggleAutostartWindows() },
                onToggleAutoFastest = { engine.toggleSetting({ it.copy(autoFastestEnabled = !it.autoFastestEnabled) }, requiresRestart = true) },
                onCopyDiag = { engine.copyDiagnosticsReport() },
                onCheckUpdates = {
                    if (vpn.updateAvailableTag != null) engine.openLatestRelease() else engine.checkForUpdates()
                },
                onToggleLogs = { engine.updateUi { it.copy(showLogsDrawer = !it.showLogsDrawer) } },
                onLogFilter = { lf -> engine.updateUi { it.copy(logFilter = lf) } },
                onLogSearch = { q -> engine.updateUi { it.copy(logSearch = q) } },
                onCopyFilteredLogs = { engine.copyFilteredLogs() },
                onClearLogs = { engine.updateUi { it.copy(logs = emptyList()) } },
            )
        }
        }
        }
        }

        if (!effectiveLiteMode && shaders == null && shadersCompiling) {
            Row(
                modifier = Modifier
                    .align(Alignment.TopCenter)
                    .padding(top = 10.dp)
                    .clip(CircleShape)
                    .background(Color(0xD80A111E))
                    .border(0.75.dp, Color.White.copy(alpha = 0.16f), CircleShape)
                    .padding(horizontal = 14.dp, vertical = 6.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                BasicText(
                    text = "Подготовка оптической графики… VPN доступен сразу",
                    style = TextStyle(fontFamily = LiquidFonts.Sans, fontSize = 11.2.sp, color = LiquidPalette.TextSecondary),
                )
                GlassActionButton(
                    label = "Упрощённый режим",
                    accent = LiquidPalette.AccentConnected,
                    onClick = onForceLiteMode,
                )
            }
        }

        if (showDiagnostics) {
            BasicText(
                text = "${fpsValue.roundToInt()} FPS · ${ramMb} MB · $renderApiLabel${if (effectiveLiteMode) " · LITE" else ""}",
                modifier = Modifier.align(Alignment.BottomEnd).padding(end = 26.dp, bottom = 12.dp).alpha(0.75f),
                style = TextStyle(fontFamily = LiquidFonts.Mono, fontWeight = FontWeight.Medium, fontSize = 10.sp, color = LiquidPalette.TextSecondary),
            )
        }
        }
    }
}

@Composable
private fun HomeTabContent(
    vpn: VpnUiState,
    elapsedSec: Long,
    card0: GlassRect,
    card1: GlassRect,
    card2: GlassRect,
    orbRect: GlassRect,
    orbBaseCx: Float,
    orbBaseCy: Float,
    nodePillRect: GlassRect,
    drawerRect: GlassRect,
    drawerOpen: Float,
    density: Float,
    timeSec: Float,
    onOrbHover: (Boolean) -> Unit,
    onOrbPress: (Boolean) -> Unit,
    onToggleConnect: () -> Unit,
    onAutoFix: () -> Unit,
    onSwitchToAuto: (AutoGoal?) -> Unit,
    onSetAutoGoal: (AutoGoal) -> Unit,
    onDrawerSearch: (String) -> Unit,
    onFetchExitIp: () -> Unit,
    onToggleRevealExitIp: () -> Unit,
    onToggleFavorite: (String) -> Unit,
    onToggleNodePicker: () -> Unit,
    onSelectNode: (ServerNode) -> Unit,
    onRoutingMode: (RoutingMode) -> Unit,
    onToggleTun: () -> Unit,
    onToggleSmart: () -> Unit,
    onToggleZapret: () -> Unit,
    onNavigateTab: (AstatTab) -> Unit,
) {
    fun pxToDp(px: Float): Dp = (px / density).dp
    val usingAuto = !vpn.manualNodePinned && vpn.autoFastestEnabled && vpn.nodes.count { it.protocolKind != "vkturn" } > 1
    val node = if (usingAuto) (vpn.effectiveAutoNode ?: vpn.selectedNode) else vpn.selectedNode
    val nodePing = if (usingAuto) node.basePingMs else vpn.currentPingMs
    val aliveCount = remember(vpn.nodes, vpn.nodeHealthMap) {
        vpn.nodes.count { vpn.healthOf(it).isAlive }
    }
    val isConnected = vpn.status == VpnStatus.Connected
    val isConnecting = vpn.status == VpnStatus.Connecting
    val accentCol = when (vpn.status) {
        VpnStatus.Connected -> LiquidPalette.AccentConnected
        VpnStatus.Connecting -> LiquidPalette.AccentConnecting
        VpnStatus.Disconnected -> LiquidPalette.TextSecondary
    }
    val drawerFade = (1f - drawerOpen * 2.5f).coerceIn(0f, 1f)

    // ---- Card 0: Hero Connection Panel ----
    GlassSlot(card0, density, padDp = 26.dp) {
        Column(modifier = Modifier.fillMaxSize()) {
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                BasicText(
                    when (vpn.status) {
                        VpnStatus.Disconnected -> "ГОТОВ К РАБОТЕ"
                        VpnStatus.Connecting -> "ТУННЕЛЬ"
                        VpnStatus.Connected -> "ТУННЕЛЬ АКТИВЕН"
                    },
                    style = TextStyle(fontFamily = LiquidFonts.Mono, fontWeight = FontWeight.Medium, fontSize = 10.sp, color = LiquidPalette.TextSecondary, letterSpacing = 1.4.sp, shadow = LiquidPalette.ClearTextShadow),
                )
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    if (vpn.shouldShowAutoRescuePill) {
                        GlassActionButton(
                            label = "Перейти на Авто",
                            active = true,
                            accent = LiquidPalette.AccentConnected,
                            onClick = { onSwitchToAuto(null) },
                        )
                    } else {
                        GlassActionButton(label = "Не грузит?", onClick = onAutoFix)
                    }
                    RollingMetricText(
                        numericValue = elapsedSec.toFloat(),
                        displayText = formatDuration(elapsedSec),
                        style = TextStyle(fontFamily = LiquidFonts.Mono, fontWeight = FontWeight.Medium, fontSize = 12.sp, color = if (isConnected) LiquidPalette.TextPrimary else LiquidPalette.TextSecondary, shadow = LiquidPalette.ClearTextShadow),
                    )
                }
            }

            Spacer(Modifier.height(14.dp))

            BasicText(
                when (vpn.status) {
                    VpnStatus.Disconnected -> "Не подключён"
                    VpnStatus.Connecting -> "Подключение…"
                    VpnStatus.Connected -> "Подключён"
                },
                modifier = Modifier.graphicsLayer { alpha = drawerFade },
                style = TextStyle(
                    fontFamily = LiquidFonts.Brand,
                    fontWeight = FontWeight.SemiBold,
                    fontSize = 27.sp,
                    color = LiquidPalette.TextPrimary,
                    letterSpacing = (-0.7).sp,
                    shadow = LiquidPalette.ClearTextShadow,
                ),
            )

            Spacer(Modifier.height(9.dp))

            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(7.dp),
                modifier = Modifier.graphicsLayer { alpha = drawerFade },
            ) {
                if (usingAuto) {
                    MiniTag("Авто (${vpn.autoGoal.label})", LiquidPalette.AccentConnected, bgAlpha = 0.16f)
                    BasicText("→", style = TextStyle(fontFamily = LiquidFonts.Mono, fontSize = 12.sp, color = LiquidPalette.TextMuted))
                }
                CountryFlagBadge(node.countryCode, widthDp = 22.dp, heightDp = 15.dp)
                BasicText(
                    if (usingAuto) {
                        "${node.city}${if (nodePing > 0) " · $nodePing мс" else ""}"
                    } else {
                        "${node.country} · ${node.city}"
                    },
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    style = TextStyle(
                        fontFamily = LiquidFonts.Sans,
                        fontWeight = FontWeight.Medium,
                        fontSize = 13.5.sp,
                        color = LiquidPalette.TextSecondary,
                        shadow = LiquidPalette.ClearTextShadow,
                    ),
                )
                ZeroRippleBox(onClick = { onToggleFavorite(node.id) }, modifier = Modifier.size(20.dp)) {
                    val isFav = node.id in vpn.favoriteIds
                    BasicText(if (isFav) "★" else "☆", style = TextStyle(fontSize = 13.sp, color = if (isFav) LiquidPalette.TextPrimary else LiquidPalette.TextMuted))
                }
            }

            Spacer(Modifier.height(10.dp))

            Row(horizontalArrangement = Arrangement.spacedBy(7.dp), modifier = Modifier.graphicsLayer { alpha = drawerFade }) {
                val isAccentProto = node.obfsKind.equals("webrtc", ignoreCase = true) || node.protocolKind == "vkturn"
                MiniTag(
                    node.protocolLabel,
                    if (isAccentProto) Color(0xFF5AE2E2) else LiquidPalette.TextSecondary,
                    bgAlpha = if (isAccentProto) 0.16f else 0.11f,
                )
                MiniTag(node.transport, LiquidPalette.TextSecondary, bgAlpha = 0.06f)
                if (vpn.manualNodePinned) {
                    MiniTag("Вручную", LiquidPalette.AccentConnecting, bgAlpha = 0.15f)
                }
                if (node.skipCertVerify || node.insecure) {
                    MiniTag("TLS !", LiquidPalette.AccentWarn, bgAlpha = 0.18f)
                }
            }

            // Compact 5-goal chip strip
            Spacer(Modifier.height(10.dp))
            Row(
                horizontalArrangement = Arrangement.spacedBy(5.dp),
                modifier = Modifier.graphicsLayer { alpha = drawerFade },
            ) {
                AutoGoal.entries.forEach { goal ->
                    val activeGoal = usingAuto && vpn.autoGoal == goal
                    Box(
                        modifier = Modifier
                            .height(22.dp)
                            .clip(CircleShape)
                            .background(if (activeGoal) LiquidPalette.AccentConnected.copy(alpha = 0.20f) else Color(0x4605080F))
                            .border(
                                0.65.dp,
                                if (activeGoal) LiquidPalette.AccentConnected.copy(alpha = 0.56f) else Color.White.copy(alpha = 0.13f),
                                CircleShape,
                            )
                            .pointerHoverIcon(PointerIcon.Hand)
                            .clickable(interactionSource = remember { MutableInteractionSource() }, indication = null) {
                                onSetAutoGoal(goal)
                            }
                            .padding(horizontal = 9.dp),
                        contentAlignment = Alignment.Center,
                    ) {
                        BasicText(
                            goal.label,
                            maxLines = 1,
                            style = TextStyle(
                                fontFamily = LiquidFonts.Sans,
                                fontWeight = if (activeGoal) FontWeight.SemiBold else FontWeight.Medium,
                                fontSize = 9.8.sp,
                                color = if (activeGoal) LiquidPalette.AccentConnected else LiquidPalette.TextSecondary,
                            ),
                        )
                    }
                }
            }

            Spacer(Modifier.height(12.dp))

            Column(modifier = Modifier.graphicsLayer { alpha = drawerFade }) {
                if (nodePing < 0) {
                    Box(
                        modifier = Modifier.height(44.dp),
                        contentAlignment = Alignment.CenterStart,
                    ) {
                        Row(
                            modifier = Modifier
                                .clip(RoundedCornerShape(12.dp))
                                .background(LiquidPalette.AccentDanger.copy(alpha = 0.14f))
                                .border(0.75.dp, LiquidPalette.AccentDanger.copy(alpha = 0.42f), RoundedCornerShape(12.dp))
                                .padding(horizontal = 12.dp, vertical = 7.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            Box(
                                modifier = Modifier
                                    .size(7.dp)
                                    .clip(CircleShape)
                                    .background(LiquidPalette.AccentDanger),
                            )
                            BasicText(
                                "Не отвечает",
                                style = TextStyle(
                                    fontFamily = LiquidFonts.Sans,
                                    fontWeight = FontWeight.SemiBold,
                                    fontSize = 13.5.sp,
                                    color = LiquidPalette.AccentDanger,
                                    shadow = LiquidPalette.ClearTextShadow,
                                ),
                            )
                        }
                    }
                } else {
                    Row(
                        modifier = Modifier.height(44.dp),
                        verticalAlignment = Alignment.Bottom,
                    ) {
                        val displayPing = if (nodePing > 0) "$nodePing" else "—"
                        RollingMetricText(
                            numericValue = nodePing.toFloat(),
                            displayText = displayPing,
                            style = TextStyle(
                                fontFamily = LiquidFonts.Mono,
                                fontWeight = FontWeight.Medium,
                                fontSize = 35.sp,
                                color = LiquidPalette.TextPrimary,
                                letterSpacing = (-1.2).sp,
                                shadow = LiquidPalette.ClearTextShadow,
                            ),
                        )
                        Spacer(Modifier.width(6.dp))
                        BasicText(
                            "мс",
                            modifier = Modifier.padding(bottom = 6.dp),
                            style = TextStyle(fontFamily = LiquidFonts.Sans, fontWeight = FontWeight.Medium, fontSize = 13.sp, color = LiquidPalette.TextSecondary, shadow = LiquidPalette.ClearTextShadow),
                        )
                    }
                }
                BasicText(
                    vpn.statusNotice ?: node.endpoint,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    style = TextStyle(fontFamily = LiquidFonts.Mono, fontSize = 10.sp, color = LiquidPalette.TextMuted, shadow = LiquidPalette.ClearTextShadow),
                )
            }
        }
    }

    // ---- Connect Lens Orb (FIXED integer bounds & size: zero text/icon jitter on hover!) ----
    val orbInteraction = remember { MutableInteractionSource() }
    val isOrbHover by orbInteraction.collectIsHoveredAsState()
    LaunchedEffect(isOrbHover) { onOrbHover(isOrbHover) }
    val orbLabelAlpha by animateFloatAsState(if (isOrbHover) 1f else 0.90f, tween(180))

    Box(
        modifier = Modifier
            .offset { IntOffset((orbBaseCx - 70f * density).roundToInt(), (orbBaseCy - 70f * density).roundToInt()) }
            .size(140.dp)
            .clip(CircleShape)
            .hoverable(orbInteraction)
            .pointerHoverIcon(PointerIcon.Hand)
            .clickable(interactionSource = orbInteraction, indication = null) {
                onOrbPress(false)
                onToggleConnect()
            },
        contentAlignment = Alignment.Center,
    ) {
        Column(horizontalAlignment = Alignment.CenterHorizontally, modifier = Modifier.graphicsLayer { alpha = orbLabelAlpha }) {
            PowerOpticalGlyph(
                color = LiquidPalette.TextPrimary,
                connected = isConnected,
                connecting = isConnecting,
                timeSec = timeSec,
            )
            Spacer(Modifier.height(7.dp))
            BasicText(
                when (vpn.status) {
                    VpnStatus.Disconnected -> "Подключить"
                    VpnStatus.Connecting -> "Отмена"
                    VpnStatus.Connected -> "Отключить"
                },
                style = TextStyle(fontFamily = LiquidFonts.Sans, fontWeight = FontWeight.Medium, fontSize = 11.2.sp, color = LiquidPalette.TextPrimary, shadow = LiquidPalette.ClearTextShadow),
            )
        }
    }

    // ---- Node Selector Slim Pill ----
    Row(
        modifier = Modifier
            .offset { IntOffset(nodePillRect.left.roundToInt(), nodePillRect.top.roundToInt()) }
            .size(pxToDp(nodePillRect.width), pxToDp(nodePillRect.height))
            .clip(CircleShape)
            .pointerHoverIcon(PointerIcon.Hand)
            .clickable(interactionSource = remember { MutableInteractionSource() }, indication = null, onClick = onToggleNodePicker)
            .padding(horizontal = 15.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Row(
            modifier = Modifier.weight(1f),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(9.dp),
        ) {
            CountryFlagBadge(node.countryCode, widthDp = 22.dp, heightDp = 15.dp)
            BasicText(
                if (usingAuto) "Авто · ${node.city}" else node.city,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                style = TextStyle(fontFamily = LiquidFonts.Sans, fontWeight = FontWeight.Medium, fontSize = 12.2.sp, color = LiquidPalette.TextPrimary),
            )
        }
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            BasicText(
                if (nodePing > 0) "$nodePing мс" else "—",
                style = TextStyle(fontFamily = LiquidFonts.Mono, fontWeight = FontWeight.Medium, fontSize = 11.sp, color = if (nodePing > 0) pingColor(nodePing) else LiquidPalette.TextSecondary),
            )
            val rot by animateFloatAsState(if (vpn.isNodePickerOpen) 180f else 0f, spring(stiffness = 380f, dampingRatio = 1.0f))
            BasicText("⌄", modifier = Modifier.graphicsLayer { rotationZ = rot }, style = TextStyle(fontFamily = LiquidFonts.Sans, fontSize = 13.sp, color = LiquidPalette.TextSecondary))
        }
    }

    // ---- Morphing Node Drawer Items (with Search + Alive count + Auto row!) ----
    if (drawerOpen > 0.04f && drawerRect.height > 12f * density) {
        val dq = vpn.homeDrawerSearch.trim().lowercase()
        val drawerNodes = remember(vpn.nodes, dq) {
            if (dq.isEmpty()) vpn.nodes
            else vpn.nodes.filter {
                it.city.lowercase().contains(dq) || it.country.lowercase().contains(dq) || it.protocolLabel.lowercase().contains(dq)
            }
        }
        Box(
            modifier = Modifier
                .offset { IntOffset(drawerRect.left.roundToInt(), drawerRect.top.roundToInt()) }
                .size(pxToDp(drawerRect.width), pxToDp(drawerRect.height))
                .clip(RoundedCornerShape(20.dp))
                .background(Color(0xD80A101B))
                .graphicsLayer { alpha = ((drawerOpen - 0.16f) / 0.65f).coerceIn(0f, 1f) },
            contentAlignment = Alignment.BottomCenter,
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .requiredHeight(252.dp)
                    .padding(horizontal = 10.dp, vertical = 10.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    GlassInputField(
                        value = vpn.homeDrawerSearch,
                        placeholder = "Поиск сервера…",
                        onValueChange = onDrawerSearch,
                        modifier = Modifier.weight(1f).height(28.dp),
                    )
                    Spacer(Modifier.width(8.dp))
                    MiniTag("$aliveCount/${vpn.nodes.size} живых", if (aliveCount > 0) LiquidPalette.AccentConnected else LiquidPalette.TextMuted)
                }
                LazyColumn(
                    modifier = Modifier.fillMaxWidth().weight(1f),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    item(key = "__auto__") {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(36.dp)
                                .clip(RoundedCornerShape(10.dp))
                                .background(if (usingAuto) LiquidPalette.AccentConnected.copy(alpha = 0.16f) else Color.White.copy(alpha = 0.05f))
                                .pointerHoverIcon(PointerIcon.Hand)
                                .clickable(interactionSource = remember { MutableInteractionSource() }, indication = null) { onSwitchToAuto(null) }
                                .padding(horizontal = 10.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween,
                        ) {
                            BasicText(
                                "Авто (${vpn.autoGoal.label})",
                                style = TextStyle(fontFamily = LiquidFonts.Sans, fontWeight = FontWeight.SemiBold, fontSize = 11.8.sp, color = LiquidPalette.AccentConnected),
                            )
                            BasicText(
                                "Балансировщик",
                                style = TextStyle(fontFamily = LiquidFonts.Mono, fontSize = 9.2.sp, color = LiquidPalette.TextMuted),
                            )
                        }
                    }
                    items(drawerNodes, key = { it.id }) { n ->
                        val selected = !usingAuto && n.id == vpn.selectedNodeId
                        val inUse = n.id in vpn.inUseNodeIds
                        val h = vpn.healthOf(n)
                        val (pText, pCol) = pingDisplayAndColor(h)
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(40.dp)
                                .clip(RoundedCornerShape(11.dp))
                                .background(if (selected) Color.White.copy(alpha = 0.13f) else Color.Transparent)
                                .pointerHoverIcon(PointerIcon.Hand)
                                .clickable(interactionSource = remember { MutableInteractionSource() }, indication = null) { onSelectNode(n) }
                                .padding(horizontal = 10.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween,
                        ) {
                            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.weight(1f)) {
                                Box(modifier = Modifier.size(6.dp).clip(CircleShape).background(if (inUse) LiquidPalette.AccentConnected else if (selected) accentCol else Color.White.copy(alpha = 0.24f)))
                                CountryFlagBadge(n.countryCode, widthDp = 20.dp, heightDp = 14.dp)
                                Column(modifier = Modifier.weight(1f)) {
                                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(5.dp)) {
                                        BasicText(n.city, maxLines = 1, overflow = TextOverflow.Ellipsis, style = TextStyle(fontFamily = LiquidFonts.Sans, fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium, fontSize = 12.sp, color = LiquidPalette.TextPrimary))
                                        if (n.skipCertVerify || n.insecure) {
                                            MiniTag("TLS !", LiquidPalette.AccentWarn, bgAlpha = 0.18f)
                                        }
                                    }
                                    val nAccent = n.obfsKind.equals("webrtc", ignoreCase = true) || n.protocolKind == "vkturn"
                                    BasicText(
                                        n.protocolLabel,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                        style = TextStyle(
                                            fontFamily = LiquidFonts.Mono,
                                            fontSize = 8.8.sp,
                                            color = if (nAccent) Color(0xFF5AE2E2) else LiquidPalette.TextMuted,
                                        ),
                                    )
                                }
                            }
                            BasicText(
                                pText,
                                style = TextStyle(fontFamily = LiquidFonts.Mono, fontWeight = FontWeight.Medium, fontSize = 10.2.sp, color = pCol),
                            )
                        }
                    }
                }
            }
        }
    }

    // ---- Unified GPU Crystal Bottom Mode Switch on Home Card 0 (exact 40dp match with Node Pill!) ----
    val availBottomDp = (card0.width / density - 52f).coerceAtLeast(360f)
    val pillWDp = nodePillRect.width / density
    val switchWDp = (availBottomDp - pillWDp - 14f).coerceIn(202f, 266f)
    val switchW = switchWDp.dp
    val switchH = 40.dp
    val switchLeftPx = (card0.right - (26f + switchWDp) * density).roundToInt()
    val switchTopPx = (nodePillRect.cy - 20f * density).roundToInt()
    val homeModes = listOf(
        RoutingMode.AllExceptRu to "Без РФ",
        RoutingMode.Global to "Global",
        RoutingMode.RuBlocked to "Список",
    )
    val selectedHomeMode = if (vpn.routingMode == RoutingMode.OnlyRu) RoutingMode.RuBlocked else vpn.routingMode
    LiquidSlimSwitch(
        options = homeModes,
        selected = selectedHomeMode,
        onSelect = onRoutingMode,
        height = switchH,
        fontSizeSp = 11.4f,
        modifier = Modifier
            .offset { IntOffset(switchLeftPx, switchTopPx) }
            .width(switchW),
    )

    // ---- Card 1: Quick Mode Toggles + Active Subscription Summary ----
    GlassSlot(card1, density, padDp = 22.dp) {
        val activeSub = vpn.subscriptions.firstOrNull { it.id == node.subscriptionId }
            ?: vpn.subscriptions.firstOrNull()
            ?: app.astat.liquid.model.EmptySubscription
        val isUnlimited = activeSub.totalGb <= 0f
        val quotaFrac = if (isUnlimited) 0f else (activeSub.usedGb / activeSub.totalGb).coerceIn(0.03f, 1f)
        Column(modifier = Modifier.fillMaxSize()) {
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                SectionCap("РЕЖИМЫ МАРШРУТА")
                BasicText("Citrus + DPI", style = TextStyle(fontFamily = LiquidFonts.Mono, fontSize = 9.8.sp, color = LiquidPalette.TextMuted))
            }

            Spacer(Modifier.height(22.dp))

            Column(verticalArrangement = Arrangement.spacedBy(14.dp)) {
                QuickModeRow("TUN Mode", "Системный перехват", vpn.connectionMode.tag, vpn.connectionMode == ConnectionMode.VpnTun, onToggleTun) { onNavigateTab(AstatTab.Settings) }
                Box(modifier = Modifier.fillMaxWidth().height(1.dp).background(Color.White.copy(alpha = 0.09f)))
                QuickModeRow("Smart Routing", vpn.routingMode.caption, vpn.routingMode.shortTag, vpn.routingMode == RoutingMode.AllExceptRu, onToggleSmart) { onNavigateTab(AstatTab.Bypass) }
                Box(modifier = Modifier.fillMaxWidth().height(1.dp).background(Color.White.copy(alpha = 0.09f)))
                QuickModeRow("Zapret DPI", "Десинхронизация без прокси", "Zapret 2.0", vpn.zapretEnabled, onToggleZapret) { onNavigateTab(AstatTab.Bypass) }
            }

            Spacer(Modifier.weight(1f))

            // Compact active subscription & Exit IP (opt-in masked) overview
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(14.dp))
                    .background(Color(0x5205080F))
                    .border(0.7.dp, Color.White.copy(alpha = 0.14f), RoundedCornerShape(14.dp))
                    .padding(horizontal = 12.dp, vertical = 10.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    BasicText(activeSub.name, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f), style = TextStyle(fontFamily = LiquidFonts.Sans, fontWeight = FontWeight.SemiBold, fontSize = 11.8.sp, color = LiquidPalette.TextPrimary))
                    BasicText(formatQuotaLabel(activeSub.usedGb, activeSub.totalGb), style = TextStyle(fontFamily = LiquidFonts.Mono, fontSize = 10.sp, color = LiquidPalette.TextSecondary))
                }
                Box(modifier = Modifier.fillMaxWidth().height(3.dp).clip(CircleShape).background(Color.White.copy(alpha = if (isUnlimited) 0.16f else 0.10f))) {
                    if (!isUnlimited) {
                        Box(modifier = Modifier.fillMaxWidth(quotaFrac).height(3.dp).clip(CircleShape).background(LiquidPalette.AccentConnected.copy(alpha = 0.78f)))
                    } else if (activeSub.usedGb > 0f) {
                        Box(modifier = Modifier.fillMaxWidth().height(3.dp).clip(CircleShape).background(LiquidPalette.AccentConnected.copy(alpha = 0.25f)))
                    }
                }
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    BasicText(
                        "DNS: ${if (vpn.customDohUrl.isNotBlank()) "Custom DoH" else "${vpn.dnsPreset.label} DoH"}",
                        style = TextStyle(fontFamily = LiquidFonts.Mono, fontSize = 9.5.sp, color = LiquidPalette.TextMuted),
                    )
                    BasicText(
                        if (vpn.killSwitchEngaged) "WFP KS" else if (vpn.adblockEnabled) "AdBlock · KS" else "KS",
                        style = TextStyle(fontFamily = LiquidFonts.Mono, fontSize = 9.5.sp, color = if (vpn.killSwitchEngaged) LiquidPalette.AccentConnected else LiquidPalette.TextMuted),
                    )
                }
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    val info = vpn.exitIpInfo
                    val exitLabel = when {
                        vpn.exitIpLoading -> "Exit IP: проверка…"
                        info == null -> "Exit IP: не проверен"
                        vpn.exitIpRevealed -> "${info.countryCode ?: "??"} · ${info.ip}"
                        else -> "${info.countryCode ?: "??"} · ${PulseEngine.maskIp(info.ip)}"
                    }
                    BasicText(
                        exitLabel,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier
                            .weight(1f)
                            .pointerHoverIcon(PointerIcon.Hand)
                            .clickable(interactionSource = remember { MutableInteractionSource() }, indication = null) {
                                if (info != null) onToggleRevealExitIp() else onFetchExitIp()
                            },
                        style = TextStyle(fontFamily = LiquidFonts.Mono, fontSize = 9.5.sp, color = LiquidPalette.TextSecondary),
                    )
                    BasicText(
                        if (vpn.exitIpLoading) "…" else if (info == null) "Проверить" else if (vpn.exitIpRevealed) "Скрыть" else "Показать",
                        modifier = Modifier
                            .pointerHoverIcon(PointerIcon.Hand)
                            .clickable(interactionSource = remember { MutableInteractionSource() }, indication = null) {
                                if (info == null) onFetchExitIp() else onToggleRevealExitIp()
                            },
                        style = TextStyle(fontFamily = LiquidFonts.Sans, fontWeight = FontWeight.Medium, fontSize = 9.6.sp, color = LiquidPalette.AccentConnecting),
                    )
                }
            }

            Spacer(Modifier.height(10.dp))

            ZeroRippleBox(
                onClick = { onNavigateTab(AstatTab.Servers) },
                modifier = Modifier
                    .fillMaxWidth()
                    .height(36.dp)
                    .clip(CircleShape)
                    .background(Color(0x2E060A14))
                    .border(0.75.dp, Color.White.copy(alpha = 0.16f), CircleShape)
                    .padding(horizontal = 14.dp),
                contentAlignment = Alignment.CenterStart,
            ) {
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    BasicText("Все серверы и подписки (${vpn.nodes.size})", style = TextStyle(fontFamily = LiquidFonts.Sans, fontWeight = FontWeight.Medium, fontSize = 11.8.sp, color = LiquidPalette.TextPrimary))
                    BasicText("→", style = TextStyle(fontSize = 13.sp, color = LiquidPalette.TextSecondary))
                }
            }
        }
    }

    // ---- Card 2: Live Smooth Spline Sparkline + Drum-Roll Metrics (neutral crisp white!) ----
    val downVal = if (isConnected) vpn.downloadMbps else 0f
    val upVal = if (isConnected) vpn.uploadMbps else 0f
    val sessionVal = vpn.sessionDownMb + vpn.sessionUpMb
    GlassSlot(card2, density, padDp = 22.dp) {
        Column(modifier = Modifier.fillMaxSize(), verticalArrangement = Arrangement.SpaceBetween) {
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(22.dp)) {
                    MetricInline("ВХОДЯЩИЙ", downVal, "%.1f Мбит/с".format(downVal), if (isConnected) LiquidPalette.TextPrimary else LiquidPalette.TextSecondary)
                    MetricInline("ИСХОДЯЩИЙ", upVal, "%.1f Мбит/с".format(upVal), if (isConnected) LiquidPalette.TextPrimary else LiquidPalette.TextSecondary)
                }
                MetricInline("СЕССИЯ", sessionVal, "%.1f МБ".format(sessionVal), LiquidPalette.TextPrimary)
            }
            Spacer(Modifier.height(10.dp))
            SparklineChart(vpn.history, isConnected, Color(0xFF42CFA8), Color(0xFF6AA4E8), Modifier.fillMaxWidth().weight(1f))
        }
    }
}

@Composable
private fun QuickModeRow(title: String, subtitle: String, tag: String, checked: Boolean, onToggle: () -> Unit, onOpen: () -> Unit) {
    Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.SpaceBetween) {
        ZeroRippleBox(onClick = onOpen, modifier = Modifier.weight(1f), contentAlignment = Alignment.CenterStart) {
            Column {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    BasicText(title, style = TextStyle(fontFamily = LiquidFonts.Sans, fontWeight = FontWeight.SemiBold, fontSize = 13.2.sp, color = LiquidPalette.TextPrimary, shadow = LiquidPalette.ClearTextShadow))
                    MiniTag(tag, LiquidPalette.TextSecondary)
                }
                Spacer(Modifier.height(2.dp))
                BasicText(subtitle, maxLines = 1, style = TextStyle(fontFamily = LiquidFonts.Sans, fontSize = 11.sp, color = LiquidPalette.TextSecondary, shadow = LiquidPalette.ClearTextShadow))
            }
        }
        Spacer(Modifier.width(10.dp))
        GlassToggle(checked, onToggle)
    }
}

@Composable
private fun MetricInline(label: String, numericValue: Float, value: String, color: Color) {
    Column {
        BasicText(label, style = TextStyle(fontFamily = LiquidFonts.Mono, fontSize = 9.5.sp, color = LiquidPalette.TextMuted, letterSpacing = 1.2.sp, shadow = LiquidPalette.ClearTextShadow))
        Spacer(Modifier.height(3.dp))
        RollingMetricText(
            numericValue = numericValue,
            displayText = value,
            style = TextStyle(fontFamily = LiquidFonts.Mono, fontWeight = FontWeight.Medium, fontSize = 15.5.sp, color = color, shadow = LiquidPalette.ClearTextShadow),
        )
    }
}

private fun formatDuration(totalSec: Long): String {
    val h = totalSec / 3600
    val m = (totalSec % 3600) / 60
    val s = totalSec % 60
    return if (h > 0) "%02d:%02d:%02d".format(h, m, s) else "%02d:%02d".format(m, s)
}

@Composable
private fun PowerOpticalGlyph(color: Color, connected: Boolean, connecting: Boolean, timeSec: Float) {
    Canvas(modifier = Modifier.size(28.dp)) {
        val stroke = 2.3.dp.toPx()
        val r = size.minDimension * 0.40f
        val center = Offset(size.width * 0.5f, size.height * 0.5f)
        val topLeft = Offset(center.x - r, center.y - r)
        val arcSize = Size(r * 2f, r * 2f)
        val startAngle = if (connecting) (timeSec * 75f) % 360f else -52f
        val sweep = if (connecting) 210f else 284f
        drawArc(color.copy(alpha = if (connected) 1f else 0.92f), startAngle, sweep, false, topLeft, arcSize, style = Stroke(stroke, cap = StrokeCap.Round, join = StrokeJoin.Round))
        if (!connecting) {
            drawLine(color, Offset(center.x, center.y - r * 1.12f), Offset(center.x, center.y - r * 0.08f), stroke, StrokeCap.Round)
        }
    }
}

@Composable
private fun WindowControlGlyph(isClose: Boolean, onClick: () -> Unit) {
    val inter = remember { MutableInteractionSource() }
    val hovered by inter.collectIsHoveredAsState()
    Box(
        modifier = Modifier
            .size(28.dp)
            .clip(CircleShape)
            .background(if (hovered) (if (isClose) Color(0x44EA747E) else Color(0x22FFFFFF)) else Color.Transparent)
            .hoverable(inter)
            .pointerHoverIcon(PointerIcon.Hand)
            .clickable(interactionSource = inter, indication = null, onClick = onClick),
        contentAlignment = Alignment.Center,
    ) {
        Canvas(modifier = Modifier.size(10.dp)) {
            val c = if (hovered) Color.White else LiquidPalette.TextSecondary
            val sw = 1.4.dp.toPx()
            if (isClose) {
                drawLine(c, Offset(0f, 0f), Offset(size.width, size.height), sw, StrokeCap.Round)
                drawLine(c, Offset(size.width, 0f), Offset(0f, size.height), sw, StrokeCap.Round)
            } else {
                drawLine(c, Offset(0f, size.height * 0.5f), Offset(size.width, size.height * 0.5f), sw, StrokeCap.Round)
            }
        }
    }
}

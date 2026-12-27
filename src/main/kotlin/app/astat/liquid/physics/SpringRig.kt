package app.astat.liquid.physics

import kotlin.math.abs
import kotlin.math.exp
import kotlin.math.sqrt

/**
 * Critically/under-damped second-order harmonic oscillator (spring physics)
 * driving tactile liquid glass motion, magnetic cursor pull, press squish,
 * and droplet velocity stretching at arbitrary display refresh rates (60–240 Hz).
 */
class Spring1D(
    initial: Float = 0f,
    var stiffness: Float = 260f,
    var dampingRatio: Float = 0.72f,
) {
    var value: Float = initial
        private set
    var velocity: Float = 0f
        private set
    var target: Float = initial

    fun snapTo(v: Float) {
        value = v
        target = v
        velocity = 0f
    }

    fun impulse(dv: Float) {
        velocity += dv
    }

    fun step(dtSeconds: Float) {
        val dt = dtSeconds.coerceIn(0f, 1f / 20f)
        if (dt == 0f) return
        // Sub-step large deltas so stiff springs stay rock-solid across monitors
        val subSteps = if (dt > 1f / 120f) 2 else 1
        val h = dt / subSteps
        val k = stiffness
        val c = 2f * dampingRatio * sqrt(k)
        repeat(subSteps) {
            val disp = value - target
            val accel = -k * disp - c * velocity
            velocity += accel * h
            value += velocity * h
        }
        if (abs(value - target) < 0.0005f && abs(velocity) < 0.005f) {
            value = target
            velocity = 0f
        }
    }
}

class Spring2D(
    x: Float = 0f,
    y: Float = 0f,
    stiffness: Float = 220f,
    dampingRatio: Float = 0.78f,
) {
    val sx = Spring1D(x, stiffness, dampingRatio)
    val sy = Spring1D(y, stiffness, dampingRatio)

    val x: Float get() = sx.value
    val y: Float get() = sy.value

    fun setTarget(tx: Float, ty: Float) {
        sx.target = tx
        sy.target = ty
    }

    fun snapTo(tx: Float, ty: Float) {
        sx.snapTo(tx)
        sy.snapTo(ty)
    }

    fun tune(stiffness: Float, dampingRatio: Float) {
        sx.stiffness = stiffness
        sx.dampingRatio = dampingRatio
        sy.stiffness = stiffness
        sy.dampingRatio = dampingRatio
    }

    fun step(dt: Float) {
        sx.step(dt)
        sy.step(dt)
    }
}

/**
 * Traveling radial elastic wave ripple triggered by clicks/taps or VPN state changes.
 * Modulates both the backdrop dot-matrix illumination and the glass height field.
 */
class OpticalRipple {
    var originX: Float = 0f
        private set
    var originY: Float = 0f
        private set
    var radius: Float = 0f
        private set
    var strength: Float = 0f
        private set
    private var age: Float = 99f
    private var duration: Float = 1.15f
    private var maxSpeed: Float = 680f
    private var peakStrength: Float = 1f

    fun trigger(x: Float, y: Float, peakStrength: Float = 1f, speed: Float = 680f, duration: Float = 1.15f) {
        originX = x
        originY = y
        age = 0f
        radius = 0f
        this.peakStrength = peakStrength
        this.maxSpeed = speed
        this.duration = duration
        strength = peakStrength
    }

    fun step(dt: Float, scale: Float) {
        if (age >= duration) {
            strength = 0f
            return
        }
        age += dt.coerceIn(0f, 1f / 20f)
        val t = (age / duration).coerceIn(0f, 1f)
        // Ease-out expansion matching fluid surface tension wave decay
        val eased = 1f - exp(-3.4f * t)
        radius = eased * maxSpeed * duration * scale * 0.72f
        strength = peakStrength * (1f - t) * (1f - t)
    }
}

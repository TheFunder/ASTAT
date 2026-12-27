import org.jetbrains.compose.desktop.application.dsl.TargetFormat
import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    kotlin("jvm") version "2.5.0"
    id("org.jetbrains.kotlin.plugin.compose") version "2.5.0"
    id("org.jetbrains.kotlin.plugin.serialization") version "2.5.0"
    id("org.jetbrains.compose") version "1.13.0"
}

group = "app.astat.liquid"
version = "6.2.0"

java {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}

kotlin {
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_17)
        freeCompilerArgs.add("-Xjsr305=strict")
    }
}

dependencies {
    implementation(compose.desktop.currentOs)
    implementation(compose.foundation)
    implementation(compose.ui)
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-swing:1.11.0")
    implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.13.0")
    testImplementation(kotlin("test"))
}

tasks.test {
    useJUnitPlatform()
}

compose.desktop {
    application {
        mainClass = "app.astat.liquid.MainKt"
        jvmArgs += listOf(
            "-Dsun.java2d.uiScale.enabled=true",
            "-Dskiko.vsync.enabled=true",
        )
        nativeDistributions {
            targetFormats(TargetFormat.Exe, TargetFormat.Msi)
            modules("java.net.http", "jdk.crypto.ec", "java.logging")
            packageName = "ASTAT"
            packageVersion = "6.2.0"
            vendor = "TheFunder"
            description = "ASTAT v6.2.0 — Liquid Glass Optical VPN Client"
            windows {
                upgradeUuid = "8D6B4A31-9C2F-4E7A-A142-F921A0E4C102"
                iconFile.set(project.file("assets/app_icon.ico"))
                menuGroup = "ASTAT"
                shortcut = true
            }
        }
    }
}

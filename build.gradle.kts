import org.jetbrains.compose.desktop.application.dsl.TargetFormat
import org.jetbrains.kotlin.gradle.dsl.JvmTarget
import java.io.File
import java.security.MessageDigest

plugins {
    kotlin("jvm") version "2.5.0"
    id("org.jetbrains.kotlin.plugin.compose") version "2.5.0"
    id("org.jetbrains.kotlin.plugin.serialization") version "2.5.0"
    id("org.jetbrains.compose") version "1.13.0"
}

group = "app.astat.liquid"
version = "7.0.0"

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
    implementation("com.google.zxing:core:3.5.3")
    testImplementation(kotlin("test"))
}

tasks.test {
    useJUnitPlatform()
}

fun sha256Hex(file: File): String {
    val md = MessageDigest.getInstance("SHA-256")
    file.inputStream().use { input ->
        val buf = ByteArray(64 * 1024)
        while (true) {
            val n = input.read(buf)
            if (n < 0) break
            md.update(buf, 0, n)
        }
    }
    return md.digest().joinToString("") { "%02x".format(it) }
}

val excludedZapretRelativePaths = setOf(
    "service.bat",
    "utils/check_updates.enabled",
    "utils/test zapret.ps1",
)

val generateAssetSha256 = tasks.register("generateAssetSha256") {
    group = "security"
    description = "Regenerates src/main/resources/integrity/asset-sha256.txt for bundled native/script assets."
    val coreDir = project.file("core")
    val zapretDir = project.file("zapret")
    val manifestFile = project.file("src/main/resources/integrity/asset-sha256.txt")
    inputs.dir(coreDir)
    inputs.dir(zapretDir)
    outputs.file(manifestFile)
    doLast {
        val entries = sortedSetOf<String>()
        listOf(
            "core/astat_ks.dll",
            "core/astat_service.exe",
            "core/astat_win.dll",
            "core/citrus.exe",
            "core/vkturn-client.exe",
            "core/wininet-refresh.exe",
            "core/wintun.dll",
            "zapret/bin/winws2.exe",
            "zapret/bin/WinDivert.dll",
            "zapret/bin/WinDivert64.sys",
            "zapret/bin/cygwin1.dll",
        ).forEach { rel ->
            val f = project.file(rel)
            if (!f.isFile) throw GradleException("Missing required bundled asset: $rel")
            entries.add(rel)
        }
        File(zapretDir, "bin").listFiles()
            ?.filter { it.isFile && it.extension.equals("bin", ignoreCase = true) }
            ?.forEach { entries.add("zapret/bin/${it.name}") }
        File(zapretDir, "lists").listFiles()
            ?.filter { it.isFile }
            ?.forEach { entries.add("zapret/lists/${it.name}") }
        zapretDir.listFiles()
            ?.filter { it.isFile && it.extension.equals("bat", ignoreCase = true) && !it.name.equals("service.bat", ignoreCase = true) }
            ?.forEach { entries.add("zapret/${it.name}") }
        File(zapretDir, "lua").listFiles()
            ?.filter { it.isFile && it.extension.equals("lua", ignoreCase = true) }
            ?.forEach { entries.add("zapret/lua/${it.name}") }

        manifestFile.parentFile.mkdirs()
        val content = entries.joinToString("\n", postfix = "\n") { rel ->
            "${sha256Hex(project.file(rel))}  $rel"
        }
        manifestFile.writeText(content, Charsets.UTF_8)
        logger.lifecycle("Generated ${manifestFile.relativeTo(projectDir)} (${entries.size} entries)")
    }
}

val stageBundledAssets = tasks.register("stageBundledAssets") {
    group = "compose desktop"
    description = "Stages core/ and clean zapret/ (stripping helper/update scripts) into distributable and verifies asset SHA-256."
    val coreDir = project.file("core")
    val zapretDir = project.file("zapret")
    val manifestFile = project.file("src/main/resources/integrity/asset-sha256.txt")
    val appOutDir = layout.buildDirectory.dir("compose/binaries/main/app/ASTAT")
    inputs.file(manifestFile)
    doLast {
        val destRoot = appOutDir.get().asFile
        if (!destRoot.isDirectory) {
            throw GradleException("Distributable directory not found: $destRoot (run createDistributable first)")
        }
        if (!File(coreDir, "citrus.exe").isFile) {
            throw GradleException("Missing core/citrus.exe in $coreDir")
        }
        if (!File(coreDir, "astat_service.exe").isFile) {
            throw GradleException("Missing core/astat_service.exe in $coreDir")
        }
        if (!File(zapretDir, "bin/winws2.exe").isFile) {
            throw GradleException("Missing zapret/bin/winws2.exe in $zapretDir")
        }
        if (!manifestFile.isFile) {
            throw GradleException("Missing integrity manifest: $manifestFile")
        }

        val destCore = File(destRoot, "core")
        val destZapret = File(destRoot, "zapret")
        project.delete(destCore, destZapret)

        project.copy {
            from(coreDir)
            into(destCore)
        }
        project.copy {
            from(zapretDir) {
                excludedZapretRelativePaths.forEach { exclude(it) }
            }
            into(destZapret)
        }
        excludedZapretRelativePaths.forEach { rel ->
            val forbidden = File(destZapret, rel)
            if (forbidden.exists()) {
                throw GradleException("Forbidden zapret helper script leaked into staging: $forbidden")
            }
        }

        val lines = manifestFile.readLines(Charsets.UTF_8)
            .map { it.trim() }
            .filter { it.isNotEmpty() && !it.startsWith("#") }
        if (lines.isEmpty()) {
            throw GradleException("Integrity manifest is empty: $manifestFile")
        }
        lines.forEach { line ->
            val parts = line.split(Regex("\\s{2,}"), limit = 2)
            if (parts.size != 2) throw GradleException("Malformed asset-sha256.txt line: $line")
            val expected = parts[0].lowercase()
            val rel = parts[1].replace('\\', '/')
            val staged = File(destRoot, rel)
            if (!staged.isFile) throw GradleException("Staged asset missing for manifest entry: $rel")
            val actual = sha256Hex(staged)
            if (actual != expected) {
                throw GradleException("SHA-256 mismatch for staged asset $rel: expected=$expected actual=$actual")
            }
        }
        logger.lifecycle("Staged core/ + clean zapret/ into $destRoot and verified ${lines.size} SHA-256 entries")
    }
}

tasks.matching { it.name == "processResources" }.configureEach {
    mustRunAfter(generateAssetSha256)
}

tasks.matching { it.name == "createDistributable" }.configureEach {
    finalizedBy(stageBundledAssets)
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
            packageVersion = "7.0.0"
            vendor = "TheFunder"
            description = "ASTAT v7.0.0 Prism — Liquid Glass Optical VPN Client"
            windows {
                upgradeUuid = "8D6B4A31-9C2F-4E7A-A142-F921A0E4C102"
                iconFile.set(project.file("assets/app_icon.ico"))
                menuGroup = "ASTAT"
                shortcut = true
            }
        }
    }
}

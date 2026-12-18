import java.io.File
import java.net.URI
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.MessageDigest
import java.util.concurrent.TimeUnit
import javax.inject.Inject

group = "io.github.zeconnect.wallet"
version = "1.0-SNAPSHOT"

buildscript {
    val kotlinVersion = "2.2.20"
    repositories {
        google()
        mavenCentral()
    }

    dependencies {
        classpath("com.android.tools.build:gradle:8.11.1")
        classpath("org.jetbrains.kotlin:kotlin-gradle-plugin:$kotlinVersion")
    }
}

allprojects {
    repositories {
        google()
        mavenCentral()
    }
}

plugins {
    id("com.android.library")
    id("kotlin-android")
}

android {
    namespace = "io.github.zeconnect.wallet"

    compileSdk = 36

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = JavaVersion.VERSION_17.toString()
    }

    sourceSets {
        getByName("main") {
            java.srcDirs("src/main/kotlin")
        }
        getByName("test") {
            java.srcDirs("src/test/kotlin")
        }
    }

    defaultConfig {
        minSdk = 24
    }

    testOptions {
        unitTests {
            isIncludeAndroidResources = true
            all {
                it.useJUnitPlatform()

                it.outputs.upToDateWhen { false }

                it.testLogging {
                    events("passed", "skipped", "failed", "standardOut", "standardError")
                    showStandardStreams = true
                }
            }
        }
    }
}

dependencies {
    testImplementation("org.jetbrains.kotlin:kotlin-test")
}

/**
 * libzeconnect_ffi.so for every ABI, onto this plugin's jniLibs, so that an
 * app gets the library by depending on the package.
 *
 * By default: zeconnect-native-android-<version>.tar.gz of the GitHub
 * release `zeconnect_wallet-v<version>` (<version> is pubspec.yaml's),
 * accepted only when its SHA-256 is the one ../native/SHA256SUMS pins, and
 * kept in <Gradle user home>/caches/zeconnect-native/<sha256>/.
 * ZECONNECT_NATIVE_BASE_URL fetches the same pinned archive from another
 * location. ZECONNECT_NATIVE_DIR takes the libraries from
 * <dir>/jniLibs/<abi>/libzeconnect_ffi.so instead (no download, no hash), as
 * `ffi/tools/build-native.sh release` stages them. Both are read as a Gradle
 * property, else from the environment.
 */
abstract class ZeconnectNativeLibs : DefaultTask() {
    @get:Input abstract val archiveName: Property<String>
    @get:Input abstract val url: Property<String>
    /** ../native/SHA256SUMS, empty when the file is missing. */
    @get:Input abstract val pins: Property<String>
    @get:Internal abstract val pinsPath: Property<String>
    @get:Input @get:Optional abstract val localDir: Property<String>
    @get:InputFiles @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val localLibs: ConfigurableFileCollection
    @get:Internal abstract val cacheDir: DirectoryProperty
    @get:OutputDirectory abstract val outputDir: DirectoryProperty
    @get:Inject abstract val archives: ArchiveOperations
    @get:Inject abstract val files: FileSystemOperations

    private val abis = listOf("arm64-v8a", "armeabi-v7a", "x86_64", "x86")

    @TaskAction
    fun run() {
        val out = outputDir.get().asFile
        files.delete { delete(out) }
        val local = localDir.orNull
        if (local != null) {
            val libs = File(local, "jniLibs")
            val found = abis.filter { File(libs, "$it/libzeconnect_ffi.so").isFile }
            if (found.isEmpty()) {
                throw GradleException("ZECONNECT_NATIVE_DIR=$local holds no jniLibs/<abi>/libzeconnect_ffi.so")
            }
            files.copy {
                from(libs) { include(found.map { "$it/libzeconnect_ffi.so" }) }
                into(out)
            }
            logger.lifecycle("zeconnect_wallet: native libraries from $libs (${found.joinToString()})")
            return
        }
        val name = archiveName.get()
        val archive = fetch(name, pinned(name))
        files.copy {
            from(archives.tarTree(archives.gzip(archive))) {
                include(abis.map { "jniLibs/$it/libzeconnect_ffi.so" })
                eachFile { path = path.removePrefix("jniLibs/") }
                includeEmptyDirs = false
            }
            into(out)
        }
        val missing = abis.filter { !File(out, "$it/libzeconnect_ffi.so").isFile }
        if (missing.isNotEmpty()) throw GradleException("$name holds no library for $missing")
    }

    private fun pinned(name: String): String {
        val text = pins.get()
        if (text.isEmpty()) {
            throw GradleException("zeconnect_wallet: missing ${pinsPath.get()}, which pins the native libraries' SHA-256")
        }
        return text.lineSequence()
            .mapNotNull { Regex("""^([0-9a-f]{64}) [ *](\S+)$""").find(it.trim())?.groupValues }
            .firstOrNull { it[2] == name }?.get(1)
            ?: throw GradleException("zeconnect_wallet: no SHA-256 for $name in ${pinsPath.get()}")
    }

    private fun fetch(name: String, want: String): File {
        val cached = File(cacheDir.get().asFile, "$want/$name")
        if (cached.isFile && sha256(cached) == want) return cached
        cached.parentFile.mkdirs()
        val part = File.createTempFile(name, ".part", cached.parentFile)
        try {
            val from = url.get()
            try {
                val conn = URI(from).toURL().openConnection()
                conn.connectTimeout = 30_000
                conn.readTimeout = 300_000
                conn.getInputStream().use { input -> part.outputStream().use { input.copyTo(it) } }
            } catch (e: java.io.IOException) {
                // The JVM connects to the first address a host resolves to and no
                // other; curl tries each. The SHA-256 check below applies either way.
                val curl = curlFetch(from, part)
                if (curl != null) {
                    throw GradleException("zeconnect_wallet: cannot download $from: $e; curl: $curl", e)
                }
            }
            val got = sha256(part)
            if (got != want) {
                throw GradleException(
                    "zeconnect_wallet: SHA-256 mismatch for $name from $from: expected $want " +
                        "(${pinsPath.get()}), got $got; the archive is refused"
                )
            }
            Files.move(
                part.toPath(), cached.toPath(),
                StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE,
            )
        } finally {
            part.delete()
        }
        logger.lifecycle("zeconnect_wallet: $name verified, SHA-256 $want")
        return cached
    }

    /** Downloads [from] into [to] with curl; null on success, else the reason. */
    private fun curlFetch(from: String, to: File): String? = try {
        val p = ProcessBuilder(
            "curl", "-fsSL", "--connect-timeout", "30", "--max-time", "600",
            "-o", to.absolutePath, from,
        ).redirectErrorStream(true).start()
        val out = p.inputStream.bufferedReader().readText().trim()
        if (!p.waitFor(11, TimeUnit.MINUTES)) {
            p.destroyForcibly()
            "timed out"
        } else if (p.exitValue() != 0) {
            "exit ${p.exitValue()}${if (out.isEmpty()) "" else ": $out"}"
        } else {
            null
        }
    } catch (e: java.io.IOException) {
        "not run ($e)"
    }

    private fun sha256(f: File): String {
        val md = MessageDigest.getInstance("SHA-256")
        f.inputStream().use { input ->
            val buf = ByteArray(1 shl 16)
            while (true) {
                val n = input.read(buf)
                if (n < 0) break
                md.update(buf, 0, n)
            }
        }
        return md.digest().joinToString("") { "%02x".format(it) }
    }
}

val zeconnectSetting = { key: String ->
    providers.gradleProperty(key).orElse(providers.environmentVariable(key))
}
val zeconnectVersion = providers.fileContents(layout.projectDirectory.file("../pubspec.yaml")).asText.map {
    Regex("""(?m)^version:\s*([0-9A-Za-z.+-]+)""").find(it)?.groupValues?.get(1)
        ?: throw GradleException("zeconnect_wallet: no version in pubspec.yaml")
}
val zeconnectPins = layout.projectDirectory.file("../native/SHA256SUMS")
val zeconnectNativeLibs = tasks.register<ZeconnectNativeLibs>("zeconnectNativeLibs") {
    archiveName.set(zeconnectVersion.map { "zeconnect-native-android-$it.tar.gz" })
    url.set(
        zeconnectSetting("ZECONNECT_NATIVE_BASE_URL")
            .orElse(zeconnectVersion.map { "https://github.com/zeconnect/zeconnect/releases/download/zeconnect_wallet-v$it" })
            .zip(archiveName) { base, name -> "${base.trimEnd('/')}/$name" }
    )
    pins.set(providers.fileContents(zeconnectPins).asText.orElse(""))
    pinsPath.set(zeconnectPins.asFile.canonicalPath)
    localDir.set(zeconnectSetting("ZECONNECT_NATIVE_DIR"))
    localLibs.from(localDir.map { listOf(File(it, "jniLibs")) }.orElse(emptyList()))
    cacheDir.set(File(gradle.gradleUserHomeDir, "caches/zeconnect-native"))
}

androidComponents {
    onVariants { variant ->
        variant.sources.jniLibs?.addGeneratedSourceDirectory(zeconnectNativeLibs, ZeconnectNativeLibs::outputDir)
    }
}

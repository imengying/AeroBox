import com.android.build.api.variant.HostTestBuilder

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.plugin.compose")
    id("com.google.devtools.ksp")
}

val rustPlatformTests = listOf(
    Triple("testRustVpnLifecycle", "lifecycle", "VPN startup, cancellation and network refresh"),
    Triple("testRustPlatformDns", "platform-dns", "Platform DNS completion and cancellation"),
    Triple("testRustConnectionOwner", "connection-owner", "Original TUN connection ownership"),
    Triple("testRustProbePlatforms", "probe-platforms", "Standalone probe sharing and network handover"),
)
rustPlatformTests.forEach { (name, script, summary) ->
    tasks.register<Exec>(name) {
        group = "verification"
        description = "$summary with Android/JNI test boundaries"
        workingDir(rootProject.projectDir)
        environment("AEROBOX_KOTLIN_LIB", gradle.gradleHomeDir!!.resolve("lib").absolutePath)
        environment("JAVA_HOME", System.getProperty("java.home"))
        commandLine("bash", "rust/scripts/test-kotlin-$script.sh")
    }
}
tasks.register("testRustPlatform") {
    group = "verification"
    description = "Run the Kotlin platform boundary regressions"
    dependsOn(rustPlatformTests.map { it.first })
}

val rustAbis = providers.gradleProperty("AEROBOX_ABIS").orElse("arm64-v8a")
    .get().split(',').map(String::trim).distinct()
require(rustAbis == listOf("arm64-v8a")) {
    "AeroBox Android supports only arm64-v8a"
}
val rustProfile = providers.gradleProperty("AEROBOX_RUST_PROFILE").orElse("release")
val prebuiltJni = providers.gradleProperty("AEROBOX_PREBUILT_JNI_DIR")
require(rustProfile.get() in setOf("release", "dev")) { "AEROBOX_RUST_PROFILE must be release or dev" }
val rustJniDirectory = layout.buildDirectory.dir("generated/rust/jniLibs")
abstract class RustNativeBuild : Exec() {
    @get:OutputDirectory
    abstract val jniDirectory: DirectoryProperty
}

val buildRustNative = tasks.register<RustNativeBuild>("buildRustNative") {
    group = "build"
    description = "Build the in-repository Rust JNI library for Android arm64-v8a"
    workingDir(rootProject.file("rust"))
    inputs.files(
        rootProject.file("../Cargo.toml"),
        rootProject.file("../Cargo.lock"),
        rootProject.file("../rust-toolchain.toml"),
    )
    inputs.files(rootProject.fileTree("rust") {
        exclude("**/target/**", "**/.git/**", "**/build/**", "**/*.md")
        // Host tests and fixtures do not participate in the Android library.
        exclude("tests/**", "android/tests/**", "scripts/test-*.sh")
        exclude("crates/*/tests/**", "crates/*/validation/**")
    })
    inputs.files(rootProject.fileTree("../crates") {
        exclude(
            "**/target/**",
            "**/.git/**",
            "**/build/**",
            "**/*.md",
            "*/tests/**",
            "*/validation/**",
            "shoes/benches/**",
            "shoes/examples/**",
            "shoes/scripts/**",
        )
    })
    inputs.property("abis", rustAbis)
    inputs.property("profile", rustProfile)
    jniDirectory.set(rustJniDirectory)
    doFirst { jniDirectory.get().asFile.deleteRecursively() }
    environment("AEROBOX_JNI_DIR", rustJniDirectory.get().asFile.absolutePath)
    environment("AEROBOX_BUILD_PROFILE", rustProfile.get())
    environment("ANDROID_API_LEVEL", "31")
    if (prebuiltJni.isPresent) {
        val source = rootProject.file(prebuiltJni.get())
        inputs.dir(source)
        commandLine("bash", "android/import.sh", source.absolutePath, *rustAbis.toTypedArray())
    } else {
        commandLine("bash", "android/build.sh", *rustAbis.toTypedArray())
    }
}

android {
    namespace = "com.aerobox"
    compileSdk = 37
    compileSdkMinor = 2
    ndkVersion = "30.0.16248370"

    val ciVersionName = (project.findProperty("AEROBOX_VERSION_NAME") as? String)?.trim()
    val ciVersionCode = (project.findProperty("AEROBOX_VERSION_CODE") as? String)
        ?.toIntOrNull()
    defaultConfig {
        applicationId = "com.aerobox"
        minSdk = 31
        targetSdk = 37
        versionCode = ciVersionCode ?: 100
        versionName = ciVersionName ?: "0.1.0"

    }

    androidResources {
        // App strings use Simplified Chinese defaults; retain only Chinese
        // translations from dependencies as well.
        localeFilters += "zh-rCN"
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
        debug {
            isMinifyEnabled = false
        }
        create("beta") {
            initWith(getByName("release"))
            matchingFallbacks += listOf("release")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_25
        targetCompatibility = JavaVersion.VERSION_25
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    lint {
        // The Android package targets arm64-v8a only. ChromeOS is out of scope.
        disable += "ChromeOsAbiSupport"
    }

    splits {
        abi {
            isEnable = true
            reset()
            include(*rustAbis.toTypedArray())
            isUniversalApk = false
        }
    }

    bundle {
        language {
            enableSplit = false
        }
    }

    packaging {
        jniLibs {
            useLegacyPackaging = true // compress .so inside APK to reduce sideload APK size
        }
        resources {
            excludes += "/META-INF/{AL2.0,LGPL2.1}"
            excludes += "DebugProbesKt.bin"
            excludes += "kotlin-tooling-metadata.json"
            // Multi-release jar duplicates and JVM-only metadata that Android
            // never reads at runtime. Cheap, lossless trim.
            excludes += "/META-INF/versions/9/**"
            excludes += "/META-INF/*.kotlin_module"
            excludes += "/META-INF/INDEX.LIST"
            excludes += "/META-INF/io.netty.versions.properties"
            excludes += "/META-INF/native-image/**"
        }
    }
}

androidComponents {
    onVariants(selector().all()) { variant ->
        variant.sources.jniLibs?.addGeneratedSourceDirectory(buildRustNative, RustNativeBuild::jniDirectory)
    }
    beforeVariants(selector().all()) { variantBuilder ->
        variantBuilder.enableAndroidTest = false
        variantBuilder.hostTests[HostTestBuilder.UNIT_TEST_TYPE]?.enable = variantBuilder.buildType == "debug"
    }
}

// Core includes the KTX APIs; Navigation still requests an older jar with duplicate classes.
configurations.configureEach {
    exclude(group = "androidx.core", module = "core-ktx")
}

val buildHostRustNative = tasks.register<Exec>("buildHostRustNative") {
    group = "build"
    description = "Build the host Rust JNI library for JVM unit tests"
    workingDir(rootProject.file("rust"))
    inputs.files(
        rootProject.file("../Cargo.toml"),
        rootProject.file("../Cargo.lock"),
        rootProject.file("../rust-toolchain.toml"),
    )
    inputs.files(rootProject.fileTree("rust/crates/aerobox-android") {
        exclude("**/target/**", "**/tests/**", "**/validation/**")
    })
    inputs.files(rootProject.fileTree("../crates") {
        exclude(
            "**/target/**",
            "**/.git/**",
            "**/build/**",
            "**/*.md",
            "*/tests/**",
            "*/validation/**",
            "shoes/benches/**",
            "shoes/examples/**",
            "shoes/scripts/**",
        )
    })
    outputs.file(rootProject.file("../target/debug/libaerobox.so"))
    environment("CARGO_TARGET_DIR", rootProject.file("../target").absolutePath)
    commandLine(
        "cargo",
        "build",
        "--locked",
        "--manifest-path",
        "crates/aerobox-android/Cargo.toml",
        "--lib",
    )
}

tasks.withType<Test>().configureEach {
    systemProperty("aerobox.schemaDirectory", layout.projectDirectory.dir("schemas").asFile.absolutePath)
    systemProperty("aerobox.rustFixtures", rootProject.file("../crates/aerobox-crypto/tests/fixtures").absolutePath)
    systemProperty("aerobox.ruleSetFixtures", rootProject.file("../crates/shoes/tests/fixtures/rule_sets").absolutePath)
    providers.environmentVariable("AEROBOX_CONFIG_CHECKER").orNull?.let { checker ->
        inputs.file(checker)
        systemProperty("aerobox.nativeConfigChecker", checker)
    }
    val hostJniDir = providers.environmentVariable("AEROBOX_HOST_JNI_DIR").orNull
    if (hostJniDir != null) {
        inputs.file(file("$hostJniDir/libaerobox.so"))
        systemProperty("java.library.path", hostJniDir)
    } else {
        dependsOn(buildHostRustNative)
        systemProperty("java.library.path", rootProject.file("../target/debug").absolutePath)
    }
    maxHeapSize = "512m"
    maxParallelForks = 1
    jvmArgs("-XX:ActiveProcessorCount=3", "--enable-native-access=ALL-UNNAMED")
}

ksp {
    arg("room.schemaLocation", "$projectDir/schemas")
}

dependencies {
    testImplementation("junit:junit:4.13.2")
    testImplementation("org.jetbrains.kotlinx:kotlinx-coroutines-test:1.11.0")
    testImplementation("org.json:json:20260814")

    implementation("androidx.core:core:1.19.1")
    implementation("androidx.lifecycle:lifecycle-runtime:2.11.1")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.11.1")
    implementation("androidx.activity:activity-compose:1.13.0")

    implementation(platform("androidx.compose:compose-bom:2026.12.00"))
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-core")
    // material-icons-extended remains removed to avoid pulling the full icon set

    implementation("androidx.navigation:navigation-compose:2.10.2")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.11.1")
    implementation("androidx.work:work-runtime:2.12.0")

    implementation("androidx.room:room-runtime:2.8.5")
    ksp("androidx.room:room-compiler:2.8.5")

    implementation("androidx.datastore:datastore-preferences:1.3.0")

    implementation("com.squareup.okhttp3:okhttp:5.5.1")

    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.11.0")
    implementation("org.tukaani:xz:1.12")
    implementation("com.journeyapps:zxing-android-embedded:4.3.0")

    implementation("com.google.accompanist:accompanist-drawablepainter:0.37.3")
}

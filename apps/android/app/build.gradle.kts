plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

android {
    namespace = "com.keyhaven.android"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.keyhaven.android"
        minSdk = 34
        targetSdk = 35
        versionCode = 1
        versionName = "0.1.0"
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    buildFeatures {
        compose = true
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }
}

val buildRustFfi = tasks.register<Exec>("buildRustFfi") {
    onlyIf { !project.hasProperty("skipRustFfi") }
    val repoRoot = rootProject.projectDir.parentFile.parentFile
    val jniOutDir = file("src/main/jniLibs")
    val defaultNdk = System.getenv("ANDROID_NDK_HOME")?.takeIf { it.isNotBlank() }
        ?: System.getenv("ANDROID_HOME")?.takeIf { it.isNotBlank() }?.let { "$it/ndk/27.2.12479018" }
        ?: System.getenv("LOCALAPPDATA")?.takeIf { it.isNotBlank() }?.let { "$it/Android/Sdk/ndk/27.2.12479018" }
        ?: ""
    workingDir = repoRoot
    if (defaultNdk.isNotBlank()) {
        environment("ANDROID_NDK_HOME", defaultNdk)
    }
    inputs.files(
        fileTree(File(repoRoot, "crates/kh-ffi/src")),
        fileTree(File(repoRoot, "crates/kh-core/src")),
        File(repoRoot, "Cargo.lock"),
    )
    outputs.dir(jniOutDir)
    commandLine(
        "cargo",
        "ndk",
        "-t",
        "arm64-v8a",
        "-t",
        "x86_64",
        "-o",
        jniOutDir.absolutePath,
        "build",
        "--release",
        "--locked",
        "-p",
        "kh_ffi",
    )
}

tasks.named("preBuild").configure {
    dependsOn(buildRustFfi)
}

dependencies {
    val composeBom = platform("androidx.compose:compose-bom:2025.04.01")
    implementation(composeBom)
    implementation("androidx.activity:activity-compose:1.10.1")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-tooling-preview")
    implementation("androidx.biometric:biometric:1.1.0")
    implementation("androidx.credentials:credentials:1.5.0")
    implementation("androidx.window:window:1.4.0")
    implementation("net.java.dev.jna:jna:5.16.0@aar")

    testImplementation("junit:junit:4.13.2")
    androidTestImplementation("androidx.test.ext:junit:1.2.1")
    androidTestImplementation("androidx.test:core-ktx:1.6.1")
    androidTestImplementation("androidx.test:runner:1.6.2")
}

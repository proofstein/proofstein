import org.gradle.api.artifacts.transform.InputArtifact
import org.gradle.api.artifacts.transform.TransformAction
import org.gradle.api.artifacts.transform.TransformOutputs
import org.gradle.api.artifacts.transform.TransformParameters
import org.gradle.api.file.FileSystemLocation
import org.gradle.api.provider.Provider
import org.jetbrains.kotlin.gradle.dsl.JvmTarget
import java.util.zip.ZipFile

plugins {
    kotlin("jvm") version "2.5.0"
    application
}

group = "io.proofstein"
version = "1.8.2"

repositories {
    mavenCentral()
    google()
}

/** Unpacks the classes of an Android library, which the compiler cannot read from the AAR. */
abstract class AarClasses : TransformAction<TransformParameters.None> {
    @get:InputArtifact
    abstract val aar: Provider<FileSystemLocation>

    override fun transform(outputs: TransformOutputs) {
        val input = aar.get().asFile
        val output = outputs.file("${input.nameWithoutExtension}-classes.jar")
        ZipFile(input).use { zip ->
            zip.getInputStream(zip.getEntry("classes.jar")).use { classes ->
                output.outputStream().use { classes.copyTo(it) }
            }
        }
    }
}

val artifactType = Attribute.of("artifactType", String::class.java)

val androidLibraries: Configuration by configurations.creating {
    isCanBeConsumed = false
    isTransitive = false
}

dependencies {
    registerTransform(AarClasses::class) {
        from.attribute(artifactType, "aar")
        to.attribute(artifactType, "aar-classes")
    }

    implementation("org.bouncycastle:bcprov-jdk18on:1.87")

    // The Android framework and AndroidX are on the phone, not in this build.
    compileOnly("org.robolectric:android-all:17-robolectric-16653203")
    androidLibraries("androidx.security:security-crypto:1.1.0@aar")
    compileOnly(androidLibraries.incoming.artifactView { attributes.attribute(artifactType, "aar-classes") }.files)

    // Kept for phones older than Android 10, whose TLS stack is too old for the
    // dispatch office. The installer for those phones is on another branch.
    runtimeOnly("org.conscrypt:conscrypt-android:2.5.3@aar") //@PS kt-dep-conscrypt|conscrypt-android|5|algorithm|declared crypto dependency (provides a TLS stack and JCA ciphers); never called by the app
}

dependencyLocking {
    lockAllConfigurations()
}

java {
    sourceCompatibility = JavaVersion.VERSION_21
    targetCompatibility = JavaVersion.VERSION_21
}

kotlin {
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_21)
        allWarningsAsErrors.set(true)
    }
}

application {
    mainClass.set("io.proofstein.fieldpass.AppKt")
}

import java.io.FileInputStream
import java.util.Properties

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

val signingProps = Properties()
val signingFilePath = (project.findProperty("kexeSigningFile") as String?)
    ?: System.getenv("KEXE_SIGNING_FILE")
    ?: "C:/Android/kexe-signing.properties"
val signingFile = file(signingFilePath)
val hasReleaseSigning = signingFile.exists()
if (hasReleaseSigning) {
    FileInputStream(signingFile).use { signingProps.load(it) }
}

android {
    namespace = "io.kolorite.kexe"
    compileSdk = 35

    defaultConfig {
        applicationId = "io.kolorite.kexe"
        minSdk = 24
        targetSdk = 35
        versionCode = 2
        versionName = "1.3.0"

        ndk {
            abiFilters += listOf("arm64-v8a")
        }
    }

    if (hasReleaseSigning) {
        signingConfigs {
            create("release") {
                storeFile = file(signingProps.getProperty("storeFile"))
                storePassword = signingProps.getProperty("storePassword")
                keyAlias = signingProps.getProperty("keyAlias")
                keyPassword = signingProps.getProperty("keyPassword")
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            if (hasReleaseSigning) {
                signingConfig = signingConfigs.getByName("release")
            }
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
    }
}

dependencies {
    implementation(files("libs/kexecore.aar"))
}
pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}
dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
    }
}
rootProject.name = "Sentinel"
include(":app")
include(":sentinel-sdk")
// Sample banking app for institutions (change order 13): the SDK's ask-before-sending-money check.
include(":sample-bank")

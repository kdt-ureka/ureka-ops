pluginManagement {
    repositories {
        // Plugin Portal의 전이 의존성 조회가 실패해도 공식 Maven Central에서 같은 고정 버전을 찾는다.
        mavenCentral()
        gradlePluginPortal()
    }
}

rootProject.name = "ureka-ops"

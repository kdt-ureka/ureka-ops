plugins {
    kotlin("jvm") version "1.9.25"
    kotlin("plugin.spring") version "1.9.25"
    id("org.springframework.boot") version "3.5.16"
    id("io.spring.dependency-management") version "1.1.7"
}
group = "com.ureka"
version = "0.0.1-SNAPSHOT"
java { toolchain { languageVersion = JavaLanguageVersion.of(21) } }
repositories { mavenCentral() }
// 이미지 스캔(C6)에서 나온 CRITICAL 취약점 조치. Spring Boot 3.5.16이 정한 버전보다 올린다.
// Boot를 올려 같은 버전 이상이 되면 이 두 줄을 지운다. auth·content·ops 세 저장소가 같은 값을 쓴다.
extra["tomcat.version"] = "10.1.61" // 10.1.55 → CVE-2026-55276·65182·65637·65905·68525·53404
extra["netty.version"] = "4.1.139.Final" // 4.1.135.Final → CVE-2026-75595·59901
dependencies {
    implementation("org.springframework.boot:spring-boot-starter-web")
    implementation("org.springframework.boot:spring-boot-starter-actuator")
    implementation("org.springframework.boot:spring-boot-starter-jdbc")
    implementation("com.fasterxml.jackson.module:jackson-module-kotlin")
    implementation("org.jetbrains.kotlin:kotlin-reflect")
    implementation("org.flywaydb:flyway-core")
    implementation("org.flywaydb:flyway-database-postgresql")
    implementation("com.nimbusds:nimbus-jose-jwt:10.5")
    runtimeOnly("org.postgresql:postgresql")
    testImplementation("org.springframework.boot:spring-boot-starter-test")
    testImplementation("org.jetbrains.kotlin:kotlin-test-junit5")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}
kotlin { compilerOptions { freeCompilerArgs.addAll("-Xjsr305=strict") } }
tasks.withType<Test> {
    useJUnitPlatform()
    testLogging { events("failed"); exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL; showStackTraces = false }
}
tasks.bootJar { archiveFileName.set("app.jar") }
tasks.jar { enabled = false }


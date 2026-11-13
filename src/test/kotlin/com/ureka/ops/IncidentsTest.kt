package com.ureka.ops

import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.crypto.RSASSASigner
import com.nimbusds.jwt.JWTClaimsSet
import com.nimbusds.jwt.SignedJWT
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.Assertions.assertEquals
import org.springframework.beans.factory.annotation.Autowired
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc
import org.springframework.boot.test.context.SpringBootTest
import org.springframework.dao.DataAccessResourceFailureException
import org.springframework.jdbc.core.JdbcTemplate
import org.springframework.test.context.ActiveProfiles
import org.springframework.test.context.DynamicPropertyRegistry
import org.springframework.test.context.DynamicPropertySource
import org.springframework.test.web.servlet.MockMvc
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get
import org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath
import org.springframework.test.web.servlet.result.MockMvcResultMatchers.status
import java.security.KeyPairGenerator
import java.security.interfaces.RSAPrivateKey
import java.time.Instant
import java.util.Base64
import java.util.Date
import java.util.UUID
import org.springframework.mock.web.MockHttpServletRequest

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class IncidentsTest {
    @Autowired lateinit var mvc: MockMvc
    @Autowired lateinit var jdbc: JdbcTemplate

    companion object {
        private val keys = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()

        @JvmStatic
        @DynamicPropertySource
        fun key(registry: DynamicPropertyRegistry) {
            val pem = "-----BEGIN PUBLIC KEY-----\n" + Base64.getMimeEncoder(64, byteArrayOf('\n'.code.toByte()))
                .encodeToString(keys.public.encoded) + "\n-----END PUBLIC KEY-----"
            registry.add("ureka.security.jwt-public-key") { pem }
        }

        private fun token(
            roles: List<String>?,
            type: String = "access",
            expiresAt: Instant = Instant.now().plusSeconds(300),
            includeActorId: Boolean = true,
            includeIssuedAt: Boolean = true,
            includeFid: Boolean = true,
            malformedRoles: Boolean = false,
        ): String {
            val actorId = UUID.randomUUID().toString()
            val claims = JWTClaimsSet.Builder().issuer("ureka-auth")
                .subject(if (type == "guest") actorId else UUID.randomUUID().toString())
                .expirationTime(Date.from(expiresAt)).claim("typ", type)
            if (includeActorId) claims.claim("actor_id", actorId)
            if (includeIssuedAt) claims.issueTime(Date.from(Instant.now()))
            if (includeFid && type == "access") claims.claim("fid", UUID.randomUUID().toString())
            if (malformedRoles) claims.claim("roles", "ADMIN")
            else if (roles != null) claims.claim("roles", roles)
            return SignedJWT(JWSHeader(JWSAlgorithm.RS256), claims.build()).apply {
                sign(RSASSASigner(keys.private as RSAPrivateKey))
            }.serialize()
        }
    }

    @AfterEach
    fun clean() {
        jdbc.update("DELETE FROM ops.incident_timeline")
        jdbc.update("DELETE FROM ops.alerts")
        jdbc.update("DELETE FROM ops.idempotency_keys")
        jdbc.update("DELETE FROM ops.incident_features")
        jdbc.update("DELETE FROM ops.incidents")
    }

    private fun admin() = token(listOf("ADMIN"))

    @Test
    fun `public notice is readable without login or admin role even with an invalid token`() {
        for (authorization in listOf(null, "Bearer ${token(listOf("USER"))}", "Bearer invalid")) {
            val request = get("/api/admin/v1/public-notice").header("X-Request-Id", "notice-check")
            if (authorization != null) request.header("Authorization", authorization)
            mvc.perform(request)
                .andExpect(status().isOk)
                .andExpect(jsonPath("$.data.notice").value(null))
                .andExpect(jsonPath("$.meta.requestId").value("notice-check"))
        }
    }

    @Test
    fun `public notice returns only the latest active message and time with stable tie breaking`() {
        val time = Instant.parse("2026-11-13T01:00:00Z")
        for (number in 1..3) {
            val updated = if (number == 1) time.minusSeconds(1) else time
            jdbc.update(
                """INSERT INTO ops.incidents
                (incident_id,title,impact,notice_status,notice_message,created_at,updated_at)
                VALUES (?,'비공개 장애 제목','비공개 영향','ACTIVE',?,?,?)""",
                UUID(0, number.toLong()), "공개 안내 $number",
                java.sql.Timestamp.from(updated), java.sql.Timestamp.from(updated),
            )
        }
        val response = mvc.perform(get("/api/admin/v1/public-notice"))
            .andExpect(status().isOk)
            .andExpect(jsonPath("$.data.notice.message").value("공개 안내 3"))
            .andExpect(jsonPath("$.data.notice.updatedAt").value(time.toString()))
            .andReturn().response.contentAsString
        val notice = com.fasterxml.jackson.module.kotlin.jacksonObjectMapper().readTree(response).at("/data/notice")
        assertEquals(setOf("message", "updatedAt"), notice.fieldNames().asSequence().toSet())
    }

    @Test
    fun `unknown absent and ended notices are not published`() {
        for (noticeStatus in listOf("UNKNOWN", "NONE", "ENDED")) {
            jdbc.update(
                """INSERT INTO ops.incidents (incident_id,title,impact,notice_status,notice_message)
                VALUES (?,'비공개 제목','비공개 영향',?,'표시하지 않을 안내')""",
                UUID.randomUUID(), noticeStatus,
            )
        }
        mvc.perform(get("/api/admin/v1/public-notice"))
            .andExpect(status().isOk)
            .andExpect(jsonPath("$.data.notice").value(null))
    }

    @Test
    fun `public exception is limited to the exact GET path including when a context path is used`() {
        mvc.perform(get("/ops/api/admin/v1/public-notice").contextPath("/ops"))
            .andExpect(status().isOk)
        mvc.perform(org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post("/api/admin/v1/public-notice"))
            .andExpect(status().isMethodNotAllowed)
        // 등록되지 않은 POST는 MVC가 먼저 405로 거절한다. 인증 검사 자체도 GET만 예외인지 확인한다.
        val denied = org.springframework.mock.web.MockHttpServletResponse()
        val allowed = AdminAccess("", com.fasterxml.jackson.module.kotlin.jacksonObjectMapper())
            .preHandle(MockHttpServletRequest("POST", "/api/admin/v1/public-notice"), denied, Any())
        assertEquals(false, allowed)
        assertEquals(401, denied.status)
        mvc.perform(get("/api/admin/v1/public-notice/extra"))
            .andExpect(status().isUnauthorized)
        mvc.perform(get("/api/admin/v1/incidents"))
            .andExpect(status().isUnauthorized)
        mvc.perform(get("/api/admin/v1/incidents").header("Authorization", "Bearer ${token(listOf("USER"))}"))
            .andExpect(status().isForbidden)
    }

    private fun insert(id: UUID, status: String, created: Instant) {
        jdbc.update(
            "INSERT INTO ops.incidents(incident_id,title,status,impact,created_at,updated_at) VALUES(?,?,?,'영향',?,?)",
            id, "장애-$status", status, java.sql.Timestamp.from(created), java.sql.Timestamp.from(created),
        )
    }

    @Test
    fun `Flyway creates the incident write tables and an empty list is valid`() {
        mvc.perform(get("/api/admin/v1/incidents").header("Authorization", "Bearer ${admin()}"))
            .andExpect(status().isOk)
            .andExpect(jsonPath("$.data.items.length()").value(0))
            .andExpect(jsonPath("$.data.nextCursor").value(null))
            .andExpect(jsonPath("$.meta.requestId").exists())
        val tables = jdbc.queryForList("SELECT tablename FROM pg_tables WHERE schemaname='ops' AND tablename <> 'flyway_schema_history'", String::class.java)
        assertEquals(setOf("incidents", "incident_features", "incident_timeline", "alerts", "idempotency_keys"), tables.toSet())
    }

    @Test
    fun `filters status and paginates without repeating or skipping equal timestamps`() {
        val instant = Instant.parse("2026-11-09T00:00:00.123456Z")
        val ids = (1..3).map { UUID(0, it.toLong()) }
        ids.forEach { insert(it, "CHECKING", instant) }
        insert(UUID(0, 4), "RESPONDING", instant)
        val first = mvc.perform(get("/api/admin/v1/incidents?status=CHECKING&limit=2")
            .header("Authorization", "Bearer ${admin()}"))
            .andExpect(status().isOk)
            .andExpect(jsonPath("$.data.items.length()").value(2))
            .andExpect(jsonPath("$.data.items[0].incidentId").value(ids[2].toString()))
            .andReturn().response.contentAsString
        val cursor = com.fasterxml.jackson.module.kotlin.jacksonObjectMapper().readTree(first).at("/data/nextCursor").asText()
        mvc.perform(get("/api/admin/v1/incidents").param("status", "CHECKING").param("limit", "2")
            .param("cursor", cursor).header("Authorization", "Bearer ${admin()}"))
            .andExpect(status().isOk)
            .andExpect(jsonPath("$.data.items.length()").value(1))
            .andExpect(jsonPath("$.data.items[0].incidentId").value(ids[0].toString()))
            .andExpect(jsonPath("$.data.nextCursor").value(null))
    }

    @Test
    fun `invalid input and cursor have contract errors`() {
        mvc.perform(get("/api/admin/v1/incidents?limit=101").header("Authorization", "Bearer ${admin()}"))
            .andExpect(status().isBadRequest).andExpect(jsonPath("$.error.code").value("COMMON_INVALID_INPUT"))
        mvc.perform(get("/api/admin/v1/incidents?cursor=bad").header("Authorization", "Bearer ${admin()}"))
            .andExpect(status().isBadRequest).andExpect(jsonPath("$.error.code").value("COMMON_INVALID_CURSOR"))
    }

    @Test
    fun `only a valid member token with ADMIN role may read incidents`() {
        mvc.perform(get("/api/admin/v1/incidents"))
            .andExpect(status().isUnauthorized).andExpect(jsonPath("$.error.code").value("AUTH_UNAUTHORIZED"))
        mvc.perform(get("/api/admin/v1/incidents").header("Authorization", "Bearer ${token(null)}"))
            .andExpect(status().isForbidden).andExpect(jsonPath("$.error.code").value("AUTH_FORBIDDEN"))
        mvc.perform(get("/api/admin/v1/incidents").header("Authorization", "Bearer ${token(listOf("MEMBER"))}"))
            .andExpect(status().isForbidden)
        mvc.perform(get("/api/admin/v1/incidents").header("Authorization", "Bearer ${token(listOf("ADMIN"), "guest")}"))
            .andExpect(status().isForbidden).andExpect(jsonPath("$.error.code").value("AUTH_FORBIDDEN"))
        mvc.perform(get("/api/admin/v1/incidents").header("Authorization", "Bearer invalid"))
            .andExpect(status().isUnauthorized)
    }

    @Test
    fun `expired and incomplete tokens are rejected with contract codes`() {
        mvc.perform(get("/api/admin/v1/incidents").header("Authorization",
            "Bearer ${token(listOf("ADMIN"), expiresAt = Instant.now().minusSeconds(30))}"))
            .andExpect(status().isUnauthorized).andExpect(jsonPath("$.error.code").value("AUTH_TOKEN_EXPIRED"))
        for (invalid in listOf(
            token(listOf("ADMIN"), includeActorId = false),
            token(listOf("ADMIN"), includeIssuedAt = false),
            token(listOf("ADMIN"), includeFid = false),
        )) {
            mvc.perform(get("/api/admin/v1/incidents").header("Authorization", "Bearer $invalid"))
                .andExpect(status().isUnauthorized).andExpect(jsonPath("$.error.code").value("AUTH_UNAUTHORIZED"))
        }
        mvc.perform(get("/api/admin/v1/incidents").header("Authorization",
            "Bearer ${token(null, malformedRoles = true)}"))
            .andExpect(status().isForbidden).andExpect(jsonPath("$.error.code").value("AUTH_FORBIDDEN"))
    }

    @Test
    fun `pagination keeps created order when an incident is updated between pages`() {
        val firstId = UUID(0, 101)
        val secondId = UUID(0, 102)
        val thirdId = UUID(0, 103)
        val base = Instant.parse("2026-11-09T00:00:00Z")
        insert(firstId, "CHECKING", base)
        insert(secondId, "CHECKING", base.plusSeconds(1))
        insert(thirdId, "CHECKING", base.plusSeconds(2))
        val first = mvc.perform(get("/api/admin/v1/incidents?limit=1")
            .header("Authorization", "Bearer ${admin()}")).andExpect(status().isOk)
            .andExpect(jsonPath("$.data.items[0].incidentId").value(thirdId.toString()))
            .andReturn().response.contentAsString
        val cursor = com.fasterxml.jackson.module.kotlin.jacksonObjectMapper().readTree(first).at("/data/nextCursor").asText()
        jdbc.update("UPDATE ops.incidents SET title = '수정됨' WHERE incident_id = ?", firstId)
        mvc.perform(get("/api/admin/v1/incidents").param("limit", "2").param("cursor", cursor)
            .header("Authorization", "Bearer ${admin()}")).andExpect(status().isOk)
            .andExpect(jsonPath("$.data.items[0].incidentId").value(secondId.toString()))
            .andExpect(jsonPath("$.data.items[1].incidentId").value(firstId.toString()))
    }

    @Test
    fun `invalid public key is a service error instead of an authentication error`() {
        val response = org.springframework.mock.web.MockHttpServletResponse()
        AdminAccess("invalid public key", com.fasterxml.jackson.module.kotlin.jacksonObjectMapper())
            .preHandle(MockHttpServletRequest().apply {
                addHeader("Authorization", "Bearer ${admin()}")
            }, response, Any())
        assertEquals(503, response.status)
    }

    @Test
    fun `valid incoming request ID is retained for success and errors`() {
        mvc.perform(get("/api/admin/v1/incidents").header("Authorization", "Bearer ${admin()}")
            .header("X-Request-Id", "req_001"))
            .andExpect(status().isOk).andExpect(jsonPath("$.meta.requestId").value("req_001"))
        mvc.perform(get("/api/admin/v1/incidents").header("X-Request-Id", "req_002"))
            .andExpect(status().isUnauthorized).andExpect(jsonPath("$.meta.requestId").value("req_002"))
    }

    @Test
    fun `invalid or absent request IDs are generated safely`() {
        mvc.perform(get("/api/admin/v1/incidents").header("X-Request-Id", "bad\\r\\nInjected: value"))
            .andExpect(status().isUnauthorized)
            .andExpect(jsonPath("$.meta.requestId").value(org.hamcrest.Matchers.matchesPattern(
                "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
            )))
        mvc.perform(get("/api/admin/v1/incidents")).andExpect(status().isUnauthorized)
            .andExpect(jsonPath("$.meta.requestId").exists())
    }

    @Test
    fun `database errors are not returned as empty incident data`() {
        val response = ApiErrors().database(DataAccessResourceFailureException("database offline"), MockHttpServletRequest())
        assertEquals(503, response.statusCode.value())
        assertEquals("COMMON_SERVICE_UNAVAILABLE", response.body?.error?.code)
    }
}


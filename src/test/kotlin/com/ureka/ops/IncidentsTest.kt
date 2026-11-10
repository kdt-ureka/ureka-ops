package com.ureka.ops

import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.crypto.RSASSASigner
import com.nimbusds.jwt.JWTClaimsSet
import com.nimbusds.jwt.SignedJWT
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.Assertions.assertEquals
import org.mockito.BDDMockito.given
import org.springframework.beans.factory.annotation.Autowired
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc
import org.springframework.boot.test.context.SpringBootTest
import org.springframework.boot.test.mock.mockito.MockBean
import org.springframework.data.redis.core.StringRedisTemplate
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
    @MockBean lateinit var redis: StringRedisTemplate

    companion object {
        private val keys = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
        private val family = UUID.randomUUID()

        @JvmStatic
        @DynamicPropertySource
        fun key(registry: DynamicPropertyRegistry) {
            val pem = "-----BEGIN PUBLIC KEY-----\n" + Base64.getMimeEncoder(64, byteArrayOf('\n'.code.toByte()))
                .encodeToString(keys.public.encoded) + "\n-----END PUBLIC KEY-----"
            registry.add("ureka.security.jwt-public-key") { pem }
        }

        private fun token(roles: List<String>?, type: String = "access"): String {
            val claims = JWTClaimsSet.Builder().issuer("ureka-auth").subject(UUID.randomUUID().toString())
                .expirationTime(Date.from(Instant.now().plusSeconds(300)))
                .claim("typ", type).claim("fid", family.toString())
            if (roles != null) claims.claim("roles", roles)
            return SignedJWT(JWSHeader(JWSAlgorithm.RS256), claims.build()).apply {
                sign(RSASSASigner(keys.private as RSAPrivateKey))
            }.serialize()
        }
    }

    @AfterEach
    fun clean() {
        jdbc.update("DELETE FROM ops.incident_features")
        jdbc.update("DELETE FROM ops.incidents")
    }

    private fun admin() = token(listOf("ADMIN"))
    private fun active() { given(redis.hasKey("auth:family:$family")).willReturn(true) }
    private fun insert(id: UUID, status: String, updated: Instant) {
        jdbc.update(
            "INSERT INTO ops.incidents(incident_id,title,status,impact,created_at,updated_at) VALUES(?,?,?,'영향',?,?)",
            id, "장애-$status", status, java.sql.Timestamp.from(updated), java.sql.Timestamp.from(updated),
        )
    }

    @Test
    fun `Flyway creates only the two initial tables and an empty list is valid`() {
        active()
        mvc.perform(get("/api/admin/v1/incidents").header("Authorization", "Bearer ${admin()}"))
            .andExpect(status().isOk)
            .andExpect(jsonPath("$.data.items.length()").value(0))
            .andExpect(jsonPath("$.data.nextCursor").value(null))
            .andExpect(jsonPath("$.meta.requestId").exists())
        val tables = jdbc.queryForList("SELECT tablename FROM pg_tables WHERE schemaname='ops' AND tablename LIKE 'incident%'", String::class.java)
        assertEquals(setOf("incidents", "incident_features"), tables.toSet())
    }

    @Test
    fun `filters status and paginates without repeating or skipping equal timestamps`() {
        active()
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
        active()
        mvc.perform(get("/api/admin/v1/incidents?limit=101").header("Authorization", "Bearer ${admin()}"))
            .andExpect(status().isBadRequest).andExpect(jsonPath("$.error.code").value("COMMON_INVALID_INPUT"))
        mvc.perform(get("/api/admin/v1/incidents?cursor=bad").header("Authorization", "Bearer ${admin()}"))
            .andExpect(status().isBadRequest).andExpect(jsonPath("$.error.code").value("COMMON_INVALID_CURSOR"))
    }

    @Test
    fun `only a valid member token with ADMIN role may read incidents`() {
        active()
        mvc.perform(get("/api/admin/v1/incidents"))
            .andExpect(status().isUnauthorized).andExpect(jsonPath("$.error.code").value("AUTH_UNAUTHORIZED"))
        mvc.perform(get("/api/admin/v1/incidents").header("Authorization", "Bearer ${token(null)}"))
            .andExpect(status().isForbidden).andExpect(jsonPath("$.error.code").value("AUTH_FORBIDDEN"))
        mvc.perform(get("/api/admin/v1/incidents").header("Authorization", "Bearer ${token(listOf("MEMBER"))}"))
            .andExpect(status().isForbidden)
        mvc.perform(get("/api/admin/v1/incidents").header("Authorization", "Bearer ${token(listOf("ADMIN"), "guest")}"))
            .andExpect(status().isUnauthorized)
        mvc.perform(get("/api/admin/v1/incidents").header("Authorization", "Bearer invalid"))
            .andExpect(status().isUnauthorized)
    }

    @Test
    fun `valid incoming request ID is retained for success and errors`() {
        active()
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

package com.ureka.ops

import com.fasterxml.jackson.databind.JsonNode
import com.fasterxml.jackson.databind.ObjectMapper
import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.crypto.RSASSASigner
import com.nimbusds.jwt.JWTClaimsSet
import com.nimbusds.jwt.SignedJWT
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test
import org.springframework.beans.factory.annotation.Autowired
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc
import org.springframework.boot.test.context.SpringBootTest
import org.springframework.http.MediaType
import org.springframework.jdbc.core.JdbcTemplate
import org.springframework.test.context.ActiveProfiles
import org.springframework.test.context.DynamicPropertyRegistry
import org.springframework.test.context.DynamicPropertySource
import org.springframework.test.web.servlet.MockMvc
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*
import org.springframework.test.web.servlet.result.MockMvcResultMatchers.*
import java.security.KeyPairGenerator
import java.security.interfaces.RSAPrivateKey
import java.time.Instant
import java.util.Base64
import java.util.Date
import java.util.UUID
import java.util.concurrent.Callable
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class IncidentWritesTest {
    @Autowired lateinit var mvc: MockMvc
    @Autowired lateinit var jdbc: JdbcTemplate
    @Autowired lateinit var mapper: ObjectMapper
    @Autowired lateinit var service: IncidentWrites

    companion object {
        private val keys = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
        private val adminId = UUID.randomUUID()
        @JvmStatic @DynamicPropertySource
        fun key(registry: DynamicPropertyRegistry) {
            registry.add("ureka.security.jwt-public-key") { "-----BEGIN PUBLIC KEY-----\n" + Base64.getEncoder().encodeToString(keys.public.encoded) + "\n-----END PUBLIC KEY-----" }
        }
    }

    private fun token(roles: List<String> = listOf("ADMIN"), subject: UUID = adminId): String {
        val claims = JWTClaimsSet.Builder().issuer("ureka-auth").subject(subject.toString())
            .issueTime(Date.from(Instant.now())).expirationTime(Date.from(Instant.now().plusSeconds(300)))
            .claim("typ", "access").claim("actor_id", UUID.randomUUID().toString())
            .claim("fid", UUID.randomUUID().toString()).claim("roles", roles).build()
        return SignedJWT(JWSHeader(JWSAlgorithm.RS256), claims).apply { sign(RSASSASigner(keys.private as RSAPrivateKey)) }.serialize()
    }

    @AfterEach fun clean() {
        for (table in listOf("incident_timeline", "alerts", "idempotency_keys", "incident_features", "incidents")) jdbc.update("DELETE FROM ops.$table")
    }

    private fun body() = linkedMapOf<String, Any?>(
        "title" to "채팅 점검", "features" to listOf("CUSTOM_REC_CHAT"), "impact" to "답변이 지연됩니다",
        "occurredAt" to "2026-11-13T12:00:00+09:00", "expectedRecoveryAt" to null,
        "userNotice" to mapOf("message" to "채팅 기능을 점검하고 있습니다.", "active" to true),
    )

    private fun create(input: Any = body(), key: UUID = UUID.randomUUID(), admin: String = token()): JsonNode = mapper.readTree(
        mvc.perform(post("/api/admin/v1/incidents").header("Authorization", "Bearer $admin").header("Idempotency-Key", key)
            .contentType(MediaType.APPLICATION_JSON).content(mapper.writeValueAsString(input)))
            .andExpect(status().isCreated).andReturn().response.contentAsString,
    )["data"]["incident"]

    private fun edit(id: String, input: Any) = mvc.perform(patch("/api/admin/v1/incidents/$id")
        .header("Authorization", "Bearer ${token()}").contentType(MediaType.APPLICATION_JSON).content(mapper.writeValueAsString(input)))

    @Test fun `administrator creates edits and turns public notice off without changing the incident state`() {
        val incident = create()
        val id = incident["incidentId"].asText()
        assertEquals("CHECKING", incident["status"].asText())
        assertEquals("2026-11-13T03:00:00Z", incident["occurredAt"].asText())
        mvc.perform(get("/api/admin/v1/public-notice")).andExpect(status().isOk)
            .andExpect(jsonPath("$.data.notice.message").value("채팅 기능을 점검하고 있습니다."))
        edit(id, mapOf("userNotice" to mapOf("message" to "점검 중입니다", "active" to true)))
            .andExpect(status().isOk).andExpect(jsonPath("$.data.incident.status").value("CHECKING"))
        mvc.perform(get("/api/admin/v1/public-notice")).andExpect(jsonPath("$.data.notice.message").value("점검 중입니다"))
        edit(id, mapOf("userNotice" to mapOf("active" to false))).andExpect(status().isOk)
        mvc.perform(get("/api/admin/v1/public-notice")).andExpect(jsonPath("$.data.notice").value(null))
        mvc.perform(get("/api/admin/v1/incidents/$id").header("Authorization", "Bearer ${token()}"))
            .andExpect(status().isOk).andExpect(jsonPath("$.data.incident.userNotice.active").value(false))
            .andExpect(jsonPath("$.data.incident.features[0]").value("CUSTOM_REC_CHAT"))
        assertEquals(3, jdbc.queryForObject("SELECT count(*) FROM ops.incident_timeline", Int::class.java))
    }

    @Test fun `create detail and edit require a current administrator`() {
        for (method in listOf(post("/api/admin/v1/incidents"), get("/api/admin/v1/incidents/${UUID.randomUUID()}"), patch("/api/admin/v1/incidents/${UUID.randomUUID()}"))) {
            method.contentType(MediaType.APPLICATION_JSON).content(mapper.writeValueAsString(body())).header("Idempotency-Key", UUID.randomUUID())
            mvc.perform(method).andExpect(status().isUnauthorized)
            mvc.perform(method.header("Authorization", "Bearer ${token(listOf("USER"))}")).andExpect(status().isForbidden)
        }
        val key = UUID.randomUUID()
        create(key = key)
        mvc.perform(post("/api/admin/v1/incidents").header("Idempotency-Key", key).header("Authorization", "Bearer ${token(listOf("USER"))}")
            .contentType(MediaType.APPLICATION_JSON).content(mapper.writeValueAsString(body()))).andExpect(status().isForbidden)
    }

    @Test fun `same administrator and key replay the original result and changed body conflicts`() {
        val key = UUID.randomUUID()
        val original = create(key = key)
        edit(original["incidentId"].asText(), mapOf("title" to "수정 후")).andExpect(status().isOk)
        assertEquals(original, create(key = key))
        val changed = body().apply { this["title"] = "다른 장애" }
        mvc.perform(post("/api/admin/v1/incidents").header("Authorization", "Bearer ${token()}").header("Idempotency-Key", key)
            .contentType(MediaType.APPLICATION_JSON).content(mapper.writeValueAsString(changed)))
            .andExpect(status().isConflict).andExpect(jsonPath("$.error.code").value("COMMON_IDEMPOTENCY_CONFLICT"))
        assertEquals(1, jdbc.queryForObject("SELECT count(*) FROM ops.incidents", Int::class.java))
        assertEquals(2, jdbc.queryForObject("SELECT count(*) FROM ops.incident_timeline", Int::class.java))
        create(key = key, admin = token(subject = UUID.randomUUID()))
        assertEquals(2, jdbc.queryForObject("SELECT count(*) FROM ops.incidents", Int::class.java))
    }

    @Test fun `concurrent retries create one incident one timeline and one idempotency receipt`() {
        val input = IncidentInputs.parse(mapper.valueToTree(body()), true)
        val key = UUID.randomUUID()
        val start = CountDownLatch(1)
        val pool = Executors.newFixedThreadPool(4)
        try {
            val futures = (1..4).map { pool.submit(Callable { start.await(); service.create(Admin(adminId, "opsadmin01"), key, input).incident.incidentId }) }
            start.countDown()
            assertEquals(1, futures.map { it.get(15, TimeUnit.SECONDS) }.toSet().size)
            for (table in listOf("incidents", "incident_features", "incident_timeline", "idempotency_keys"))
                assertEquals(1, jdbc.queryForObject("SELECT count(*) FROM ops.$table", Int::class.java))
        } finally { pool.shutdownNow() }
    }

    @Test fun `expired keys may be reused and retention is 24 hours without raw keys`() {
        val key = UUID.randomUUID()
        val first = create(key = key)
        assertEquals(86400L, jdbc.queryForObject("SELECT extract(epoch from expires_at-created_at)::bigint FROM ops.idempotency_keys", Long::class.java))
        assertNotEquals(key.toString(), jdbc.queryForObject("SELECT key_hash FROM ops.idempotency_keys", String::class.java))
        jdbc.update("UPDATE ops.idempotency_keys SET created_at=CURRENT_TIMESTAMP-INTERVAL '2 days',expires_at=CURRENT_TIMESTAMP-INTERVAL '1 day'")
        assertNotEquals(first["incidentId"], create(key = key)["incidentId"])
    }

    @Test fun `patch preserves omitted values clears nullable times and replaces features atomically`() {
        val id = create()["incidentId"].asText()
        edit(id, mapOf("features" to listOf("SEARCH", "AUTH"), "occurredAt" to null))
            .andExpect(status().isOk).andExpect(jsonPath("$.data.incident.title").value("채팅 점검"))
            .andExpect(jsonPath("$.data.incident.features[0]").value("AUTH"))
            .andExpect(jsonPath("$.data.incident.features.length()").value(2))
            .andExpect(jsonPath("$.data.incident.occurredAt").value(null))
            .andExpect(jsonPath("$.data.incident.userNotice.active").value(true))
        edit(id, mapOf("features" to emptyList<String>())).andExpect(status().isBadRequest)
        assertEquals(2, jdbc.queryForObject("SELECT count(*) FROM ops.incident_features", Int::class.java))
    }

    @Test fun `closed or missing incident cannot be edited`() {
        val id = UUID.fromString(create()["incidentId"].asText())
        jdbc.update("UPDATE ops.incidents SET status='RECOVERED',recovered_at=CURRENT_TIMESTAMP,recovery_note='완료',confirmed_by_ref='operator',closed_recorded_at=CURRENT_TIMESTAMP WHERE incident_id=?", id)
        edit(id.toString(), mapOf("title" to "수정 금지")).andExpect(status().isConflict)
            .andExpect(jsonPath("$.error.code").value("ADMIN_INCIDENT_CLOSED"))
        for (missing in listOf(UUID.randomUUID().toString(), "not-a-uuid", "1-1-1-1-1")) {
            edit(missing, mapOf("title" to "없음")).andExpect(status().isNotFound)
            mvc.perform(get("/api/admin/v1/incidents/$missing").header("Authorization", "Bearer ${token()}"))
                .andExpect(status().isNotFound)
        }
        assertEquals(1, jdbc.queryForObject("SELECT count(*) FROM ops.incident_timeline", Int::class.java))
    }

    @Test fun `invalid fields types lengths unicode and empty patch return structured errors without writes`() {
        val invalid = listOf(
            body().apply { this["title"] = "x".repeat(101) }, body().apply { this["title"] = "a\nb" },
            body().apply { this["impact"] = " " }, body().apply { this["features"] = listOf("AUTH", "AUTH") },
            body().apply { this["features"] = listOf("UNKNOWN") }, body().apply { this["title"] = 123 },
            body().apply { this["title"] = "bad\ttext" },
            body().apply { this["occurredAt"] = "2026-11-13T12:00:00" },
            body().apply { this["userNotice"] = mapOf("active" to "true", "message" to "안내") },
            body().apply { this["userNotice"] = mapOf("active" to true, "message" to " ") },
            body().apply { this["userNotice"] = mapOf("active" to true, "message" to "x".repeat(501)) },
            body().apply { this["userNotice"] = mapOf("active" to false, "extra" to true) },
            body().apply { this["extra"] = true }, body().apply { this["alertIds"] = listOf("bad") },
        )
        for ((index, input) in invalid.withIndex()) mvc.perform(post("/api/admin/v1/incidents").header("Authorization", "Bearer ${token()}")
            .header("Idempotency-Key", UUID.randomUUID()).contentType(MediaType.APPLICATION_JSON).content(mapper.writeValueAsString(input)))
            .andExpect { result -> assertEquals(400, result.response.status, "invalid case $index") }.andExpect(jsonPath("$.error.code").value("COMMON_INVALID_INPUT"))
            .andExpect(jsonPath("$.error.details[0].field").exists())
        for (input in listOf(emptyMap<String, Any>(), mapOf("status" to "RECOVERED"), mapOf("title" to null)))
            edit(UUID.randomUUID().toString(), input).andExpect(status().isBadRequest)
        // JSON escape로 전송해야 UTF-8 인코딩에서 '?'로 바뀌지 않고 서버 검증에 도달한다.
        mvc.perform(post("/api/admin/v1/incidents").header("Authorization", "Bearer ${token()}")
            .header("Idempotency-Key", UUID.randomUUID()).contentType(MediaType.APPLICATION_JSON)
            .content(mapper.writeValueAsString(body()).replace("채팅 점검", "\\ud800")))
            .andExpect(status().isBadRequest).andExpect(jsonPath("$.error.details[0].field").value("title"))
        mvc.perform(post("/api/admin/v1/incidents").header("Authorization", "Bearer ${token()}")
            .contentType(MediaType.APPLICATION_JSON).content(mapper.writeValueAsString(body())))
            .andExpect(status().isBadRequest).andExpect(jsonPath("$.error.details[0].field").value("Idempotency-Key"))
        assertEquals(0, jdbc.queryForObject("SELECT count(*) FROM ops.incidents", Int::class.java))
    }

    @Test fun `normalization counts code points and accepts documented nullable fields`() {
        val input = body().apply { this["title"] = "  " + "😀".repeat(100) + "  "; this["occurredAt"] = null }
        assertEquals("😀".repeat(100), create(input)["title"].asText())
        input["title"] = "  \u1100\u1161  "
        assertEquals("가", create(input)["title"].asText())
    }

    private fun alert(id: UUID) {
        jdbc.update("""INSERT INTO ops.alerts (alert_id,fingerprint,title,feature,environment,evidence_summary,detection_status,first_detected_at,signal_starts_at)
            VALUES (?,?,'알림','SEARCH','test','확인 필요','FIRING',CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)""", id, id.toString())
    }

    @Test fun `alert links and incident creation commit together and conflicting links roll back`() {
        val alertId = UUID.randomUUID(); alert(alertId)
        val original = create(body().apply { this["alertIds"] = listOf(alertId) })
        assertEquals(UUID.fromString(original["incidentId"].asText()), jdbc.queryForObject("SELECT incident_id FROM ops.alerts", UUID::class.java))
        mvc.perform(post("/api/admin/v1/incidents").header("Authorization", "Bearer ${token()}").header("Idempotency-Key", UUID.randomUUID())
            .contentType(MediaType.APPLICATION_JSON).content(mapper.writeValueAsString(body().apply { this["alertIds"] = listOf(alertId) })))
            .andExpect(status().isConflict).andExpect(jsonPath("$.error.code").value("ADMIN_ALERT_ALREADY_LINKED"))
        mvc.perform(post("/api/admin/v1/incidents").header("Authorization", "Bearer ${token()}").header("Idempotency-Key", UUID.randomUUID())
            .contentType(MediaType.APPLICATION_JSON).content(mapper.writeValueAsString(body().apply { this["alertIds"] = listOf(UUID.randomUUID()) })))
            .andExpect(status().isNotFound)
        assertEquals(1, jdbc.queryForObject("SELECT count(*) FROM ops.incidents", Int::class.java))
        assertEquals(1, jdbc.queryForObject("SELECT count(*) FROM ops.idempotency_keys", Int::class.java))
    }
}

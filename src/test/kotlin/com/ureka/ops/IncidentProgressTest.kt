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
import org.springframework.test.web.servlet.ResultActions
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*
import org.springframework.test.web.servlet.result.MockMvcResultMatchers.*
import java.security.KeyPairGenerator
import java.security.interfaces.RSAPrivateKey
import java.time.Instant
import java.util.Base64
import java.util.Date
import java.util.UUID

/** API-OPS-010(대응 상황 변경), 011(복구 확인), 012(조치 메모). */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class IncidentProgressTest {
    @Autowired lateinit var mvc: MockMvc
    @Autowired lateinit var jdbc: JdbcTemplate
    @Autowired lateinit var mapper: ObjectMapper

    companion object {
        private val keys = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
        private val adminId = UUID.randomUUID()
        @JvmStatic @DynamicPropertySource
        fun key(registry: DynamicPropertyRegistry) {
            registry.add("ureka.security.jwt-public-key") { "-----BEGIN PUBLIC KEY-----\n" + Base64.getEncoder().encodeToString(keys.public.encoded) + "\n-----END PUBLIC KEY-----" }
        }
    }

    private fun token(roles: List<String> = listOf("ADMIN")): String {
        val claims = JWTClaimsSet.Builder().issuer("ureka-auth").subject(adminId.toString())
            .issueTime(Date.from(Instant.now())).expirationTime(Date.from(Instant.now().plusSeconds(300)))
            .claim("typ", "access").claim("actor_id", UUID.randomUUID().toString())
            .claim("fid", UUID.randomUUID().toString()).claim("roles", roles).build()
        return SignedJWT(JWSHeader(JWSAlgorithm.RS256), claims).apply { sign(RSASSASigner(keys.private as RSAPrivateKey)) }.serialize()
    }

    @AfterEach fun clean() {
        for (table in listOf("incident_timeline", "alerts", "idempotency_keys", "incident_features", "incidents")) jdbc.update("DELETE FROM ops.$table")
    }

    private fun create(notice: Boolean = false): String {
        val body = linkedMapOf<String, Any?>(
            "title" to "채팅 점검", "features" to listOf("CUSTOM_REC_CHAT"), "impact" to "답변이 지연됩니다",
            "occurredAt" to "2026-11-13T12:00:00+09:00", "expectedRecoveryAt" to null,
            "userNotice" to mapOf("message" to "채팅 기능을 점검하고 있습니다.", "active" to notice),
        )
        return mapper.readTree(
            mvc.perform(post("/api/admin/v1/incidents").header("Authorization", "Bearer ${token()}").header("Idempotency-Key", UUID.randomUUID())
                .contentType(MediaType.APPLICATION_JSON).content(mapper.writeValueAsString(body)))
                .andExpect(status().isCreated).andReturn().response.contentAsString,
        )["data"]["incident"]["incidentId"].asText()
    }

    private fun send(method: String, path: String, input: Any, bearer: String? = token()): ResultActions {
        val request = (if (method == "PATCH") patch(path) else post(path)).contentType(MediaType.APPLICATION_JSON).content(mapper.writeValueAsString(input))
        return mvc.perform(if (bearer == null) request else request.header("Authorization", "Bearer $bearer"))
    }
    private fun status(id: String, input: Any) = send("PATCH", "/api/admin/v1/incidents/$id/status", input)
    private fun recover(id: String, input: Any) = send("POST", "/api/admin/v1/incidents/$id/recovery", input)
    private fun note(id: String, input: Any) = send("POST", "/api/admin/v1/incidents/$id/notes", input)
    private fun detail(id: String): JsonNode = mapper.readTree(
        mvc.perform(get("/api/admin/v1/incidents/$id").header("Authorization", "Bearer ${token()}")).andExpect(status().isOk).andReturn().response.contentAsString,
    )["data"]["incident"]
    private fun count(type: String) = jdbc.queryForObject("SELECT count(*) FROM ops.incident_timeline WHERE type=?", Int::class.java, type)
    private fun column(name: String, id: String) = jdbc.queryForObject("SELECT $name::text FROM ops.incidents WHERE incident_id=?::uuid", String::class.java, id)
    // DB는 100만분의 1초까지만 담는다. 리눅스 시계는 그보다 잘게 주므로 보낸 값과 받은 값을 비교하려면 잘라서 보낸다.
    private val recovery get() = mapOf("recoveredAt" to Instant.now().minusSeconds(60).truncatedTo(java.time.temporal.ChronoUnit.MICROS).toString(), "note" to "채팅 응답이 정상인 것을 확인")

    @Test fun `status moves between checking and responding and an optional note is kept as a memo`() {
        val id = create()
        status(id, mapOf("status" to "RESPONDING", "note" to "  원인 확인 시작  ")).andExpect(status().isOk)
            .andExpect(jsonPath("$.data.incident.incidentId").value(id))
            .andExpect(jsonPath("$.data.incident.status").value("RESPONDING"))
            .andExpect(jsonPath("$.data.incident.notes.length()").value(1))
            .andExpect(jsonPath("$.data.incident.notes[0].text").value("원인 확인 시작"))
        assertEquals("RESPONDING", detail(id)["status"].asText())
        assertEquals(2, count("STATUS")) // 등록 1 + 변경 1
        // 같은 상태를 다시 보내면 성공하지만 상태 이력은 늘지 않는다.
        status(id, mapOf("status" to "RESPONDING")).andExpect(status().isOk).andExpect(jsonPath("$.data.incident.notes.length()").value(1))
        assertEquals(2, count("STATUS"))
        status(id, mapOf("status" to "CHECKING")).andExpect(status().isOk).andExpect(jsonPath("$.data.incident.status").value("CHECKING"))
        assertEquals(3, count("STATUS"))
        assertEquals(1, count("NOTE"))
    }

    @Test fun `status rejects recovered unknown values and bad bodies without writing`() {
        val id = create()
        val invalid = listOf(
            mapOf("status" to "RECOVERED"), mapOf("status" to "DONE"), mapOf("status" to 1), emptyMap(),
            mapOf("status" to "RESPONDING", "note" to " "), mapOf("status" to "RESPONDING", "note" to "x".repeat(2001)),
            mapOf("status" to "RESPONDING", "note" to null), mapOf("status" to "RESPONDING", "extra" to true),
        )
        for ((index, input) in invalid.withIndex()) status(id, input)
            .andExpect { result -> assertEquals(400, result.response.status, "invalid case $index") }
            .andExpect(jsonPath("$.error.code").value("COMMON_INVALID_INPUT")).andExpect(jsonPath("$.error.details[0].field").exists())
        assertEquals("CHECKING", column("status", id))
        assertEquals(1, count("STATUS"))
        assertEquals(0, count("NOTE"))
    }

    @Test fun `recovery closes the incident records who confirmed and ends an active public notice`() {
        val id = create(notice = true)
        mvc.perform(get("/api/admin/v1/public-notice")).andExpect(jsonPath("$.data.notice.message").exists())
        val input = recovery
        recover(id, input).andExpect(status().isOk)
            .andExpect(jsonPath("$.data.incident.incidentId").value(id))
            .andExpect(jsonPath("$.data.incident.status").value("RECOVERED"))
            .andExpect(jsonPath("$.data.incident.recoveredAt").value(input["recoveredAt"]))
        val after = detail(id)
        assertEquals("RECOVERED", after["status"].asText())
        assertEquals(input["recoveredAt"], after["recoveredAt"].asText())
        assertEquals("채팅 응답이 정상인 것을 확인", after["notes"][0]["text"].asText())
        assertFalse(after["userNotice"]["active"].asBoolean())
        // 종료하면 수정이 막히므로 켜 둔 공지가 남지 않아야 한다.
        mvc.perform(get("/api/admin/v1/public-notice")).andExpect(status().isOk).andExpect(jsonPath("$.data.notice").value(null))
        assertEquals("ENDED", column("notice_status", id))
        assertEquals(adminId.toString(), column("confirmed_by_user_id", id))
        assertEquals("채팅 응답이 정상인 것을 확인", column("recovery_note", id))
        assertEquals(365L, jdbc.queryForObject("SELECT extract(day from retain_until-closed_recorded_at)::bigint FROM ops.incidents", Long::class.java))
    }

    @Test fun `closed incident rejects status change edit and a second recovery but still accepts a memo`() {
        val id = create()
        recover(id, recovery).andExpect(status().isOk)
        val before = column("retain_until", id)
        status(id, mapOf("status" to "RESPONDING")).andExpect(status().isConflict).andExpect(jsonPath("$.error.code").value("ADMIN_INCIDENT_CLOSED"))
        recover(id, recovery).andExpect(status().isConflict).andExpect(jsonPath("$.error.code").value("ADMIN_INCIDENT_CLOSED"))
        send("PATCH", "/api/admin/v1/incidents/$id", mapOf("title" to "수정 금지")).andExpect(status().isConflict)
        note(id, mapOf("text" to "종료 뒤 원인 정리")).andExpect(status().isCreated)
        assertEquals("RECOVERED", column("status", id))
        assertEquals(2, detail(id)["notes"].size())
        assertTrue(column("retain_until", id)!! >= before!!)
    }

    @Test fun `recovery rejects a future time and missing fields and leaves the incident open`() {
        val id = create(notice = true)
        val invalid = listOf(
            mapOf("recoveredAt" to Instant.now().plusSeconds(3600).toString(), "note" to "확인"),
            mapOf("recoveredAt" to "2026-11-13T12:00:00", "note" to "확인"), mapOf("recoveredAt" to null, "note" to "확인"),
            mapOf("note" to "확인"), mapOf("recoveredAt" to Instant.now().minusSeconds(60).toString()),
            mapOf("recoveredAt" to Instant.now().minusSeconds(60).toString(), "note" to " "),
            mapOf("recoveredAt" to Instant.now().minusSeconds(60).toString(), "note" to "확인", "status" to "RECOVERED"),
        )
        for ((index, input) in invalid.withIndex()) recover(id, input)
            .andExpect { result -> assertEquals(400, result.response.status, "invalid case $index") }
            .andExpect(jsonPath("$.error.code").value("COMMON_INVALID_INPUT"))
        assertEquals("CHECKING", column("status", id))
        assertNull(column("recovered_at", id))
        mvc.perform(get("/api/admin/v1/public-notice")).andExpect(jsonPath("$.data.notice.message").exists())
    }

    @Test fun `memo returns its id and time and shows up in the detail in written order`() {
        val id = create()
        val first = mapper.readTree(note(id, mapOf("text" to "  첫 번째\n메모  ")).andExpect(status().isCreated).andReturn().response.contentAsString)["data"]["note"]
        assertEquals("첫 번째\n메모", first["text"].asText())
        UUID.fromString(first["noteId"].asText())
        Instant.parse(first["createdAt"].asText())
        note(id, mapOf("text" to "두 번째")).andExpect(status().isCreated)
        val notes = detail(id)["notes"]
        assertEquals(listOf("첫 번째\n메모", "두 번째"), notes.map { it["text"].asText() })
        assertEquals(first["noteId"], notes[0]["noteId"])
        for (input in listOf(emptyMap(), mapOf("text" to " "), mapOf("text" to 1), mapOf("text" to "x".repeat(2001)), mapOf("text" to "메모", "extra" to 1)))
            note(id, input).andExpect(status().isBadRequest).andExpect(jsonPath("$.error.code").value("COMMON_INVALID_INPUT"))
        assertEquals(2, count("NOTE"))
    }

    @Test fun `all three need a current administrator and an existing incident`() {
        val id = create()
        val calls = listOf(
            Triple("PATCH", "status", mapOf("status" to "RESPONDING")), Triple("POST", "recovery", recovery), Triple("POST", "notes", mapOf("text" to "메모")),
        )
        for ((method, path, input) in calls) {
            send(method, "/api/admin/v1/incidents/$id/$path", input, bearer = null).andExpect(status().isUnauthorized)
            send(method, "/api/admin/v1/incidents/$id/$path", input, bearer = token(listOf("USER"))).andExpect(status().isForbidden)
            for (missing in listOf(UUID.randomUUID().toString(), "not-a-uuid"))
                send(method, "/api/admin/v1/incidents/$missing/$path", input).andExpect(status().isNotFound).andExpect(jsonPath("$.error.code").value("COMMON_NOT_FOUND"))
        }
        assertEquals("CHECKING", column("status", id))
        assertEquals(0, count("NOTE"))
    }
}

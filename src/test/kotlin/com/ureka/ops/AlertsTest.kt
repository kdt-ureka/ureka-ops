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

/** API-OPS-001~004. 알림 목록·상세·확인 처리·장애 연결. 알림 행은 받는 API(005)가 없어 시험에서 직접 넣는다. */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class AlertsTest {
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

    private fun token(roles: List<String> = listOf("ADMIN"), username: String? = "opsadmin01"): String {
        val claims = JWTClaimsSet.Builder().issuer("ureka-auth").subject(adminId.toString())
            .issueTime(Date.from(Instant.now())).expirationTime(Date.from(Instant.now().plusSeconds(300)))
            .claim("typ", "access").claim("actor_id", UUID.randomUUID().toString())
            .claim("fid", UUID.randomUUID().toString()).claim("roles", roles)
            .apply { if (username != null) claim("username", username) }.build()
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

    private fun alert(feature: String = "SEARCH", detection: String = "FIRING", minutesAgo: Int = 0): String {
        val id = UUID.randomUUID()
        jdbc.update("""INSERT INTO ops.alerts (alert_id,fingerprint,title,feature,environment,evidence_summary,detection_status,first_detected_at,signal_starts_at,signal_ends_at)
            VALUES (?,?,'알림',?,'test','확인 필요',?,CURRENT_TIMESTAMP - make_interval(mins => ?),CURRENT_TIMESTAMP,CASE WHEN ?='RESOLVED' THEN CURRENT_TIMESTAMP END)""",
            id, "fp-$id", feature, detection, minutesAgo, detection)
        return id.toString()
    }
    private fun call(request: org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder, input: Any? = null, bearer: String? = token()): ResultActions {
        if (input != null) request.contentType(MediaType.APPLICATION_JSON).content(mapper.writeValueAsString(input))
        return mvc.perform(if (bearer == null) request else request.header("Authorization", "Bearer $bearer"))
    }
    private fun list(query: String = "") = call(get("/api/admin/v1/alerts$query"))
    private fun review(id: String, input: Any) = call(patch("/api/admin/v1/alerts/$id/review"), input)
    private fun link(id: String, incident: Any?) = call(put("/api/admin/v1/alerts/$id/incident"), mapOf("incidentId" to incident))
    private fun column(name: String, id: String) = jdbc.queryForObject("SELECT $name::text FROM ops.alerts WHERE alert_id=?::uuid", String::class.java, id)
    private fun links() = jdbc.queryForObject("SELECT count(*) FROM ops.incident_timeline WHERE type='LINK'", Int::class.java)

    @Test fun `empty list is a normal answer so the first admin screen opens before any alert arrives`() {
        list().andExpect(status().isOk).andExpect(jsonPath("$.data.items.length()").value(0))
            .andExpect(jsonPath("$.data.nextCursor").value(null)).andExpect(jsonPath("$.meta.requestId").exists())
    }

    @Test fun `list shows newest first filters and pages with a cursor`() {
        val old = alert("SEARCH", "RESOLVED", 30); val mid = alert("SYSTEM_REC", "FIRING", 20); val new = alert("SEARCH", "FIRING", 10)
        list().andExpect(status().isOk).andExpect(jsonPath("$.data.items.length()").value(3))
            .andExpect(jsonPath("$.data.items[0].alertId").value(new)).andExpect(jsonPath("$.data.items[2].alertId").value(old))
            .andExpect(jsonPath("$.data.items[0].reviewStatus").value("UNREVIEWED")).andExpect(jsonPath("$.data.items[0].incidentId").value(null))
            .andExpect(jsonPath("$.data.items[0].firedAt").exists()).andExpect(jsonPath("$.data.items[0].resolvedAt").value(null))
            .andExpect(jsonPath("$.data.items[2].resolvedAt").exists()).andExpect(jsonPath("$.data.items[0].fingerprint").doesNotExist())
        list("?feature=SEARCH&detectionStatus=FIRING").andExpect(jsonPath("$.data.items.length()").value(1)).andExpect(jsonPath("$.data.items[0].alertId").value(new))
        list("?reviewStatus=REVIEWED").andExpect(jsonPath("$.data.items.length()").value(0))
        val first = mapper.readTree(list("?limit=2").andExpect(jsonPath("$.data.items.length()").value(2)).andReturn().response.contentAsString)["data"]
        list("?limit=2&cursor=${first["nextCursor"].asText()}").andExpect(jsonPath("$.data.items.length()").value(1))
            .andExpect(jsonPath("$.data.items[0].alertId").value(old)).andExpect(jsonPath("$.data.nextCursor").value(null))
        assertNotEquals(mid, old)
        for (bad in listOf("?limit=0", "?limit=101", "?limit=x", "?feature=NOPE", "?detectionStatus=DONE", "?reviewStatus=NEW"))
            list(bad).andExpect(status().isBadRequest).andExpect(jsonPath("$.error.code").value("COMMON_INVALID_INPUT"))
        list("?cursor=bad").andExpect(status().isBadRequest).andExpect(jsonPath("$.error.code").value("COMMON_INVALID_CURSOR"))
    }

    @Test fun `detail adds the fingerprint and the review reason`() {
        val id = alert()
        call(get("/api/admin/v1/alerts/$id")).andExpect(status().isOk).andExpect(jsonPath("$.data.alert.alertId").value(id))
            .andExpect(jsonPath("$.data.alert.fingerprint").value("fp-$id")).andExpect(jsonPath("$.data.alert.reason").value(null))
            .andExpect(jsonPath("$.data.alert.detectionStatus").value("FIRING"))
        for (missing in listOf(UUID.randomUUID().toString(), "not-a-uuid"))
            call(get("/api/admin/v1/alerts/$missing")).andExpect(status().isNotFound).andExpect(jsonPath("$.error.code").value("COMMON_NOT_FOUND"))
    }

    @Test fun `a token without username still works and the reviewer falls back to the admin id`() {
        val id = alert()
        call(patch("/api/admin/v1/alerts/$id/review"), mapOf("status" to "IN_REVIEW"), bearer = token(username = null)).andExpect(status().isOk)
        call(get("/api/admin/v1/alerts/$id")).andExpect(jsonPath("$.data.alert.reviewer").value(adminId.toString()))
        // 빈 값은 아이디로 치지 않는다.
        val other = alert()
        call(patch("/api/admin/v1/alerts/$other/review"), mapOf("status" to "IN_REVIEW"), bearer = token(username = "  ")).andExpect(status().isOk)
        call(get("/api/admin/v1/alerts/$other")).andExpect(jsonPath("$.data.alert.reviewer").value(adminId.toString()))
    }

    @Test fun `review closes an alert once with a reason and records who did it`() {
        val id = alert()
        review(id, mapOf("status" to "REVIEWED", "reason" to "  일시적 지연으로 확인  ")).andExpect(status().isOk)
            .andExpect(jsonPath("$.data.alert.alertId").value(id)).andExpect(jsonPath("$.data.alert.reviewStatus").value("REVIEWED"))
            .andExpect(jsonPath("$.data.alert.reason").value("일시적 지연으로 확인")).andExpect(jsonPath("$.data.alert.incidentId").value(null))
        assertEquals(adminId.toString(), column("reviewer_user_id", id))
        // "누가" 칸에는 토큰의 관리자 아이디가 들어간다. 번호는 따로 남는다.
        assertEquals("opsadmin01", column("reviewer_ref", id))
        assertNotNull(column("review_completed_at", id))
        // 감지 신호는 그대로다. 확인 처리는 신호를 끄지 않는다.
        assertEquals("FIRING", column("detection_status", id))
        review(id, mapOf("status" to "REVIEWED", "reason" to "다시")).andExpect(status().isConflict)
            .andExpect(jsonPath("$.error.code").value("ADMIN_ALERT_REVIEW_INVALID"))
        assertEquals("일시적 지연으로 확인", column("review_note", id))
    }

    @Test fun `review can pass through in review and rejects bad input without writing`() {
        val id = alert()
        val invalid = listOf(
            mapOf("status" to "REVIEWED"), mapOf("status" to "REVIEWED", "reason" to " "), mapOf("status" to "UNREVIEWED"),
            mapOf("status" to "NEW"), emptyMap(), mapOf("status" to "REVIEWED", "reason" to "x".repeat(2001)),
            mapOf("status" to "REVIEWED", "reason" to "사유", "extra" to 1),
        )
        for ((index, input) in invalid.withIndex()) review(id, input)
            .andExpect { result -> assertEquals(400, result.response.status, "invalid case $index") }
        assertEquals("UNREVIEWED", column("review_status", id))
        review(id, mapOf("status" to "IN_REVIEW")).andExpect(status().isOk).andExpect(jsonPath("$.data.alert.reviewStatus").value("IN_REVIEW"))
        assertNotNull(column("review_started_at", id))
        review(id, mapOf("status" to "IN_REVIEW")).andExpect(status().isConflict)
        review(id, mapOf("status" to "REVIEWED", "reason" to "확인 끝")).andExpect(status().isOk)
        review(UUID.randomUUID().toString(), mapOf("status" to "REVIEWED", "reason" to "없음")).andExpect(status().isNotFound)
    }

    @Test fun `link ties an alert to one open incident and repeats safely`() {
        val id = alert(); val incident = create(); val other = create()
        link(id, incident).andExpect(status().isOk).andExpect(jsonPath("$.data.alert.alertId").value(id))
            .andExpect(jsonPath("$.data.alert.incidentId").value(incident))
        assertEquals(incident, column("incident_id", id))
        assertEquals(1, links())
        link(id, incident).andExpect(status().isOk)
        assertEquals(1, links())
        link(id, other).andExpect(status().isConflict).andExpect(jsonPath("$.error.code").value("ADMIN_ALERT_ALREADY_LINKED"))
        assertEquals(incident, column("incident_id", id))
        list().andExpect(jsonPath("$.data.items[0].incidentId").value(incident))
    }

    @Test fun `link rejects closed or missing incidents missing alerts and bad bodies`() {
        val id = alert(); val closed = create()
        jdbc.update("UPDATE ops.incidents SET status='RECOVERED',recovered_at=CURRENT_TIMESTAMP,recovery_note='완료',confirmed_by_ref='operator',closed_recorded_at=CURRENT_TIMESTAMP WHERE incident_id=?::uuid", closed)
        link(id, closed).andExpect(status().isConflict).andExpect(jsonPath("$.error.code").value("ADMIN_INCIDENT_CLOSED"))
        link(id, UUID.randomUUID().toString()).andExpect(status().isNotFound)
        link(UUID.randomUUID().toString(), create()).andExpect(status().isNotFound)
        for (bad in listOf<Any?>("not-a-uuid", 1, null)) link(id, bad).andExpect(status().isBadRequest)
        call(put("/api/admin/v1/alerts/$id/incident"), emptyMap<String, Any>()).andExpect(status().isBadRequest)
        assertNull(column("incident_id", id))
        assertEquals(0, links())
    }

    @Test fun `all four need a current administrator`() {
        val id = alert(); val incident = create()
        val calls = listOf<Pair<() -> org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder, Any?>>(
            { get("/api/admin/v1/alerts") } to null, { get("/api/admin/v1/alerts/$id") } to null,
            { patch("/api/admin/v1/alerts/$id/review") } to mapOf("status" to "REVIEWED", "reason" to "확인"),
            { put("/api/admin/v1/alerts/$id/incident") } to mapOf("incidentId" to incident),
        )
        for ((request, input) in calls) {
            call(request(), input, bearer = null).andExpect(status().isUnauthorized)
            call(request(), input, bearer = token(listOf("USER"))).andExpect(status().isForbidden)
        }
        assertEquals("UNREVIEWED", column("review_status", id))
        assertNull(column("incident_id", id))
    }

    // 아래는 피그마 "관리자 콘솔" 화면에 보이는 칸을 응답이 채워 주는지 본다.

    @Test fun `alert list and detail carry the title and the numbers the alert screen shows`() {
        val old = alert("CHAT_HISTORY", "UNKNOWN", 30); val new = alert("SEARCH", "FIRING", 0)
        review(new, mapOf("status" to "IN_REVIEW")).andExpect(status().isOk)
        list("?reviewStatus=IN_REVIEW").andExpect(status().isOk).andExpect(jsonPath("$.data.items.length()").value(1))
            .andExpect(jsonPath("$.data.items[0].title").value("알림")).andExpect(jsonPath("$.data.items[0].lastUpdatedAt").exists())
            // 숫자는 거르는 조건과 상관없이 전체를 센다.
            .andExpect(jsonPath("$.data.counts.total").value(2)).andExpect(jsonPath("$.data.counts.unreviewed").value(1))
            .andExpect(jsonPath("$.data.counts.inReview").value(1)).andExpect(jsonPath("$.data.counts.reviewed").value(0))
            .andExpect(jsonPath("$.data.counts.unknownSignal").value(1)).andExpect(jsonPath("$.data.counts.oldestUnreviewedAt").exists())
        call(get("/api/admin/v1/alerts/$new")).andExpect(status().isOk).andExpect(jsonPath("$.data.alert.title").value("알림"))
            .andExpect(jsonPath("$.data.alert.environment").value("test")).andExpect(jsonPath("$.data.alert.evidenceSummary").value("확인 필요"))
            .andExpect(jsonPath("$.data.alert.lastUpdatedAt").exists()).andExpect(jsonPath("$.data.alert.reviewer").value("opsadmin01"))
        call(get("/api/admin/v1/alerts/$old")).andExpect(jsonPath("$.data.alert.reviewer").value(null))
        clean()
        list().andExpect(jsonPath("$.data.counts.total").value(0)).andExpect(jsonPath("$.data.counts.oldestUnreviewedAt").value(null))
    }

    @Test fun `incident list carries features times tab numbers and the resolved alert mark`() {
        val open = create(); val quiet = create(); val bare = create()
        val firing = alert("SEARCH", "FIRING"); val resolved = alert("SEARCH", "RESOLVED")
        link(firing, open).andExpect(status().isOk); link(resolved, quiet).andExpect(status().isOk)
        val items = mapper.readTree(call(get("/api/admin/v1/incidents")).andExpect(status().isOk)
            .andExpect(jsonPath("$.data.counts.total").value(3)).andExpect(jsonPath("$.data.counts.checking").value(3))
            .andExpect(jsonPath("$.data.counts.responding").value(0)).andExpect(jsonPath("$.data.counts.recovered").value(0))
            .andReturn().response.contentAsString)["data"]["items"].associateBy { it["incidentId"].asText() }
        assertEquals("CUSTOM_REC_CHAT", items[open]!!["features"][0].asText())
        assertTrue(items[open]!!.has("createdAt") && items[open]!!.has("updatedAt"))
        // 연결한 알림이 아직 울리면 표시하지 않고, 모두 해제됐을 때만 표시한다.
        assertFalse(items[open]!!["linkedAlertsResolved"].asBoolean())
        assertTrue(items[quiet]!!["linkedAlertsResolved"].asBoolean())
        assertEquals(1, items[open]!!["linkedAlertCount"].asInt())
        assertEquals(0, items[bare]!!["linkedAlertCount"].asInt())
    }

    @Test fun `incident detail carries linked alerts the change history and the four notice states`() {
        val incident = create(); val id = alert()
        link(id, incident).andExpect(status().isOk)
        call(post("/api/admin/v1/incidents/$incident/notes"), mapOf("text" to "원인 확인 시작")).andExpect(status().isCreated)
        call(get("/api/admin/v1/incidents/$incident")).andExpect(status().isOk)
            .andExpect(jsonPath("$.data.incident.noticeStatus").value("NONE")).andExpect(jsonPath("$.data.incident.createdAt").exists())
            .andExpect(jsonPath("$.data.incident.updatedAt").exists()).andExpect(jsonPath("$.data.incident.recoveryNote").value(null))
            .andExpect(jsonPath("$.data.incident.alerts.length()").value(1)).andExpect(jsonPath("$.data.incident.alerts[0].alertId").value(id))
            .andExpect(jsonPath("$.data.incident.alerts[0].title").value("알림")).andExpect(jsonPath("$.data.incident.alerts[0].detectionStatus").value("FIRING"))
            // 최근 일이 위: 메모 → 알림 연결 → 등록
            .andExpect(jsonPath("$.data.incident.timeline.length()").value(3)).andExpect(jsonPath("$.data.incident.timeline[0].type").value("NOTE"))
            .andExpect(jsonPath("$.data.incident.timeline[0].text").value("원인 확인 시작")).andExpect(jsonPath("$.data.incident.timeline[1].type").value("LINK"))
            .andExpect(jsonPath("$.data.incident.timeline[2].type").value("STATUS")).andExpect(jsonPath("$.data.incident.timeline[0].author").value("opsadmin01"))
        // 안내 현황 4가지를 직접 고른다.
        call(patch("/api/admin/v1/incidents/$incident"), mapOf("userNotice" to mapOf("status" to "UNKNOWN"))).andExpect(status().isOk)
            .andExpect(jsonPath("$.data.incident.noticeStatus").value("UNKNOWN"))
        call(patch("/api/admin/v1/incidents/$incident"), mapOf("userNotice" to mapOf("status" to "ACTIVE", "message" to "점검 중입니다"))).andExpect(status().isOk)
            .andExpect(jsonPath("$.data.incident.noticeStatus").value("ACTIVE")).andExpect(jsonPath("$.data.incident.userNotice.active").value(true))
        for (bad in listOf(mapOf("status" to "ACTIVE"), mapOf("status" to "DONE"), mapOf("status" to "ENDED", "active" to true), mapOf("message" to "글만")))
            call(patch("/api/admin/v1/incidents/$incident"), mapOf("userNotice" to bad)).andExpect(status().isBadRequest)
                .andExpect(jsonPath("$.error.code").value("COMMON_INVALID_INPUT"))
        assertEquals("ACTIVE", jdbc.queryForObject("SELECT notice_status FROM ops.incidents WHERE incident_id=?::uuid", String::class.java, incident))
    }

    @Test fun `recovery writes the notice state the operator picked and refuses to close with a live notice`() {
        fun recover(incident: String, notice: String?) = call(post("/api/admin/v1/incidents/$incident/recovery"),
            listOfNotNull("recoveredAt" to "2026-11-13T12:30:00+09:00", "note" to "정상 응답 확인", notice?.let { "noticeStatus" to it }).toMap())
        fun notice(incident: String) = jdbc.queryForObject("SELECT notice_status FROM ops.incidents WHERE incident_id=?::uuid", String::class.java, incident)
        val picked = create(notice = true)
        for (bad in listOf("ACTIVE", "DONE")) recover(picked, bad).andExpect(status().isBadRequest).andExpect(jsonPath("$.error.code").value("COMMON_INVALID_INPUT"))
        assertEquals("ACTIVE", notice(picked))
        recover(picked, "NONE").andExpect(status().isOk)
        assertEquals("NONE", notice(picked))
        call(get("/api/admin/v1/incidents/$picked")).andExpect(jsonPath("$.data.incident.recoveryNote").value("정상 응답 확인"))
            .andExpect(jsonPath("$.data.incident.status").value("RECOVERED"))
        // 고르지 않으면 예전처럼 켜 둔 공지를 같이 끝낸다.
        val auto = create(notice = true)
        recover(auto, null).andExpect(status().isOk)
        assertEquals("ENDED", notice(auto))
    }
}

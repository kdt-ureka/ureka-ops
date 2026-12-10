package com.ureka.ops

import com.fasterxml.jackson.databind.ObjectMapper
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test
import org.springframework.beans.factory.annotation.Autowired
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc
import org.springframework.boot.test.context.SpringBootTest
import org.springframework.http.MediaType
import org.springframework.jdbc.core.JdbcTemplate
import org.springframework.test.context.ActiveProfiles
import org.springframework.test.web.servlet.MockMvc
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post
import org.springframework.test.web.servlet.result.MockMvcResultMatchers.*

/** API-OPS-005. Alertmanager가 보내는 모양 그대로 넣어 보고 ops.alerts에 무엇이 남는지 본다. */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class AlertIntakeTest {
    @Autowired lateinit var mvc: MockMvc
    @Autowired lateinit var jdbc: JdbcTemplate
    @Autowired lateinit var mapper: ObjectMapper

    @AfterEach fun clean() { jdbc.update("DELETE FROM ops.alerts") }

    private fun alert(
        fingerprint: String = "fp-1", status: String = "firing", startsAt: String = "2026-12-10T03:00:00Z", endsAt: String = "0001-01-01T00:00:00Z",
        labels: Map<String, String> = mapOf("alertname" to "ServiceHigh5xxRate", "application" to "recommend", "namespace" to "prod", "severity" to "warning"),
        summary: String? = "서비스 5xx 응답 비율이 5분간 5% 초과",
    ) = mapOf("status" to status, "labels" to labels, "annotations" to (summary?.let { mapOf("summary" to it, "description" to "raw stack trace") } ?: emptyMap()),
        "startsAt" to startsAt, "endsAt" to endsAt, "fingerprint" to fingerprint)

    private fun send(vararg alerts: Map<String, Any>) = mvc.perform(
        post("/internal/v1/alerts").contentType(MediaType.APPLICATION_JSON)
            .content(mapper.writeValueAsString(mapOf("version" to "4", "status" to "firing", "alerts" to alerts.toList()))),
    )
    private fun rows() = jdbc.queryForObject("SELECT count(*) FROM ops.alerts", Int::class.java)
    private fun column(name: String, fingerprint: String = "fp-1") =
        jdbc.queryForObject("SELECT $name::text FROM ops.alerts WHERE fingerprint=?", String::class.java, fingerprint)

    @Test fun `a firing alert becomes one unreviewed row without any token`() {
        send(alert()).andExpect(status().isAccepted).andExpect(jsonPath("$.received").value(true))
        assertEquals(1, rows())
        assertEquals("ServiceHigh5xxRate", column("title"))
        assertEquals("SYSTEM_REC", column("feature"))
        assertEquals("prod", column("environment"))
        assertEquals("FIRING", column("detection_status"))
        assertEquals("UNREVIEWED", column("review_status"))
        assertNull(column("signal_ends_at"))
        assertEquals("서비스 5xx 응답 비율이 5분간 5% 초과 · application=recommend", column("evidence_summary"))
    }

    @Test fun `the same alert sent again does not add a row and resolved turns it off`() {
        send(alert())
        val firstUpdate = column("last_updated_at")
        send(alert())
        assertEquals(1, rows())
        assertEquals(firstUpdate, column("last_updated_at"))

        send(alert(status = "resolved", endsAt = "2026-12-10T03:20:00Z"))
        assertEquals(1, rows())
        assertEquals("RESOLVED", column("detection_status"))
        assertTrue(column("signal_ends_at")!!.startsWith("2026-12-10"))
    }

    @Test fun `late news is ignored and a new round fires again without touching the review`() {
        send(alert())
        send(alert(status = "resolved", endsAt = "2026-12-10T03:20:00Z"))
        // 꺼진 뒤에 늦게 도착한 같은 회차의 "울림"과 더 옛 회차는 무시한다.
        send(alert())
        send(alert(startsAt = "2026-12-10T01:00:00Z"))
        assertEquals("RESOLVED", column("detection_status"))

        jdbc.update("UPDATE ops.alerts SET review_status='REVIEWED', reviewer_ref='admin', review_note='오탐', review_completed_at=CURRENT_TIMESTAMP WHERE fingerprint='fp-1'")
        send(alert(startsAt = "2026-12-10T05:00:00Z"))
        assertEquals(1, rows())
        assertEquals("FIRING", column("detection_status"))
        assertNull(column("signal_ends_at"))
        // 처음 감지한 시각은 다시 울려도 그대로다.
        assertEquals("true", column("(first_detected_at = '2026-12-10T03:00:00Z'::timestamptz)"))
        assertEquals("true", column("(signal_starts_at = '2026-12-10T05:00:00Z'::timestamptz)"))
        assertEquals("REVIEWED", column("review_status"))
        assertEquals("오탐", column("review_note"))
    }

    @Test fun `the feature label wins and alerts with no known feature are dropped but still accepted`() {
        send(
            alert("fp-label", labels = mapOf("alertname" to "LlmCallFailureRateHigh", "feature" to "CUSTOM_REC_CHAT", "application" to "content")),
            alert("fp-pod", labels = mapOf("alertname" to "PodRestarted", "namespace" to "dev", "pod" to "ureka-chat-7d9f-abcde"), summary = null),
            alert("fp-auth", labels = mapOf("alertname" to "PodRestarted", "pod" to "ureka-auth-1")),
            alert("fp-node", labels = mapOf("alertname" to "NodeNotReady", "node" to "ip-10-0-0-1")),
            alert("fp-badlabel", labels = mapOf("alertname" to "X", "feature" to "AUTH", "application" to "chat")),
            alert("fp-notime", startsAt = "어제"),
        ).andExpect(status().isAccepted).andExpect(jsonPath("$.received").value(true))
        assertEquals(2, rows())
        assertEquals("CUSTOM_REC_CHAT", column("feature", "fp-label"))
        assertEquals("SYSTEM_CHAT", column("feature", "fp-pod"))
        assertEquals("dev", column("environment", "fp-pod"))
        assertEquals("PodRestarted · pod=ureka-chat-7d9f-abcde", column("evidence_summary", "fp-pod"))
    }

    @Test fun `a body that is not an alertmanager message is refused and writes nothing`() {
        for (body in listOf("{}", """{"alerts":"no"}""", "not json")) {
            mvc.perform(post("/internal/v1/alerts").contentType(MediaType.APPLICATION_JSON).content(body))
                .andExpect(status().isBadRequest).andExpect(jsonPath("$.error.code").value("COMMON_INVALID_INPUT"))
        }
        assertEquals(0, rows())
    }
}

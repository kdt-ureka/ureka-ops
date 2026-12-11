package com.ureka.ops

import com.fasterxml.jackson.databind.JsonNode
import org.slf4j.LoggerFactory
import org.springframework.http.HttpStatus
import org.springframework.jdbc.core.JdbcTemplate
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.ResponseStatus
import org.springframework.web.bind.annotation.RestController
import java.sql.Timestamp
import java.time.Instant
import java.util.UUID

data class AlertsReceived(val received: Boolean)

/**
 * API-OPS-005. Alertmanager가 "알림이 울렸다 / 꺼졌다"를 보내면 ops.alerts에 쌓는다.
 * 토큰은 검사하지 않는다(API 명세 결정 15). 대신 /internal 경로는 공개 입구(Ingress)에 없어 클러스터 안에서만 닿는다.
 * 같은 fingerprint는 새 줄을 만들지 않고 감지 신호만 고친다. 운영자가 한 확인·장애 연결은 건드리지 않는다(ERD v1.1).
 */
@RestController
class AlertIntake(private val jdbc: JdbcTemplate) {
    private val log = LoggerFactory.getLogger(javaClass)
    // DB가 받는 기능 이름. AUTH는 ERD가 자동 감지 대상에서 뺐다.
    private val features = setOf("SYSTEM_REC", "CUSTOM_REC_CHAT", "CUSTOM_PERSONA_CREATE", "CHAT_HISTORY", "SEARCH", "SYSTEM_CHAT")
    // 알림에 feature 라벨이 없을 때 서비스 이름으로 고르는 기본값. 팀 확인이 필요한 제안이다.
    private val featureByService = listOf("recommend" to "SYSTEM_REC", "content" to "SEARCH", "chat" to "SYSTEM_CHAT")

    @PostMapping("/internal/v1/alerts")
    @ResponseStatus(HttpStatus.ACCEPTED)
    fun receive(@RequestBody body: JsonNode): AlertsReceived {
        val alerts = body.get("alerts")
        if (alerts == null || !alerts.isArray) throw ApiProblem(HttpStatus.BAD_REQUEST, "COMMON_INVALID_INPUT", "입력값을 확인해 주세요")
        var skipped = 0
        for (alert in alerts) if (!store(alert)) skipped++
        // 담을 수 없는 알림(기능을 알 수 없음, 필수 값 없음)은 버리고 개수만 남긴다. Alertmanager가 같은 것을 계속 다시 보내지 않게 202는 그대로 준다.
        if (skipped > 0) log.info("alerts skipped: {} of {}", skipped, alerts.size())
        return AlertsReceived(true)
    }

    private fun store(alert: JsonNode): Boolean {
        val labels = alert.get("labels")
        val fingerprint = text(alert.get("fingerprint"), 200)
        val name = text(labels?.get("alertname"), 200)
        val startsAt = time(alert.get("startsAt"))
        val feature = feature(labels)
        if (fingerprint == null || name == null || startsAt == null || feature == null) return false

        val status = when (alert.get("status")?.asText()) { "firing" -> "FIRING"; "resolved" -> "RESOLVED"; else -> "UNKNOWN" }
        val endsAt = if (status == "RESOLVED") time(alert.get("endsAt")) ?: Instant.now() else null
        val environment = text(labels?.get("environment"), 50) ?: text(labels?.get("namespace"), 50) ?: "unknown"
        // 요약은 우리가 규칙에 직접 적은 summary와 대상 이름만 쓴다. description 같은 긴 원문은 저장하지 않는다.
        val target = listOf("deployment", "application", "pod", "job").mapNotNull { key -> text(labels?.get(key), 80)?.let { "$key=$it" } }.joinToString(" ")
        val evidence = listOfNotNull(text(alert.get("annotations")?.get("summary"), 300) ?: name, target.ifEmpty { null }).joinToString(" · ")

        // 같은 fingerprint가 다시 오면: 더 새로운 회차(startsAt이 더 늦음)이거나, 같은 회차가 꺼졌을 때만 고친다.
        // 늦게 도착한 옛 소식과, 같은 내용의 반복 전송은 아무것도 바꾸지 않는다.
        jdbc.update(
            """
            INSERT INTO ops.alerts AS a (alert_id, fingerprint, title, feature, environment, evidence_summary, detection_status, first_detected_at, signal_starts_at, signal_ends_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT (fingerprint) DO UPDATE SET
                detection_status = EXCLUDED.detection_status, signal_starts_at = EXCLUDED.signal_starts_at, signal_ends_at = EXCLUDED.signal_ends_at,
                title = EXCLUDED.title, evidence_summary = EXCLUDED.evidence_summary, last_updated_at = CURRENT_TIMESTAMP
            WHERE EXCLUDED.signal_starts_at > a.signal_starts_at
               OR (EXCLUDED.signal_starts_at = a.signal_starts_at AND EXCLUDED.detection_status = 'RESOLVED' AND a.detection_status <> 'RESOLVED')
            """.trimIndent(),
            UUID.randomUUID(), fingerprint, name, feature, environment, evidence, status,
            Timestamp.from(startsAt), Timestamp.from(startsAt), endsAt?.let(Timestamp::from),
        )
        return true
    }

    private fun feature(labels: JsonNode?): String? {
        text(labels?.get("feature"), 50)?.let { return it.takeIf(features::contains) }
        val services = listOf("application", "deployment", "job", "pod").mapNotNull { labels?.get(it)?.asText()?.removePrefix("ureka-") }
        return services.firstNotNullOfOrNull { service -> featureByService.firstOrNull { service.startsWith(it.first) }?.second }
    }

    private fun text(node: JsonNode?, max: Int): String? =
        node?.takeIf { it.isTextual }?.asText()?.trim()?.take(max)?.ifEmpty { null }

    private fun time(node: JsonNode?): Instant? =
        node?.takeIf { it.isTextual }?.let { runCatching { Instant.parse(it.asText()) }.getOrNull() }
}

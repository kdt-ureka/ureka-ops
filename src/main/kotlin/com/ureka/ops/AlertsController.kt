package com.ureka.ops

import com.fasterxml.jackson.databind.JsonNode
import jakarta.servlet.http.HttpServletRequest
import org.springframework.http.HttpStatus
import org.springframework.jdbc.core.JdbcTemplate
import org.springframework.jdbc.core.RowMapper
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.PatchMapping
import org.springframework.web.bind.annotation.PathVariable
import org.springframework.web.bind.annotation.PutMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.RestController
import java.nio.charset.StandardCharsets
import java.sql.ResultSet
import java.sql.Timestamp
import java.time.Instant
import java.util.Base64
import java.util.UUID

data class AlertSummary(
    val alertId: UUID, val feature: String, val detectionStatus: String, val reviewStatus: String,
    val incidentId: UUID?, val firedAt: Instant, val resolvedAt: Instant?,
    val title: String, val lastUpdatedAt: Instant,
)
/** 화면 위쪽 숫자와 탭 숫자. 목록의 거르는 조건과 상관없이 전체 알림을 센다. */
data class AlertCounts(val total: Int, val unreviewed: Int, val inReview: Int, val reviewed: Int, val unknownSignal: Int, val oldestUnreviewedAt: Instant?)
data class AlertPage(val items: List<AlertSummary>, val nextCursor: String?, val counts: AlertCounts)
data class AlertDetail(
    val alertId: UUID, val fingerprint: String, val feature: String, val detectionStatus: String, val reviewStatus: String,
    val reason: String?, val incidentId: UUID?, val firedAt: Instant, val resolvedAt: Instant?,
    val title: String, val environment: String, val evidenceSummary: String, val lastUpdatedAt: Instant, val reviewer: String?,
)
data class AlertData(val alert: AlertDetail)
data class AlertReview(val alertId: UUID, val reviewStatus: String, val reason: String?, val incidentId: UUID?)
data class AlertReviewData(val alert: AlertReview)
data class AlertLink(val alertId: UUID, val incidentId: UUID)
data class AlertLinkData(val alert: AlertLink)

/**
 * API-OPS-001~004. 알림을 읽고, 확인 처리하고, 장애에 연결한다.
 * 알림을 받아서 쌓는 API-OPS-005는 여기에 없다. 그래서 지금은 목록이 비어 있는 것이 정상이다.
 * 응답 이름과 DB 칸: firedAt=first_detected_at, resolvedAt=signal_ends_at, reason=review_note (ERD v1.1).
 */
@RestController
class AlertsController(private val jdbc: JdbcTemplate, private val incidents: IncidentWrites) {
    private val features = setOf("SYSTEM_REC", "CUSTOM_REC_CHAT", "CUSTOM_PERSONA_CREATE", "CHAT_HISTORY", "SEARCH", "SYSTEM_CHAT", "AUTH")

    @GetMapping("/api/admin/v1/alerts")
    fun list(
        @RequestParam(required = false) detectionStatus: String?,
        @RequestParam(required = false) reviewStatus: String?,
        @RequestParam(required = false) feature: String?,
        @RequestParam(required = false) limit: String?,
        @RequestParam(required = false) cursor: String?,
        request: HttpServletRequest,
    ): DataResponse<AlertPage> {
        val size = limit?.toIntOrNull() ?: if (limit == null) 20 else null
        if ((detectionStatus != null && detectionStatus !in setOf("FIRING", "RESOLVED", "UNKNOWN")) ||
            (reviewStatus != null && reviewStatus !in setOf("UNREVIEWED", "IN_REVIEW", "REVIEWED")) ||
            (feature != null && feature !in features) || size == null || size !in 1..100
        ) throw ApiProblem(HttpStatus.BAD_REQUEST, "COMMON_INVALID_INPUT", "입력값을 확인해 주세요")
        val after = cursor?.let(::decodeCursor)
        val where = mutableListOf<String>()
        val args = mutableListOf<Any>()
        if (detectionStatus != null) { where += "detection_status=?"; args += detectionStatus }
        if (reviewStatus != null) { where += "review_status=?"; args += reviewStatus }
        if (feature != null) { where += "feature=?"; args += feature }
        if (after != null) { where += "(first_detected_at, alert_id) < (?, ?)"; args += Timestamp.from(after.first); args += after.second }
        args += size + 1
        // 최근에 감지한 알림이 위로 온다.
        val rows = jdbc.query(
            "SELECT * FROM ops.alerts ${if (where.isEmpty()) "" else "WHERE " + where.joinToString(" AND ")} ORDER BY first_detected_at DESC, alert_id DESC LIMIT ?",
            RowMapper { rs, _ -> detail(rs) }, *args.toTypedArray(),
        )
        val page = rows.take(size)
        val next = if (rows.size > size) page.last().let { encodeCursor(it.firedAt, it.alertId) } else null
        return DataResponse(
            AlertPage(
                page.map { AlertSummary(it.alertId, it.feature, it.detectionStatus, it.reviewStatus, it.incidentId, it.firedAt, it.resolvedAt, it.title, it.lastUpdatedAt) },
                next, counts(),
            ),
            ResponseMeta(requestId(request)),
        )
    }

    @GetMapping("/api/admin/v1/alerts/{alertId}")
    fun detail(@PathVariable alertId: String, request: HttpServletRequest) =
        DataResponse(AlertData(read(pathId(alertId))), ResponseMeta(requestId(request)))

    /** 조건을 UPDATE 한 문장에 넣어, 두 사람이 동시에 눌러도 한 번만 바뀌게 한다. */
    @PatchMapping("/api/admin/v1/alerts/{alertId}/review")
    fun review(@PathVariable alertId: String, @RequestBody body: JsonNode, request: HttpServletRequest): DataResponse<AlertReviewData> {
        val id = pathId(alertId)
        val input = IncidentInputs.parseReview(body)
        val admin = request.getAttribute("ureka.adminUserId") as UUID
        val changed = if (input.status == "REVIEWED") jdbc.update(
            """UPDATE ops.alerts SET review_status='REVIEWED',review_note=?,reviewer_user_id=?,reviewer_ref=?,
                review_started_at=COALESCE(review_started_at,CURRENT_TIMESTAMP),review_completed_at=CURRENT_TIMESTAMP,last_updated_at=CURRENT_TIMESTAMP
                WHERE alert_id=? AND review_status<>'REVIEWED'""", input.reason, admin, admin.toString(), id,
        ) else jdbc.update(
            """UPDATE ops.alerts SET review_status='IN_REVIEW',review_note=COALESCE(?,review_note),reviewer_user_id=?,reviewer_ref=?,
                review_started_at=CURRENT_TIMESTAMP,last_updated_at=CURRENT_TIMESTAMP
                WHERE alert_id=? AND review_status='UNREVIEWED'""", input.reason, admin, admin.toString(), id,
        )
        val alert = read(id) // 없으면 여기서 404
        if (changed == 0) throw ApiProblem(HttpStatus.CONFLICT, "ADMIN_ALERT_REVIEW_INVALID", "처리할 수 없는 상태입니다")
        return DataResponse(AlertReviewData(AlertReview(id, alert.reviewStatus, alert.reason, alert.incidentId)), ResponseMeta(requestId(request)))
    }

    @PutMapping("/api/admin/v1/alerts/{alertId}/incident")
    fun link(@PathVariable alertId: String, @RequestBody body: JsonNode, request: HttpServletRequest): DataResponse<AlertLinkData> {
        val id = pathId(alertId)
        val incident = IncidentInputs.parseLink(body)
        incidents.linkAlert(request.getAttribute("ureka.adminUserId") as UUID, id, incident)
        return DataResponse(AlertLinkData(AlertLink(id, incident)), ResponseMeta(requestId(request)))
    }

    private fun read(id: UUID): AlertDetail =
        jdbc.query("SELECT * FROM ops.alerts WHERE alert_id=?", RowMapper { rs, _ -> detail(rs) }, id).firstOrNull() ?: missing()

    private fun detail(rs: ResultSet) = AlertDetail(
        rs.getObject("alert_id", UUID::class.java), rs.getString("fingerprint"), rs.getString("feature"),
        rs.getString("detection_status"), rs.getString("review_status"), rs.getString("review_note"),
        rs.getObject("incident_id", UUID::class.java), rs.getTimestamp("first_detected_at").toInstant(), rs.getTimestamp("signal_ends_at")?.toInstant(),
        rs.getString("title"), rs.getString("environment"), rs.getString("evidence_summary"),
        rs.getTimestamp("last_updated_at").toInstant(), rs.getString("reviewer_ref"),
    )

    private fun counts(): AlertCounts = jdbc.query(
        """SELECT count(*), count(*) FILTER (WHERE review_status='UNREVIEWED'), count(*) FILTER (WHERE review_status='IN_REVIEW'),
            count(*) FILTER (WHERE review_status='REVIEWED'), count(*) FILTER (WHERE detection_status='UNKNOWN'),
            min(first_detected_at) FILTER (WHERE review_status='UNREVIEWED') FROM ops.alerts""",
        RowMapper { rs, _ -> AlertCounts(rs.getInt(1), rs.getInt(2), rs.getInt(3), rs.getInt(4), rs.getInt(5), rs.getTimestamp(6)?.toInstant()) },
    ).first()

    private fun missing(): Nothing = throw ApiProblem(HttpStatus.NOT_FOUND, "COMMON_NOT_FOUND", "찾을 수 없습니다")
    private fun pathId(value: String): UUID = try { IncidentInputs.id(value, "alertId") } catch (_: ApiProblem) { missing() }

    private fun encodeCursor(at: Instant, id: UUID): String =
        Base64.getUrlEncoder().withoutPadding().encodeToString("$at|$id".toByteArray(StandardCharsets.UTF_8))

    private fun decodeCursor(value: String): Pair<Instant, UUID> = try {
        val decoded = String(Base64.getUrlDecoder().decode(value), StandardCharsets.UTF_8).split('|')
        require(decoded.size == 2)
        Instant.parse(decoded[0]) to UUID.fromString(decoded[1])
    } catch (_: RuntimeException) {
        throw ApiProblem(HttpStatus.BAD_REQUEST, "COMMON_INVALID_CURSOR", "잘못된 커서입니다")
    }
}

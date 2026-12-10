package com.ureka.ops

import jakarta.servlet.http.HttpServletRequest
import org.springframework.dao.DataAccessException
import org.springframework.http.HttpStatus
import org.springframework.http.ResponseEntity
import org.springframework.jdbc.core.JdbcTemplate
import org.springframework.jdbc.core.PreparedStatementSetter
import org.springframework.jdbc.core.RowMapper
import org.springframework.web.bind.annotation.ExceptionHandler
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.RestController
import org.springframework.web.bind.annotation.RestControllerAdvice
import java.nio.charset.StandardCharsets
import java.sql.Timestamp
import java.time.Instant
import java.util.Base64
import java.util.UUID

data class IncidentSummary(
    val incidentId: UUID,
    val title: String,
    val status: String,
    val occurredAt: Instant?,
    val recoveredAt: Instant?,
    val features: List<String>,
    val createdAt: Instant,
    val updatedAt: Instant,
    /** 진행 중인 장애인데 연결한 알림이 모두 해제된 경우 true. 화면의 "연결 알림 감지 해제됨" 표시에 쓴다. */
    val linkedAlertsResolved: Boolean,
    /** 이 장애에 연결한 알림 개수. "기존 장애에 연결" 창의 "연결 알림 1건"에 쓴다. */
    val linkedAlertCount: Int,
)

/** 탭 숫자. 목록의 거르는 조건과 상관없이 전체 장애를 센다. */
data class IncidentCounts(val total: Int, val checking: Int, val responding: Int, val recovered: Int)
data class IncidentPage(val items: List<IncidentSummary>, val nextCursor: String?, val counts: IncidentCounts)
data class ResponseMeta(val requestId: String)
data class DataResponse<T>(val data: T, val meta: ResponseMeta)
data class ErrorBody(val code: String, val message: String, val details: List<Any> = emptyList())
data class ErrorResponse(val error: ErrorBody, val meta: ResponseMeta)

class ApiProblem(val status: HttpStatus, val code: String, override val message: String, val details: List<Any> = emptyList()) : RuntimeException(message)

private val validRequestId = Regex("^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")

fun requestId(request: HttpServletRequest): String =
    (request.getAttribute("ureka.requestId") as? String) ?: (
        request.getHeader("X-Request-Id")?.takeIf { validRequestId.matches(it) }
            ?: UUID.randomUUID().toString()
    ).also { request.setAttribute("ureka.requestId", it) }

@RestControllerAdvice
class ApiErrors {
    @ExceptionHandler(ApiProblem::class)
    fun problem(e: ApiProblem, request: HttpServletRequest): ResponseEntity<ErrorResponse> =
        ResponseEntity.status(e.status).body(ErrorResponse(ErrorBody(e.code, e.message, e.details), ResponseMeta(requestId(request))))

    @ExceptionHandler(org.springframework.http.converter.HttpMessageNotReadableException::class)
    fun unreadable(request: HttpServletRequest): ResponseEntity<ErrorResponse> =
        problem(ApiProblem(HttpStatus.BAD_REQUEST, "COMMON_INVALID_INPUT", "입력값을 확인해 주세요", listOf(InputDetail("body", "UNREADABLE"))), request)

    @ExceptionHandler(DataAccessException::class)
    fun database(@Suppress("UNUSED_PARAMETER") e: DataAccessException, request: HttpServletRequest): ResponseEntity<ErrorResponse> =
        ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE).body(
            ErrorResponse(ErrorBody("COMMON_SERVICE_UNAVAILABLE", "일시적으로 사용할 수 없습니다"), ResponseMeta(requestId(request)))
        )
}

@RestController
class IncidentsController(private val jdbc: JdbcTemplate) {
    private data class Cursor(val createdAt: Instant, val id: UUID)
    private data class Row(val summary: IncidentSummary, val createdAt: Instant)

    @GetMapping("/api/admin/v1/incidents")
    fun list(
        @RequestParam(required = false) status: String?,
        @RequestParam(required = false) limit: String?,
        @RequestParam(required = false) cursor: String?,
        request: HttpServletRequest,
    ): DataResponse<IncidentPage> {
        if (status != null && status !in setOf("CHECKING", "RESPONDING", "RECOVERED"))
            throw ApiProblem(HttpStatus.BAD_REQUEST, "COMMON_INVALID_INPUT", "입력값을 확인해 주세요")
        val size = limit?.toIntOrNull() ?: if (limit == null) 20 else null
        if (size == null || size !in 1..100)
            throw ApiProblem(HttpStatus.BAD_REQUEST, "COMMON_INVALID_INPUT", "입력값을 확인해 주세요")
        val after = cursor?.let(::decodeCursor)
        val sql = buildString {
            append(
                """SELECT incident_id, title, status, occurred_at, recovered_at, created_at, updated_at,
                    (SELECT string_agg(f.feature, ',' ORDER BY f.feature) FROM ops.incident_features f WHERE f.incident_id = i.incident_id) AS features,
                    (status <> 'RECOVERED' AND EXISTS (SELECT 1 FROM ops.alerts a WHERE a.incident_id = i.incident_id)
                        AND NOT EXISTS (SELECT 1 FROM ops.alerts a WHERE a.incident_id = i.incident_id AND a.detection_status <> 'RESOLVED')) AS alerts_resolved,
                    (SELECT count(*) FROM ops.alerts a WHERE a.incident_id = i.incident_id) AS alert_count
                    FROM ops.incidents i WHERE 1=1"""
            )
            if (status != null) append(" AND status = ?")
            if (after != null) append(" AND (created_at, incident_id) < (?, ?)")
            append(" ORDER BY created_at DESC, incident_id DESC LIMIT ?")
        }
        val rows = jdbc.query(sql, PreparedStatementSetter { statement ->
            var index = 1
            if (status != null) statement.setString(index++, status)
            if (after != null) {
                statement.setTimestamp(index++, Timestamp.from(after.createdAt))
                statement.setObject(index++, after.id)
            }
            statement.setInt(index, size + 1)
        }, RowMapper { rs, _ ->
            Row(
                IncidentSummary(
                    rs.getObject("incident_id", UUID::class.java), rs.getString("title"), rs.getString("status"),
                    rs.getTimestamp("occurred_at")?.toInstant(), rs.getTimestamp("recovered_at")?.toInstant(),
                    rs.getString("features")?.split(',') ?: emptyList(),
                    rs.getTimestamp("created_at").toInstant(), rs.getTimestamp("updated_at").toInstant(), rs.getBoolean("alerts_resolved"), rs.getInt("alert_count"),
                ),
                rs.getTimestamp("created_at").toInstant(),
            )
        })
        val page = rows.take(size)
        val next = if (rows.size > size) page.last().let { encodeCursor(Cursor(it.createdAt, it.summary.incidentId)) } else null
        val counts = jdbc.query(
            """SELECT count(*), count(*) FILTER (WHERE status='CHECKING'), count(*) FILTER (WHERE status='RESPONDING'),
                count(*) FILTER (WHERE status='RECOVERED') FROM ops.incidents""",
            RowMapper { rs, _ -> IncidentCounts(rs.getInt(1), rs.getInt(2), rs.getInt(3), rs.getInt(4)) },
        ).first()
        return DataResponse(IncidentPage(page.map(Row::summary), next, counts), ResponseMeta(requestId(request)))
    }

    private fun encodeCursor(cursor: Cursor): String = Base64.getUrlEncoder().withoutPadding().encodeToString(
        "${cursor.createdAt}|${cursor.id}".toByteArray(StandardCharsets.UTF_8)
    )

    private fun decodeCursor(value: String): Cursor = try {
        val decoded = String(Base64.getUrlDecoder().decode(value), StandardCharsets.UTF_8).split('|')
        require(decoded.size == 2)
        Cursor(Instant.parse(decoded[0]), UUID.fromString(decoded[1]))
    } catch (_: RuntimeException) {
        throw ApiProblem(HttpStatus.BAD_REQUEST, "COMMON_INVALID_CURSOR", "잘못된 커서입니다")
    }
}


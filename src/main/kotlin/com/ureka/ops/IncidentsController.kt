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
)

data class IncidentPage(val items: List<IncidentSummary>, val nextCursor: String?)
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
            append("SELECT incident_id, title, status, occurred_at, recovered_at, created_at FROM ops.incidents WHERE 1=1")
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
                ),
                rs.getTimestamp("created_at").toInstant(),
            )
        })
        val page = rows.take(size)
        val next = if (rows.size > size) page.last().let { encodeCursor(Cursor(it.createdAt, it.summary.incidentId)) } else null
        return DataResponse(IncidentPage(page.map(Row::summary), next), ResponseMeta(requestId(request)))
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


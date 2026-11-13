package com.ureka.ops

import jakarta.servlet.http.HttpServletRequest
import org.springframework.jdbc.core.JdbcTemplate
import org.springframework.jdbc.core.RowMapper
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.RestController
import java.time.Instant

data class PublicNotice(val message: String, val updatedAt: Instant)
data class PublicNoticeData(val notice: PublicNotice?)

@RestController
class PublicNoticeController(private val jdbc: JdbcTemplate) {
    @GetMapping("/api/admin/v1/public-notice")
    fun get(request: HttpServletRequest): DataResponse<PublicNoticeData> {
        // 공지 본문 외에 장애 제목·영향·운영자 정보는 공개 응답에 포함하지 않는다.
        val notices = jdbc.query(
            """
            SELECT notice_message, updated_at
            FROM ops.incidents
            WHERE notice_status = 'ACTIVE'
            ORDER BY updated_at DESC, incident_id DESC
            LIMIT 1
            """.trimIndent(),
            RowMapper { rs, _ -> PublicNotice(rs.getString("notice_message"), rs.getTimestamp("updated_at").toInstant()) },
        )
        return DataResponse(PublicNoticeData(notices.firstOrNull()), ResponseMeta(requestId(request)))
    }
}

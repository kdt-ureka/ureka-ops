package com.ureka.ops

import com.fasterxml.jackson.databind.JsonNode
import com.fasterxml.jackson.databind.ObjectMapper
import jakarta.servlet.http.HttpServletRequest
import org.springframework.http.HttpStatus
import org.springframework.http.ResponseEntity
import org.springframework.jdbc.core.JdbcTemplate
import org.springframework.jdbc.core.RowCallbackHandler
import org.springframework.jdbc.core.RowMapper
import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.PathVariable
import org.springframework.web.bind.annotation.PatchMapping
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RequestHeader
import org.springframework.web.bind.annotation.RestController
import java.security.MessageDigest
import java.sql.Timestamp
import java.time.Instant
import java.util.UUID

data class UserNotice(val message: String, val active: Boolean)
data class IncidentNote(val noteId: UUID, val text: String, val createdAt: Instant)
data class IncidentDetail(
    val incidentId: UUID, val title: String, val features: List<String>, val impact: String,
    val status: String, val occurredAt: Instant?, val expectedRecoveryAt: Instant?, val recoveredAt: Instant?,
    val userNotice: UserNotice?, val notes: List<IncidentNote>,
)
data class IncidentData(val incident: IncidentDetail)

@RestController
class IncidentWritesController(private val service: IncidentWrites) {
    @PostMapping("/api/admin/v1/incidents")
    fun create(@RequestBody body: JsonNode, @RequestHeader("Idempotency-Key", required = false) key: String?, request: HttpServletRequest): ResponseEntity<DataResponse<IncidentData>> {
        if (key == null) IncidentInputs.invalid("Idempotency-Key", "REQUIRED")
        val parsedKey = IncidentInputs.id(key, "Idempotency-Key")
        val result = service.create(admin(request), parsedKey, IncidentInputs.parse(body, true))
        return ResponseEntity.status(HttpStatus.CREATED).body(DataResponse(result, ResponseMeta(requestId(request))))
    }

    @GetMapping("/api/admin/v1/incidents/{incidentId}")
    fun detail(@PathVariable incidentId: String, request: HttpServletRequest) =
        DataResponse(service.detail(pathId(incidentId)), ResponseMeta(requestId(request)))

    @PatchMapping("/api/admin/v1/incidents/{incidentId}")
    fun edit(@PathVariable incidentId: String, @RequestBody body: JsonNode, request: HttpServletRequest) =
        DataResponse(service.edit(admin(request), pathId(incidentId), IncidentInputs.parse(body, false)), ResponseMeta(requestId(request)))

    private fun admin(request: HttpServletRequest) = request.getAttribute("ureka.adminUserId") as UUID
    private fun pathId(value: String): UUID = try { IncidentInputs.id(value, "incidentId") } catch (_: ApiProblem) {
        throw ApiProblem(HttpStatus.NOT_FOUND, "COMMON_NOT_FOUND", "찾을 수 없습니다")
    }
}

/** 장애·영향 기능·연결·이력·중복 응답은 같은 DB 트랜잭션에서 커밋한다. */
@Service
class IncidentWrites(private val jdbc: JdbcTemplate, private val mapper: ObjectMapper) {
    private val endpoint = "POST /api/admin/v1/incidents"

    @Transactional
    fun create(admin: UUID, key: UUID, input: IncidentInput): IncidentData {
        val keyHash = hash(key.toString())
        // 프로세스가 여러 개여도 같은 관리자·endpoint·키는 순서대로 처리한다.
        jdbc.query("SELECT pg_advisory_xact_lock(hashtextextended(?, 0))", RowCallbackHandler { _ -> }, "$admin:$endpoint:$keyHash")
        val requestHash = hash(mapper.writeValueAsString(input))
        val cached = jdbc.query(
            "SELECT request_hash, response_snapshot::text FROM ops.idempotency_keys WHERE admin_user_id=? AND endpoint_key=? AND key_hash=? AND expires_at>CURRENT_TIMESTAMP FOR UPDATE",
            RowMapper { rs, _ -> rs.getString(1) to rs.getString(2) }, admin, endpoint, keyHash,
        ).firstOrNull()
        if (cached != null) {
            if (cached.first != requestHash) throw ApiProblem(HttpStatus.CONFLICT, "COMMON_IDEMPOTENCY_CONFLICT", "같은 요청 키에 다른 내용이 전달되었습니다.")
            return mapper.readValue(cached.second, IncidentData::class.java)
        }
        jdbc.update("DELETE FROM ops.idempotency_keys WHERE admin_user_id=? AND endpoint_key=? AND key_hash=? AND expires_at<=CURRENT_TIMESTAMP", admin, endpoint, keyHash)
        // 정렬된 알림 ID 순서로 잠가 여러 요청의 연결 경합에서도 한 장애에만 연결한다.
        for (alert in input.alertIds) {
            val linked = jdbc.query("SELECT incident_id FROM ops.alerts WHERE alert_id=? FOR UPDATE", RowMapper { rs, _ -> rs.getObject(1, UUID::class.java) }, alert)
            if (linked.isEmpty()) missing()
            if (linked[0] != null) throw ApiProblem(HttpStatus.CONFLICT, "ADMIN_ALERT_ALREADY_LINKED", "이미 연결된 알림입니다")
        }
        val id = UUID.randomUUID()
        jdbc.update(
            """INSERT INTO ops.incidents (incident_id,title,impact,occurred_at,expected_recovery_at,notice_status,notice_message)
                VALUES (?,?,?,?,?,?,?)""", id, input.title, input.impact, stamp(input.occurredAt), stamp(input.expectedRecoveryAt),
            if (input.userNotice?.active == true) "ACTIVE" else "NONE", input.userNotice?.message,
        )
        replaceFeatures(id, input.features!!)
        timeline(id, admin, "STATUS", "장애 등록", mapOf("status" to "CHECKING"))
        for (alert in input.alertIds) {
            jdbc.update("UPDATE ops.alerts SET incident_id=?,last_updated_at=CURRENT_TIMESTAMP WHERE alert_id=?", id, alert)
            timeline(id, admin, "LINK", "알림 연결", mapOf("alertId" to alert.toString()))
        }
        val result = read(id)
        jdbc.update(
            """INSERT INTO ops.idempotency_keys
                (idempotency_id,admin_user_id,endpoint_key,key_hash,request_hash,status,result_ref,http_status,response_snapshot,expires_at)
                VALUES (?,?,?,?,?,'COMPLETED',?::jsonb,201,?::jsonb,CURRENT_TIMESTAMP+INTERVAL '24 hours')""",
            UUID.randomUUID(), admin, endpoint, keyHash, requestHash,
            mapper.writeValueAsString(mapOf("incident_id" to id.toString())), mapper.writeValueAsString(result),
        )
        return result
    }

    @Transactional(readOnly = true, isolation = org.springframework.transaction.annotation.Isolation.REPEATABLE_READ)
    fun detail(id: UUID): IncidentData = read(id)

    @Transactional
    fun edit(admin: UUID, id: UUID, input: IncidentInput): IncidentData {
        val row = jdbc.query("SELECT status,notice_status FROM ops.incidents WHERE incident_id=? FOR UPDATE", RowMapper { rs, _ -> rs.getString(1) to rs.getString(2) }, id).firstOrNull() ?: missing()
        if (row.first == "RECOVERED") throw ApiProblem(HttpStatus.CONFLICT, "ADMIN_INCIDENT_CLOSED", "종료된 장애입니다")
        val sets = mutableListOf<String>()
        val args = mutableListOf<Any?>()
        fun put(column: String, value: Any?) { sets += "$column=?"; args += value }
        if ("title" in input.fields) put("title", input.title)
        if ("impact" in input.fields) put("impact", input.impact)
        if ("occurredAt" in input.fields) put("occurred_at", stamp(input.occurredAt))
        if ("expectedRecoveryAt" in input.fields) put("expected_recovery_at", stamp(input.expectedRecoveryAt))
        input.userNotice?.let { notice ->
            put("notice_message", notice.message)
            put("notice_status", if (notice.active) "ACTIVE" else if (row.second in setOf("ACTIVE", "ENDED")) "ENDED" else "NONE")
        }
        // features만 바뀌어도 서버 갱신 시각과 변경 이력을 남긴다.
        sets += "updated_at=CURRENT_TIMESTAMP"
        args += id
        jdbc.update("UPDATE ops.incidents SET ${sets.joinToString(",")} WHERE incident_id=?", *args.toTypedArray())
        input.features?.let { replaceFeatures(id, it) }
        timeline(id, admin, "EDIT", "장애 내용 수정", mapOf("changedFields" to input.fields.sorted()))
        return read(id)
    }

    private fun read(id: UUID): IncidentData {
        val details = jdbc.query(
            "SELECT * FROM ops.incidents WHERE incident_id=?",
            RowMapper { rs, _ ->
                IncidentDetail(
                    id, rs.getString("title"), emptyList(), rs.getString("impact"), rs.getString("status"),
                    rs.getTimestamp("occurred_at")?.toInstant(), rs.getTimestamp("expected_recovery_at")?.toInstant(), rs.getTimestamp("recovered_at")?.toInstant(),
                    if (rs.getString("notice_message") == null && rs.getString("notice_status") in setOf("UNKNOWN", "NONE")) null
                    else UserNotice(rs.getString("notice_message") ?: "", rs.getString("notice_status") == "ACTIVE"), emptyList(),
                )
            }, id,
        ).firstOrNull() ?: missing()
        val features = jdbc.query("SELECT feature FROM ops.incident_features WHERE incident_id=? ORDER BY feature", RowMapper { rs, _ -> rs.getString(1) }, id)
        val notes = jdbc.query("SELECT entry_id,text,created_at FROM ops.incident_timeline WHERE incident_id=? AND type='NOTE' ORDER BY created_at,entry_id", RowMapper { rs, _ -> IncidentNote(rs.getObject(1, UUID::class.java), rs.getString(2), rs.getTimestamp(3).toInstant()) }, id)
        return IncidentData(details.copy(features = features, notes = notes))
    }

    private fun replaceFeatures(id: UUID, features: List<String>) {
        jdbc.update("DELETE FROM ops.incident_features WHERE incident_id=?", id)
        features.forEach { jdbc.update("INSERT INTO ops.incident_features (incident_id,feature) VALUES (?,?)", id, it) }
    }

    private fun timeline(id: UUID, admin: UUID, type: String, text: String, details: Any) {
        jdbc.update("INSERT INTO ops.incident_timeline (entry_id,incident_id,type,author_user_id,author_ref,text,details) VALUES (?,?,?,?,?,?,?::jsonb)",
            UUID.randomUUID(), id, type, admin, admin.toString(), text, mapper.writeValueAsString(details))
    }

    private fun stamp(value: Instant?): Timestamp? = value?.let(Timestamp::from)
    private fun hash(value: String): String = MessageDigest.getInstance("SHA-256").digest(value.toByteArray(Charsets.UTF_8)).joinToString("") { "%02x".format(it) }
    private fun missing(): Nothing = throw ApiProblem(HttpStatus.NOT_FOUND, "COMMON_NOT_FOUND", "찾을 수 없습니다")
}

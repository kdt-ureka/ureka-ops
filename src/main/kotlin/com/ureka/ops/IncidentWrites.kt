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
/** 장애에 연결한 알림 한 줄. */
data class LinkedAlert(
    val alertId: UUID, val title: String, val feature: String, val detectionStatus: String, val reviewStatus: String,
    val firedAt: Instant, val resolvedAt: Instant?,
)
/** 변경 이력 한 줄. type은 NOTE(메모)·STATUS(등록, 대응 상황)·EDIT(내용 수정)·LINK(알림 연결). */
data class TimelineEntry(val entryId: UUID, val type: String, val author: String, val text: String, val createdAt: Instant)
// 새 칸에 기본값을 둔 이유: 장애 등록의 중복 요청 응답은 DB에 저장해 둔 예전 모양을 다시 읽는다.
data class IncidentDetail(
    val incidentId: UUID, val title: String, val features: List<String>, val impact: String,
    val status: String, val occurredAt: Instant?, val expectedRecoveryAt: Instant?, val recoveredAt: Instant?,
    val userNotice: UserNotice?, val notes: List<IncidentNote>,
    val noticeStatus: String? = null, val createdAt: Instant? = null, val updatedAt: Instant? = null,
    val recoveryNote: String? = null, val alerts: List<LinkedAlert> = emptyList(), val timeline: List<TimelineEntry> = emptyList(),
)
data class IncidentData(val incident: IncidentDetail)
data class IncidentProgress(val incidentId: UUID, val status: String, val notes: List<IncidentNote>)
data class IncidentProgressData(val incident: IncidentProgress)
data class IncidentRecovery(val incidentId: UUID, val status: String, val recoveredAt: Instant)
data class IncidentRecoveryData(val incident: IncidentRecovery)
data class NoteData(val note: IncidentNote)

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

    @PatchMapping("/api/admin/v1/incidents/{incidentId}/status")
    fun status(@PathVariable incidentId: String, @RequestBody body: JsonNode, request: HttpServletRequest) =
        DataResponse(service.changeStatus(admin(request), pathId(incidentId), IncidentInputs.parseStatus(body)), ResponseMeta(requestId(request)))

    @PostMapping("/api/admin/v1/incidents/{incidentId}/recovery")
    fun recovery(@PathVariable incidentId: String, @RequestBody body: JsonNode, request: HttpServletRequest) =
        DataResponse(service.recover(admin(request), pathId(incidentId), IncidentInputs.parseRecovery(body, Instant.now())), ResponseMeta(requestId(request)))

    @PostMapping("/api/admin/v1/incidents/{incidentId}/notes")
    fun note(@PathVariable incidentId: String, @RequestBody body: JsonNode, request: HttpServletRequest): ResponseEntity<DataResponse<NoteData>> =
        ResponseEntity.status(HttpStatus.CREATED).body(
            DataResponse(service.addNote(admin(request), pathId(incidentId), IncidentInputs.parseNote(body)), ResponseMeta(requestId(request)))
        )

    private fun admin(request: HttpServletRequest) = request.getAttribute("ureka.admin") as Admin
    private fun pathId(value: String): UUID = try { IncidentInputs.id(value, "incidentId") } catch (_: ApiProblem) {
        throw ApiProblem(HttpStatus.NOT_FOUND, "COMMON_NOT_FOUND", "찾을 수 없습니다")
    }
}

/** 장애·영향 기능·연결·이력·중복 응답은 같은 DB 트랜잭션에서 커밋한다. */
@Service
class IncidentWrites(private val jdbc: JdbcTemplate, private val mapper: ObjectMapper) {
    private val endpoint = "POST /api/admin/v1/incidents"

    @Transactional
    fun create(admin: Admin, key: UUID, input: IncidentInput): IncidentData {
        val keyHash = hash(key.toString())
        // 프로세스가 여러 개여도 같은 관리자·endpoint·키는 순서대로 처리한다.
        jdbc.query("SELECT pg_advisory_xact_lock(hashtextextended(?, 0))", RowCallbackHandler { _ -> }, "${admin.id}:$endpoint:$keyHash")
        val requestHash = hash(mapper.writeValueAsString(input))
        val cached = jdbc.query(
            "SELECT request_hash, response_snapshot::text FROM ops.idempotency_keys WHERE admin_user_id=? AND endpoint_key=? AND key_hash=? AND expires_at>CURRENT_TIMESTAMP FOR UPDATE",
            RowMapper { rs, _ -> rs.getString(1) to rs.getString(2) }, admin.id, endpoint, keyHash,
        ).firstOrNull()
        if (cached != null) {
            if (cached.first != requestHash) throw ApiProblem(HttpStatus.CONFLICT, "COMMON_IDEMPOTENCY_CONFLICT", "같은 요청 키에 다른 내용이 전달되었습니다.")
            return mapper.readValue(cached.second, IncidentData::class.java)
        }
        jdbc.update("DELETE FROM ops.idempotency_keys WHERE admin_user_id=? AND endpoint_key=? AND key_hash=? AND expires_at<=CURRENT_TIMESTAMP", admin.id, endpoint, keyHash)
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
            input.userNotice?.status ?: if (input.userNotice?.active == true) "ACTIVE" else "NONE", input.userNotice?.message,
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
            UUID.randomUUID(), admin.id, endpoint, keyHash, requestHash,
            mapper.writeValueAsString(mapOf("incident_id" to id.toString())), mapper.writeValueAsString(result),
        )
        return result
    }

    @Transactional(readOnly = true, isolation = org.springframework.transaction.annotation.Isolation.REPEATABLE_READ)
    fun detail(id: UUID): IncidentData = read(id)

    @Transactional
    fun edit(admin: Admin, id: UUID, input: IncidentInput): IncidentData {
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
            put("notice_status", notice.status ?: if (notice.active) "ACTIVE" else if (row.second in setOf("ACTIVE", "ENDED")) "ENDED" else "NONE")
        }
        // features만 바뀌어도 서버 갱신 시각과 변경 이력을 남긴다.
        sets += "updated_at=CURRENT_TIMESTAMP"
        args += id
        jdbc.update("UPDATE ops.incidents SET ${sets.joinToString(",")} WHERE incident_id=?", *args.toTypedArray())
        input.features?.let { replaceFeatures(id, it) }
        timeline(id, admin, "EDIT", "장애 내용 수정", mapOf("changedFields" to input.fields.sorted()))
        return read(id)
    }

    /** API-OPS-010. 확인 중 ↔ 대응 중만 오간다. 같은 상태를 다시 보내면 상태 이력은 남기지 않는다. */
    @Transactional
    fun changeStatus(admin: Admin, id: UUID, input: StatusInput): IncidentProgressData {
        val current = lockOpen(id).first
        if (current != input.status) {
            jdbc.update("UPDATE ops.incidents SET status=?,updated_at=CURRENT_TIMESTAMP WHERE incident_id=?", input.status, id)
            timeline(id, admin, "STATUS", "대응 상황 변경", mapOf("from" to current, "to" to input.status))
        }
        input.note?.let { timeline(id, admin, "NOTE", it, emptyMap<String, Any>()) }
        return IncidentProgressData(IncidentProgress(id, input.status, notes(id)))
    }

    /**
     * API-OPS-011. 종료는 여기서만 한다.
     * 안내 현황(noticeStatus)을 같이 보내면 그 값으로 적는다. 안 보내면, 종료 뒤에는 수정(009)이 막히므로 켜 둔 공지를 같이 끝낸다.
     */
    @Transactional
    fun recover(admin: Admin, id: UUID, input: RecoveryInput): IncidentRecoveryData {
        val (current, notice) = lockOpen(id)
        jdbc.update(
            """UPDATE ops.incidents SET status='RECOVERED',recovered_at=?,recovery_note=?,confirmed_by_user_id=?,confirmed_by_ref=?,
                closed_recorded_at=CURRENT_TIMESTAMP,retain_until=CURRENT_TIMESTAMP+INTERVAL '1 year',
                notice_status=COALESCE(?,CASE WHEN notice_status='ACTIVE' THEN 'ENDED' ELSE notice_status END),updated_at=CURRENT_TIMESTAMP
                WHERE incident_id=?""", stamp(input.recoveredAt), input.note, admin.id, admin.ref, input.noticeStatus, id,
        )
        timeline(id, admin, "STATUS", "복구 확인", mapOf(
            "from" to current, "to" to "RECOVERED", "recoveredAt" to input.recoveredAt.toString(), "noticeEnded" to (notice == "ACTIVE"), "noticeStatus" to (input.noticeStatus ?: if (notice == "ACTIVE") "ENDED" else notice),
        ))
        timeline(id, admin, "NOTE", input.note, emptyMap<String, Any>())
        return IncidentRecoveryData(IncidentRecovery(id, "RECOVERED", input.recoveredAt))
    }

    /** API-OPS-012. 종료한 장애에도 메모는 남길 수 있다. 그때는 보관 기한을 새 메모 기준 1년 뒤로 늘린다. */
    @Transactional
    fun addNote(admin: Admin, id: UUID, text: String): NoteData {
        val status = jdbc.query("SELECT status FROM ops.incidents WHERE incident_id=? FOR UPDATE", RowMapper { rs, _ -> rs.getString(1) }, id).firstOrNull() ?: missing()
        val note = timeline(id, admin, "NOTE", text, emptyMap<String, Any>())
        if (status == "RECOVERED")
            jdbc.update("UPDATE ops.incidents SET retain_until=GREATEST(COALESCE(retain_until,CURRENT_TIMESTAMP),CURRENT_TIMESTAMP+INTERVAL '1 year') WHERE incident_id=?", id)
        return NoteData(note)
    }

    /** API-OPS-004. 알림 하나는 장애 하나에만 붙는다. 같은 연결을 다시 보내면 그대로 성공한다. 잠금 순서는 등록과 같이 알림 → 장애. */
    @Transactional
    fun linkAlert(admin: Admin, alert: UUID, id: UUID) {
        val linked = jdbc.query("SELECT incident_id FROM ops.alerts WHERE alert_id=? FOR UPDATE", RowMapper { rs, _ -> rs.getObject(1, UUID::class.java) }, alert)
        if (linked.isEmpty()) missing()
        lockOpen(id)
        if (linked[0] == id) return
        if (linked[0] != null) throw ApiProblem(HttpStatus.CONFLICT, "ADMIN_ALERT_ALREADY_LINKED", "이미 연결된 알림입니다")
        jdbc.update("UPDATE ops.alerts SET incident_id=?,last_updated_at=CURRENT_TIMESTAMP WHERE alert_id=?", id, alert)
        timeline(id, admin, "LINK", "알림 연결", mapOf("alertId" to alert.toString()))
    }

    /** 행을 잠그고 (상태, 공지 상태)를 돌려준다. 없으면 404, 종료했으면 409. */
    private fun lockOpen(id: UUID): Pair<String, String> {
        val row = jdbc.query("SELECT status,notice_status FROM ops.incidents WHERE incident_id=? FOR UPDATE", RowMapper { rs, _ -> rs.getString(1) to rs.getString(2) }, id).firstOrNull() ?: missing()
        if (row.first == "RECOVERED") throw ApiProblem(HttpStatus.CONFLICT, "ADMIN_INCIDENT_CLOSED", "종료된 장애입니다")
        return row
    }

    private fun notes(id: UUID): List<IncidentNote> = jdbc.query(
        "SELECT entry_id,text,created_at FROM ops.incident_timeline WHERE incident_id=? AND type='NOTE' ORDER BY created_at,entry_id",
        RowMapper { rs, _ -> IncidentNote(rs.getObject(1, UUID::class.java), rs.getString(2), rs.getTimestamp(3).toInstant()) }, id,
    )

    private fun read(id: UUID): IncidentData {
        val details = jdbc.query(
            "SELECT * FROM ops.incidents WHERE incident_id=?",
            RowMapper { rs, _ ->
                IncidentDetail(
                    id, rs.getString("title"), emptyList(), rs.getString("impact"), rs.getString("status"),
                    rs.getTimestamp("occurred_at")?.toInstant(), rs.getTimestamp("expected_recovery_at")?.toInstant(), rs.getTimestamp("recovered_at")?.toInstant(),
                    if (rs.getString("notice_message") == null && rs.getString("notice_status") in setOf("UNKNOWN", "NONE")) null
                    else UserNotice(rs.getString("notice_message") ?: "", rs.getString("notice_status") == "ACTIVE"), emptyList(),
                    rs.getString("notice_status"), rs.getTimestamp("created_at").toInstant(), rs.getTimestamp("updated_at").toInstant(),
                    rs.getString("recovery_note"),
                )
            }, id,
        ).firstOrNull() ?: missing()
        val features = jdbc.query("SELECT feature FROM ops.incident_features WHERE incident_id=? ORDER BY feature", RowMapper { rs, _ -> rs.getString(1) }, id)
        val alerts = jdbc.query(
            "SELECT alert_id,title,feature,detection_status,review_status,first_detected_at,signal_ends_at FROM ops.alerts WHERE incident_id=? ORDER BY first_detected_at DESC,alert_id DESC",
            RowMapper { rs, _ ->
                LinkedAlert(
                    rs.getObject(1, UUID::class.java), rs.getString(2), rs.getString(3), rs.getString(4), rs.getString(5),
                    rs.getTimestamp(6).toInstant(), rs.getTimestamp(7)?.toInstant(),
                )
            }, id,
        )
        // 최근 일이 위로 온다.
        val timeline = jdbc.query(
            "SELECT entry_id,type,author_ref,text,created_at FROM ops.incident_timeline WHERE incident_id=? ORDER BY created_at DESC,entry_id DESC",
            RowMapper { rs, _ -> TimelineEntry(rs.getObject(1, UUID::class.java), rs.getString(2), rs.getString(3), rs.getString(4), rs.getTimestamp(5).toInstant()) }, id,
        )
        return IncidentData(details.copy(features = features, notes = notes(id), alerts = alerts, timeline = timeline))
    }

    private fun replaceFeatures(id: UUID, features: List<String>) {
        jdbc.update("DELETE FROM ops.incident_features WHERE incident_id=?", id)
        features.forEach { jdbc.update("INSERT INTO ops.incident_features (incident_id,feature) VALUES (?,?)", id, it) }
    }

    private fun timeline(id: UUID, admin: Admin, type: String, text: String, details: Any): IncidentNote {
        val entry = UUID.randomUUID()
        // 한 요청에서 상태 이력과 메모를 같이 남겨도 순서가 지켜지도록 트랜잭션 시작 시각 대신 실제 시각을 쓴다.
        val createdAt = jdbc.queryForObject(
            "INSERT INTO ops.incident_timeline (entry_id,incident_id,type,author_user_id,author_ref,text,details,created_at) VALUES (?,?,?,?,?,?,?::jsonb,clock_timestamp()) RETURNING created_at",
            Timestamp::class.java, entry, id, type, admin.id, admin.ref, text, mapper.writeValueAsString(details),
        )!!
        return IncidentNote(entry, text, createdAt.toInstant())
    }

    private fun stamp(value: Instant?): Timestamp? = value?.let(Timestamp::from)
    private fun hash(value: String): String = MessageDigest.getInstance("SHA-256").digest(value.toByteArray(Charsets.UTF_8)).joinToString("") { "%02x".format(it) }
    private fun missing(): Nothing = throw ApiProblem(HttpStatus.NOT_FOUND, "COMMON_NOT_FOUND", "찾을 수 없습니다")
}

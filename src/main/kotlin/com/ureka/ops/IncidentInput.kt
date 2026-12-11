package com.ureka.ops

import com.fasterxml.jackson.databind.JsonNode
import org.springframework.http.HttpStatus
import java.text.Normalizer
import java.time.Instant
import java.time.OffsetDateTime
import java.util.UUID

data class InputDetail(val field: String, val reason: String)
/** status는 안내 현황 4가지(UNKNOWN·NONE·ACTIVE·ENDED)를 직접 고를 때만 온다. 없으면 active로 정한다. */
data class NoticeInput(val message: String?, val active: Boolean, val status: String? = null)
data class IncidentInput(
    val fields: Set<String>,
    val title: String? = null,
    val features: List<String>? = null,
    val impact: String? = null,
    val occurredAt: Instant? = null,
    val expectedRecoveryAt: Instant? = null,
    val userNotice: NoticeInput? = null,
    val alertIds: List<UUID> = emptyList(),
)

data class StatusInput(val status: String, val note: String?)
data class RecoveryInput(val recoveredAt: Instant, val note: String, val noticeStatus: String? = null)
data class ReviewInput(val status: String, val reason: String?)

/** JSON의 숫자/boolean을 문자열로 바꾸지 않고 공통 Validation 기준을 적용한다. */
object IncidentInputs {
    private val editable = setOf("title", "features", "impact", "occurredAt", "expectedRecoveryAt", "userNotice")
    private val features = setOf("SYSTEM_REC", "CUSTOM_REC_CHAT", "CUSTOM_PERSONA_CREATE", "CHAT_HISTORY", "SEARCH", "SYSTEM_CHAT", "AUTH")
    private val noticeStatuses = setOf("UNKNOWN", "NONE", "ACTIVE", "ENDED")
    private val uuid = Regex("[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")

    fun invalid(field: String, reason: String = "INVALID_FORMAT"): Nothing =
        throw ApiProblem(HttpStatus.BAD_REQUEST, "COMMON_INVALID_INPUT", "입력값을 확인해 주세요", listOf(InputDetail(field, reason)))

    fun id(value: String, field: String): UUID {
        if (!uuid.matches(value)) invalid(field)
        return UUID.fromString(value)
    }

    fun parse(body: JsonNode, create: Boolean): IncidentInput {
        if (!body.isObject) invalid("body")
        val names = body.fieldNames().asSequence().toSet()
        val allowed = if (create) editable + "alertIds" else editable
        names.firstOrNull { it !in allowed }?.let { invalid(it, "UNKNOWN_FIELD") }
        if (!create && names.isEmpty()) invalid("body", "REQUIRED")
        if (create) for (field in listOf("title", "features", "impact", "occurredAt", "expectedRecoveryAt")) {
            if (field !in names) invalid(field, "REQUIRED")
        }
        val selected = if ("features" in names) {
            val array = body["features"]
            if (!array.isArray || array.isEmpty) invalid("features")
            val values = array.map { if (!it.isTextual || it.textValue() !in features) invalid("features") else it.textValue() }
            if (values.distinct().size != values.size) invalid("features", "DUPLICATE")
            values.sorted()
        } else null
        val notice = if ("userNotice" in names) {
            val node = body["userNotice"]
            if (!node.isObject) invalid("userNotice")
            node.fieldNames().asSequence().firstOrNull { it !in setOf("message", "active", "status") }?.let { invalid("userNotice.$it", "UNKNOWN_FIELD") }
            // active(켜짐/꺼짐)나 status(4가지) 중 하나는 있어야 한다. 둘 다 오면 서로 맞아야 한다.
            val status = node["status"]?.let { if (!it.isTextual || it.textValue() !in noticeStatuses) invalid("userNotice.status") else it.textValue() }
            if (node.has("active") && !node["active"].isBoolean) invalid("userNotice.active")
            if (!node.has("active") && status == null) invalid("userNotice.active", "REQUIRED")
            val active = node["active"]?.booleanValue() ?: (status == "ACTIVE")
            if (status != null && active != (status == "ACTIVE")) invalid("userNotice.status", "MISMATCH")
            val message = node["message"]?.let { text(it, "userNotice.message", if (active) 1 else 0, 500, true) }
            if (active && message.isNullOrEmpty()) invalid("userNotice.message", "REQUIRED")
            NoticeInput(message, active, status)
        } else null
        val alerts = if ("alertIds" in names) {
            val array = body["alertIds"]
            if (!array.isArray || array.size() > 50) invalid("alertIds")
            val values = array.map { if (!it.isTextual) invalid("alertIds") else id(it.textValue(), "alertIds") }
            if (values.distinct().size != values.size) invalid("alertIds", "DUPLICATE")
            values.sortedBy(UUID::toString)
        } else emptyList()
        return IncidentInput(
            names.sorted().toSet(),
            body["title"]?.let { text(it, "title", 1, 100, false) }, selected,
            body["impact"]?.let { text(it, "impact", 1, 2000, true) },
            body["occurredAt"]?.let { time(it, "occurredAt") },
            body["expectedRecoveryAt"]?.let { time(it, "expectedRecoveryAt") }, notice, alerts,
        )
    }

    /** API-OPS-010. RECOVERED는 복구 확인 API(011)로만 들어가므로 여기서는 받지 않는다. */
    fun parseStatus(body: JsonNode): StatusInput {
        only(body, setOf("status", "note"))
        val status = body["status"] ?: invalid("status", "REQUIRED")
        if (!status.isTextual || status.textValue() !in setOf("CHECKING", "RESPONDING")) invalid("status")
        return StatusInput(status.textValue(), body["note"]?.let { text(it, "note", 1, 2000, true) })
    }

    /** API-OPS-011. 복구 확인 시각은 서버의 현재 시각보다 뒤일 수 없다. */
    fun parseRecovery(body: JsonNode, now: Instant): RecoveryInput {
        only(body, setOf("recoveredAt", "note", "noticeStatus"))
        // 종료 뒤에는 장애 내용을 고칠 수 없다. "안내 중"으로 닫으면 사용자 화면 공지를 끌 방법이 없어 받지 않는다.
        val noticeStatus = body["noticeStatus"]?.let {
            if (!it.isTextual || it.textValue() !in noticeStatuses - "ACTIVE") invalid("noticeStatus") else it.textValue()
        }
        val recoveredAt = time(body["recoveredAt"] ?: invalid("recoveredAt", "REQUIRED"), "recoveredAt") ?: invalid("recoveredAt", "REQUIRED")
        if (recoveredAt.isAfter(now)) invalid("recoveredAt", "FUTURE")
        return RecoveryInput(recoveredAt, text(body["note"] ?: invalid("note", "REQUIRED"), "note", 1, 2000, true), noticeStatus)
    }

    /** API-OPS-012. */
    fun parseNote(body: JsonNode): String {
        only(body, setOf("text"))
        return text(body["text"] ?: invalid("text", "REQUIRED"), "text", 1, 2000, true)
    }

    /** API-OPS-003. 확인 완료(REVIEWED)로 닫을 때는 사유가 꼭 있어야 한다. */
    fun parseReview(body: JsonNode): ReviewInput {
        only(body, setOf("status", "reason"))
        val status = body["status"] ?: invalid("status", "REQUIRED")
        if (!status.isTextual || status.textValue() !in setOf("IN_REVIEW", "REVIEWED")) invalid("status")
        val reason = body["reason"]?.let { text(it, "reason", 1, 2000, true) }
        if (status.textValue() == "REVIEWED" && reason == null) invalid("reason", "REQUIRED")
        return ReviewInput(status.textValue(), reason)
    }

    /** API-OPS-004. */
    fun parseLink(body: JsonNode): UUID {
        only(body, setOf("incidentId"))
        val node = body["incidentId"] ?: invalid("incidentId", "REQUIRED")
        if (!node.isTextual) invalid("incidentId")
        return id(node.textValue(), "incidentId")
    }

    private fun only(body: JsonNode, allowed: Set<String>) {
        if (!body.isObject) invalid("body")
        body.fieldNames().asSequence().firstOrNull { it !in allowed }?.let { invalid(it, "UNKNOWN_FIELD") }
    }

    private fun text(node: JsonNode, field: String, min: Int, max: Int, newline: Boolean): String {
        if (!node.isTextual) invalid(field)
        val raw = node.textValue()
        var index = 0
        while (index < raw.length) {
            val c = raw[index]
            if (Character.isHighSurrogate(c)) {
                if (index + 1 >= raw.length || !Character.isLowSurrogate(raw[index + 1])) invalid(field)
                index += 2
            } else {
                if (Character.isLowSurrogate(c)) invalid(field)
                index++
            }
        }
        if (raw.any { (it.isISOControl() && !(newline && it in "\r\n")) || (!newline && it in "\u2028\u2029") }) invalid(field)
        val value = Normalizer.normalize(raw, Normalizer.Form.NFC).trim()
        if (value.codePointCount(0, value.length) !in min..max) invalid(field, "LENGTH")
        return value
    }

    private fun time(node: JsonNode, field: String): Instant? {
        if (node.isNull) return null
        if (!node.isTextual) invalid(field)
        return try { OffsetDateTime.parse(node.textValue()).toInstant() } catch (_: RuntimeException) { invalid(field) }
    }
}

package com.ureka.ops

import com.fasterxml.jackson.databind.ObjectMapper
import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.crypto.RSASSAVerifier
import com.nimbusds.jwt.SignedJWT
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.springframework.beans.factory.annotation.Value
import org.springframework.http.HttpStatus
import org.springframework.http.MediaType
import org.springframework.stereotype.Component
import org.springframework.web.servlet.HandlerInterceptor
import org.springframework.web.servlet.config.annotation.InterceptorRegistry
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer
import org.springframework.context.annotation.Configuration
import java.security.KeyFactory
import java.security.interfaces.RSAPublicKey
import java.security.spec.X509EncodedKeySpec
import java.time.Instant
import java.util.Base64
import java.util.UUID

/** 공개키와 필수 클레임은 JWT·actor 계약에 따라 검사한다. auth의 Redis는 조회하지 않는다. */
@Component
class AdminAccess(
    @Value("\${ureka.security.jwt-public-key:}") configuredPublicKey: String,
    private val mapper: ObjectMapper,
) : HandlerInterceptor {
    // 잘못된 설정은 요청별 인증 실패와 구별한다. 공개키는 한 번만 파싱한다.
    private val publicKey: RSAPublicKey? = runCatching {
        val keyBytes = Base64.getDecoder().decode(
            configuredPublicKey.lineSequence().filterNot { it.startsWith("-----") }.joinToString("").trim()
        )
        KeyFactory.getInstance("RSA").generatePublic(X509EncodedKeySpec(keyBytes)) as RSAPublicKey
    }.getOrNull()

    override fun preHandle(request: HttpServletRequest, response: HttpServletResponse, handler: Any): Boolean {
        // API-OPS-013만 공개한다. 같은 경로의 쓰기 요청과 다른 관리자 API는 계속 검증한다.
        if (request.method == "GET" && request.requestURI == request.contextPath + "/api/admin/v1/public-notice") return true

        val header = request.getHeader("Authorization")
        val token = header?.let { Regex("^Bearer (\\S+)$", RegexOption.IGNORE_CASE).matchEntire(it)?.groupValues?.get(1) }
        if (token == null) return reject(response, request, HttpStatus.UNAUTHORIZED, "AUTH_UNAUTHORIZED", "로그인이 필요합니다")
        val key = publicKey
            ?: return reject(response, request, HttpStatus.SERVICE_UNAVAILABLE, "COMMON_SERVICE_UNAVAILABLE", "일시적으로 사용할 수 없습니다")

        val raw = try {
            val jwt = SignedJWT.parse(token)
            if (jwt.header.algorithm != JWSAlgorithm.RS256 || !jwt.verify(RSASSAVerifier(key))) null
            else jwt.payload.toJSONObject()
        } catch (_: Exception) { null }
        if (raw == null) return reject(response, request, HttpStatus.UNAUTHORIZED, "AUTH_UNAUTHORIZED", "로그인이 필요합니다")

        val subject = raw["sub"] as? String
        val actorId = raw["actor_id"] as? String
        val type = raw["typ"] as? String
        val issuedAt = raw["iat"] as? Number
        val expiresAt = raw["exp"] as? Number
        val validClaims = raw["iss"] == "ureka-auth" &&
            subject?.isUuid() == true && actorId?.isUuid() == true &&
            (type == "access" || type == "guest") &&
            issuedAt?.isIntegralSeconds() == true && expiresAt?.isIntegralSeconds() == true &&
            (type != "access" || (raw["fid"] as? String)?.isUuid() == true) &&
            (type != "guest" || subject == actorId)
        if (!validClaims) return reject(response, request, HttpStatus.UNAUTHORIZED, "AUTH_UNAUTHORIZED", "로그인이 필요합니다")
        if (expiresAt!!.toLong() <= Instant.now().epochSecond)
            return reject(response, request, HttpStatus.UNAUTHORIZED, "AUTH_TOKEN_EXPIRED", "토큰이 만료되었습니다")
        if (type == "guest") return reject(response, request, HttpStatus.FORBIDDEN, "AUTH_FORBIDDEN", "권한이 없습니다")

        val roles = raw["roles"] as? List<*>
        if (roles == null || !roles.all { it is String } || "ADMIN" !in roles)
            return reject(response, request, HttpStatus.FORBIDDEN, "AUTH_FORBIDDEN", "권한이 없습니다")
        // 관리자 토큰에는 username(관리자 아이디)이 있다. 없는 토큰(관리자 로그인 전에 발급된 것)은 번호로 대신한다.
        val username = (raw["username"] as? String)?.takeIf { it.isNotBlank() && it.length <= 64 }
        request.setAttribute("ureka.admin", Admin(UUID.fromString(subject), username ?: subject!!))
        return true
    }

    private fun String.isUuid(): Boolean = try { UUID.fromString(this); true } catch (_: IllegalArgumentException) { false }
    private fun Number.isIntegralSeconds(): Boolean = this is Long || this is Int

    private fun reject(response: HttpServletResponse, request: HttpServletRequest, status: HttpStatus, code: String, message: String): Boolean {
        response.status = status.value()
        response.contentType = MediaType.APPLICATION_JSON_VALUE
        response.characterEncoding = Charsets.UTF_8.name()
        response.writer.write(mapper.writeValueAsString(ErrorResponse(ErrorBody(code, message), ResponseMeta(requestId(request)))))
        return false
    }
}

/** id는 DB의 *_user_id 칸에, ref는 화면에 보일 "누가" 칸(*_ref)에 쓴다. */
data class Admin(val id: UUID, val ref: String)

@Configuration
class AdminAccessConfiguration(private val adminAccess: AdminAccess) : WebMvcConfigurer {
    override fun addInterceptors(registry: InterceptorRegistry) {
        registry.addInterceptor(adminAccess).addPathPatterns("/api/admin/**")
    }
}


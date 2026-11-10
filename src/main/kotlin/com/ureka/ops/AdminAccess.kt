package com.ureka.ops

import com.fasterxml.jackson.databind.ObjectMapper
import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.crypto.RSASSAVerifier
import com.nimbusds.jwt.SignedJWT
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.springframework.core.env.Environment
import org.springframework.dao.DataAccessException
import org.springframework.data.redis.core.StringRedisTemplate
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

/** auth의 역할 클레임 계약이 반영되기 전까지 roles 배열만 허용한다. 역할이 없으면 거부한다. */
@Component
class AdminAccess(
    private val environment: Environment,
    private val redis: StringRedisTemplate,
    private val mapper: ObjectMapper,
) : HandlerInterceptor {
    override fun preHandle(request: HttpServletRequest, response: HttpServletResponse, handler: Any): Boolean {
        val header = request.getHeader("Authorization")
        val token = header?.let { Regex("^Bearer (\\S+)$", RegexOption.IGNORE_CASE).matchEntire(it)?.groupValues?.get(1) }
        if (token == null) return reject(response, request, HttpStatus.UNAUTHORIZED, "AUTH_UNAUTHORIZED", "로그인이 필요합니다")
        val publicKey = environment.getProperty("ureka.security.jwt-public-key")?.takeIf(String::isNotBlank)
            ?: return reject(response, request, HttpStatus.SERVICE_UNAVAILABLE, "COMMON_SERVICE_UNAVAILABLE", "일시적으로 사용할 수 없습니다")
        val claims = try {
            val keyBytes = Base64.getDecoder().decode(publicKey.lineSequence().filterNot { it.startsWith("-----") }.joinToString("").trim())
            val key = KeyFactory.getInstance("RSA").generatePublic(X509EncodedKeySpec(keyBytes)) as RSAPublicKey
            val jwt = SignedJWT.parse(token)
            if (jwt.header.algorithm != JWSAlgorithm.RS256 || !jwt.verify(RSASSAVerifier(key))) null else jwt.jwtClaimsSet
        } catch (_: Exception) { null }
        if (claims == null || claims.issuer != "ureka-auth" || claims.expirationTime == null ||
            !claims.expirationTime.toInstant().isAfter(Instant.now()))
            return reject(response, request, HttpStatus.UNAUTHORIZED, "AUTH_UNAUTHORIZED", "로그인이 필요합니다")
        val member = try {
            UUID.fromString(claims.subject)
            claims.getStringClaim("typ") == "access"
        } catch (_: Exception) { false }
        if (!member) return reject(response, request, HttpStatus.UNAUTHORIZED, "AUTH_UNAUTHORIZED", "로그인이 필요합니다")
        val familyId = try { UUID.fromString(claims.getStringClaim("fid")) } catch (_: Exception) { null }
        if (familyId == null) return reject(response, request, HttpStatus.UNAUTHORIZED, "AUTH_UNAUTHORIZED", "로그인이 필요합니다")
        val active = try { redis.hasKey("auth:family:$familyId") == true } catch (_: DataAccessException) {
            return reject(response, request, HttpStatus.SERVICE_UNAVAILABLE, "COMMON_SERVICE_UNAVAILABLE", "일시적으로 사용할 수 없습니다")
        }
        if (!active) return reject(response, request, HttpStatus.UNAUTHORIZED, "AUTH_UNAUTHORIZED", "로그인이 필요합니다")
        val roles = try { claims.getStringListClaim("roles") } catch (_: Exception) { null }
        if (roles == null || "ADMIN" !in roles)
            return reject(response, request, HttpStatus.FORBIDDEN, "AUTH_FORBIDDEN", "권한이 없습니다")
        return true
    }

    private fun reject(response: HttpServletResponse, request: HttpServletRequest, status: HttpStatus, code: String, message: String): Boolean {
        response.status = status.value()
        response.contentType = MediaType.APPLICATION_JSON_VALUE
        response.characterEncoding = Charsets.UTF_8.name()
        response.writer.write(mapper.writeValueAsString(ErrorResponse(ErrorBody(code, message), ResponseMeta(requestId(request)))))
        return false
    }
}

@Configuration
class AdminAccessConfiguration(private val adminAccess: AdminAccess) : WebMvcConfigurer {
    override fun addInterceptors(registry: InterceptorRegistry) {
        registry.addInterceptor(adminAccess).addPathPatterns("/api/admin/**")
    }
}

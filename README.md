# ureka-ops

Kotlin 1.9.25 / Spring Boot 3.5.16 / Java 21 / Gradle 8.14.5를 사용하는 실행 기반입니다. JPA·Redis·Security·Flyway는 필요한 기능과 DB 계약을 구현할 때 추가합니다.

```sh
./gradlew test bootJar
./gradlew bootRun
docker build -t ureka-ops:local .
docker run --rm -p 127.0.0.1:8084:8080 ureka-ops:local
```

- 컨테이너 포트: 8080, 로컬 실행 예시의 호스트 포트: 8084
- `/healthz`: 프로세스 생존 상태
- `/readyz`: 현재 앱 준비 상태. 아직 DB·Redis·다른 서비스 의존성 검사를 포함하지 않습니다.
- `/internal/bootstrap`: 실행 기반 확인용. 실제 업무 API가 아닙니다. 외부 Ingress에 노출하지 않습니다.
- 인증·권한·업무 API·DB 연결·LLM 계측은 아직 구현되지 않았습니다.
- DB 스키마를 자동 생성하지 않습니다. ERD 협의 후 migration과 연결을 추가합니다.

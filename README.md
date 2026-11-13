# ureka-ops

> 공통 기준 문서(요구사항·API 계약·ERD·아키텍처·개발 규칙)는 [kdt-ureka/ureka-docs](https://github.com/kdt-ureka/ureka-docs)에 있습니다. 이 저장소 문서와 다르면 ureka-docs가 기준입니다. Docker 등 공통 가이드는 [ureka-docs/guides](https://github.com/kdt-ureka/ureka-docs/tree/main/guides)를 봅니다.

Ureka 운영·관리 서비스입니다.

Kotlin 1.9.25 / Spring Boot 3.5.16 / Java 21 / Gradle 8.14.5를 사용합니다. 장애 목록·등록·상세·수정(API-OPS-006~009)과 공개 공지 조회(API-OPS-013)를 PostgreSQL/Flyway로 처리합니다.

## Docker로 실행 (기본)

Docker가 실행 중인 상태에서 이 저장소 폴더 안에서 실행합니다.

로컬에 Java나 Gradle을 별도로 설치할 필요가 없습니다. Dockerfile은 Java 21 환경에서 애플리케이션을 빌드합니다. DB 통합 테스트는 아래 테스트용 PostgreSQL을 준비한 뒤 별도로 실행합니다.

```sh
docker build -t ureka-ops:local .
docker run --rm -p 127.0.0.1:8084:8080 --env-file .env ureka-ops:local
```

실행 후 별도 터미널에서 응답을 확인합니다.

```sh
curl -fsS http://localhost:8084/healthz
curl -fsS http://localhost:8084/readyz
curl -fsS http://localhost:8084/internal/bootstrap
```

- 컨테이너 내부 포트는 8080, 호스트 포트는 8084입니다.
- 실행 중인 터미널에서 `Ctrl+C`로 종료하면 컨테이너가 삭제됩니다.
- 코드를 변경하면 이미지를 다시 빌드하고 컨테이너를 다시 실행합니다.
- 호스트 포트가 사용 중이면 `127.0.0.1:8084:8080`의 `8084`와 확인 주소를 함께 변경합니다.

## Java 21로 직접 실행 (선택)

IDE 디버깅이나 로컬 개발 시 사용할 수 있습니다. Docker 실행과 별도의 실행 방법입니다.

로컬 JDK 21이 필요합니다. `java -version`과 `./gradlew --version`에서 Java 버전을 확인하고, 필요하면 IDE의 Gradle JVM 또는 `JAVA_HOME`을 JDK 21로 설정합니다. Gradle은 저장소에 포함된 Wrapper를 사용합니다.

```sh
./gradlew test bootJar
./gradlew bootRun
```

기본 접속 주소는 `http://localhost:8080`입니다. 다른 서비스를 함께 실행한다면 포트를 지정할 수 있습니다.

```sh
./gradlew bootRun --args='--server.port=8084'
```

Windows에서는 `gradlew.bat`를 사용합니다. 서버는 `Ctrl+C`로 종료합니다.

## 현재 구현 범위와 주의 사항

- `/healthz`: 프로세스 생존 상태를 확인합니다.
- `/readyz`: 현재 앱 준비 상태를 확인합니다. DB·다른 서비스 의존성 검사는 포함하지 않습니다.
- `/internal/bootstrap`: 초기 실행 확인용입니다. 실제 업무 API가 아니며 외부 Ingress에 노출하지 않습니다.
- `GET /api/admin/v1/incidents`는 ops DB의 실제 장애 목록을 조회합니다. `status`, `limit`(기본 20, 1~100), `cursor`를 지원하며 기록이 없으면 빈 목록을 반환합니다.
- 관리자 POST `/api/admin/v1/incidents`, GET·PATCH `/api/admin/v1/incidents/{incidentId}`를 제공합니다. 등록에는 UUID `Idempotency-Key`가 필수이며 관리자·endpoint별로 24시간 보장합니다.
- `userNotice { message, active }`로 공지를 게시·해제합니다. GET `/api/admin/v1/public-notice`는 로그인 없이 최신 활성 공지의 문구·갱신 시각만 반환하며, 없으면 `notice:null`입니다.
- Flyway V1은 `incidents`·`incident_features`, V2는 목록 인덱스, V3는 기준 ERD v1.1의 `alerts`·`idempotency_keys`·`incident_timeline`을 추가합니다. 장애·영향 기능·선택 알림 연결·이력·중복 응답을 같은 트랜잭션으로 저장합니다.
- 자동 알림 수신·상태 변경·복구 확인·메모 API는 아직 없습니다. [공지 연동 확인 절차](docs/incident-notice-check.md)를 참고합니다.
- `DB_URL`, `DB_USERNAME`, `DB_PASSWORD`, `JWT_PUBLIC_KEY`를 배포 환경에 설정합니다. JWT 공개키가 없거나 잘못되면 관리자 API가 503을 반환합니다. ops는 auth Redis의 토큰 계열을 조회하지 않습니다.
- [JWT·actor 계약](https://github.com/kdt-ureka/ureka-docs/blob/main/api/JWT_actor_%EA%B3%84%EC%95%BD_v1.0.md)에 따라 서명과 필수 클레임을 확인하고 회원 토큰의 `roles` 배열에 `ADMIN`이 있을 때만 관리자 API를 허용합니다. 실제 관리자 로그인 연동은 auth 발급 토큰으로 별도 확인해야 합니다.
- 관리자 IP 제한은 이 API에 넣지 않았습니다(추후 Ingress/CN 범위).
- 통합 Compose는 별도 로컬 개발 환경 묶음에서 관리하며 이 저장소에는 포함하지 않았습니다.

## 협업 및 배포 원칙

- 작업 브랜치 → PR → main을 사용하며 develop 브랜치는 두지 않습니다.
- dev/prod는 GitOps 환경별 설정으로 구분합니다.
- main 병합은 prod 배포를 뜻하지 않습니다.

## 장애 API 테스트

PostgreSQL 18이 필요한 통합 테스트입니다. 로컬에서는 Docker가 실행 중일 때 다음을 사용합니다.

```sh
bash scripts/test-env.sh start
./gradlew test bootJar
bash scripts/test-env.sh stop
```

CI도 같은 PostgreSQL 테스트 DB에서 Flyway와 조회·권한·오류를 검증합니다. Docker 이미지 빌드는 `bootJar`만 수행하며, 테스트는 CI의 DB 서비스가 있는 build job에서 별도로 실행합니다. 테스트 JWT 키는 실행 시 생성하며 저장소에 개인키를 넣지 않습니다.


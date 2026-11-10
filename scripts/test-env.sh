#!/usr/bin/env bash
set -euo pipefail

name=ureka-ops-test-db
case "${1:-start}" in
  start)
    if ! docker container inspect "$name" >/dev/null 2>&1; then
      docker run -d --rm --name "$name" \
        -e POSTGRES_HOST_AUTH_METHOD=trust -e POSTGRES_DB=ureka_ops_test \
        -p 127.0.0.1:54329:5432 postgres:18 >/dev/null
    fi
    for _ in {1..30}; do
      if docker exec "$name" pg_isready -U postgres -d ureka_ops_test >/dev/null 2>&1; then
        echo 'ops 테스트 PostgreSQL 준비 완료 (127.0.0.1:54329)'
        exit 0
      fi
      sleep 1
    done
    echo 'ops 테스트 PostgreSQL 기동 실패' >&2
    exit 1
    ;;
  stop) docker stop "$name" >/dev/null ;;
  status) docker exec "$name" pg_isready -U postgres -d ureka_ops_test ;;
  *) echo '사용: scripts/test-env.sh start|stop|status' >&2; exit 2 ;;
esac

-- 이미 적용된 V1의 체크섬을 유지하면서 페이지 정렬 인덱스를 교체한다.
DROP INDEX IF EXISTS ops.ops_incidents_status_idx;
CREATE INDEX ops_incidents_status_created_idx ON ops.incidents (status, created_at DESC, incident_id DESC);
CREATE INDEX ops_incidents_created_idx ON ops.incidents (created_at DESC, incident_id DESC);

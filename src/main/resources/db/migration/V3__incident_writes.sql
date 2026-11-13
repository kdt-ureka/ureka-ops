-- API-OPS-007/008/009가 사용하는 기준 ERD v1.1 저장 구조.
-- 자동 알림 수신 API는 추가하지 않는다.
CREATE TABLE ops.alerts (
    alert_id UUID NOT NULL,
    fingerprint TEXT NOT NULL,
    title TEXT NOT NULL,
    feature TEXT NOT NULL,
    environment TEXT NOT NULL,
    evidence_summary TEXT NOT NULL,
    detection_status TEXT NOT NULL,
    review_status TEXT DEFAULT 'UNREVIEWED' NOT NULL,
    first_detected_at TIMESTAMPTZ NOT NULL,
    last_updated_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP NOT NULL,
    signal_starts_at TIMESTAMPTZ NOT NULL,
    signal_ends_at TIMESTAMPTZ DEFAULT NULL,
    reviewer_user_id UUID DEFAULT NULL,
    reviewer_ref TEXT DEFAULT NULL,
    review_started_at TIMESTAMPTZ DEFAULT NULL,
    review_note TEXT DEFAULT NULL,
    incident_id UUID DEFAULT NULL,
    review_completed_at TIMESTAMPTZ,
    retain_until TIMESTAMPTZ,
    PRIMARY KEY (alert_id),
    UNIQUE (fingerprint),
    CHECK (feature IN ('SYSTEM_REC','CUSTOM_REC_CHAT','CUSTOM_PERSONA_CREATE','CHAT_HISTORY','SEARCH','SYSTEM_CHAT','AUTH') AND feature <> 'AUTH'),
    CHECK (char_length(btrim(fingerprint))>0 AND char_length(btrim(title))>0 AND char_length(btrim(environment))>0 AND char_length(btrim(evidence_summary))>0),
    CHECK (detection_status IN ('FIRING','RESOLVED','UNKNOWN')),
    CHECK (review_status IN ('UNREVIEWED','IN_REVIEW','REVIEWED')),
    CHECK (review_status <> 'IN_REVIEW' OR (reviewer_ref IS NOT NULL AND review_started_at IS NOT NULL)),
    CHECK (review_status <> 'REVIEWED' OR (reviewer_ref IS NOT NULL AND review_note IS NOT NULL AND char_length(btrim(review_note))>0)),
    CHECK ((review_status='REVIEWED') = (review_completed_at IS NOT NULL))
);

CREATE TABLE ops.idempotency_keys (
    idempotency_id UUID NOT NULL,
    admin_user_id UUID NOT NULL,
    endpoint_key TEXT NOT NULL,
    key_hash TEXT NOT NULL,
    request_hash TEXT NOT NULL,
    status TEXT DEFAULT 'PROCESSING' NOT NULL,
    result_ref JSONB DEFAULT '{}'::jsonb NOT NULL,
    http_status SMALLINT DEFAULT NULL,
    response_snapshot JSONB DEFAULT NULL,
    created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (idempotency_id),
    UNIQUE (admin_user_id,endpoint_key,key_hash),
    CHECK (status IN ('PROCESSING','COMPLETED','FAILED','INVALIDATED')),
    CHECK (expires_at > created_at),
    CHECK (jsonb_typeof(result_ref)='object'),
    CHECK (response_snapshot IS NULL OR jsonb_typeof(response_snapshot)='object')
);

CREATE TABLE ops.incident_timeline (
    entry_id UUID NOT NULL,
    incident_id UUID NOT NULL,
    type TEXT NOT NULL,
    author_user_id UUID DEFAULT NULL,
    author_ref TEXT NOT NULL,
    text TEXT NOT NULL,
    details JSONB DEFAULT '{}'::jsonb NOT NULL,
    created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP NOT NULL,
    PRIMARY KEY (entry_id),
    CHECK (type IN ('NOTE','STATUS','EDIT','LINK')),
    CHECK (char_length(btrim(author_ref))>0 AND char_length(btrim(text))>0),
    CHECK (jsonb_typeof(details)='object')
);

ALTER TABLE ops.alerts ADD FOREIGN KEY (incident_id) REFERENCES ops.incidents(incident_id) ON DELETE RESTRICT;
ALTER TABLE ops.incident_timeline ADD FOREIGN KEY (incident_id) REFERENCES ops.incidents(incident_id) ON DELETE RESTRICT;
CREATE INDEX ops_alerts_incident_idx ON ops.alerts (incident_id);
CREATE INDEX ops_idempotency_expiry_idx ON ops.idempotency_keys (expires_at);
CREATE INDEX ops_incident_timeline_order_idx ON ops.incident_timeline (incident_id, created_at, entry_id);


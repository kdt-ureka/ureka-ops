CREATE SCHEMA IF NOT EXISTS ops;

CREATE TABLE ops.incidents (
    incident_id UUID NOT NULL PRIMARY KEY,
    title TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'CHECKING',
    impact TEXT NOT NULL,
    occurred_at TIMESTAMPTZ,
    expected_recovery_at TIMESTAMPTZ,
    notice_status TEXT NOT NULL DEFAULT 'UNKNOWN',
    notice_message TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    recovered_at TIMESTAMPTZ,
    recovery_note TEXT,
    confirmed_by_user_id UUID,
    confirmed_by_ref TEXT,
    closed_recorded_at TIMESTAMPTZ,
    retain_until TIMESTAMPTZ,
    CHECK (status IN ('CHECKING', 'RESPONDING', 'RECOVERED')),
    CHECK (char_length(btrim(title)) > 0 AND char_length(btrim(impact)) > 0),
    CHECK (notice_status IN ('UNKNOWN', 'NONE', 'ACTIVE', 'ENDED')),
    CHECK (notice_status <> 'ACTIVE' OR (notice_message IS NOT NULL AND char_length(btrim(notice_message)) > 0)),
    CHECK (
        (status = 'RECOVERED' AND recovered_at IS NOT NULL AND recovery_note IS NOT NULL
            AND char_length(btrim(recovery_note)) > 0 AND confirmed_by_ref IS NOT NULL)
        OR (status <> 'RECOVERED' AND recovered_at IS NULL AND recovery_note IS NULL
            AND confirmed_by_user_id IS NULL AND confirmed_by_ref IS NULL)
    ),
    CHECK (updated_at >= created_at),
    CHECK ((status = 'RECOVERED') = (closed_recorded_at IS NOT NULL)),
    CHECK (retain_until IS NULL OR closed_recorded_at IS NOT NULL)
);

CREATE TABLE ops.incident_features (
    incident_id UUID NOT NULL REFERENCES ops.incidents(incident_id) ON DELETE CASCADE,
    feature TEXT NOT NULL,
    PRIMARY KEY (incident_id, feature),
    CHECK (feature IN ('SYSTEM_REC', 'CUSTOM_REC_CHAT', 'CUSTOM_PERSONA_CREATE',
        'CHAT_HISTORY', 'SEARCH', 'SYSTEM_CHAT', 'AUTH'))
);

CREATE INDEX ops_incidents_status_idx ON ops.incidents (status, updated_at DESC, incident_id);

CREATE FUNCTION ops.touch_updated_at() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    NEW.updated_at := CURRENT_TIMESTAMP;
    RETURN NEW;
END;
$$;

CREATE TRIGGER touch_updated_at BEFORE UPDATE ON ops.incidents
FOR EACH ROW EXECUTE FUNCTION ops.touch_updated_at();

-- ═══════════════════════════════════════════════════════════════
-- Multilingual Phishing Detector — Supabase Schema
-- Run this in the Supabase SQL editor to initialize the database
-- ═══════════════════════════════════════════════════════════════

-- Enable UUID extension
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

-- ─────────────────────────────────────────────
-- TABLE: scans
-- Stores every SMS analysis result
-- ─────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS scans (
    id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    sms_text        TEXT NOT NULL,
    language        TEXT NOT NULL,
    verdict         TEXT NOT NULL CHECK (verdict IN ('PHISHING', 'SUSPICIOUS', 'LEGITIMATE')),
    threat_score    NUMERIC(5,2) NOT NULL CHECK (threat_score BETWEEN 0 AND 100),
    threat_type     TEXT,
    red_flags       JSONB DEFAULT '[]',
    feature_vector  JSONB DEFAULT '[]',
    analysis        TEXT,
    advice          TEXT,
    confidence      TEXT CHECK (confidence IN ('High', 'Medium', 'Low')),
    user_id         TEXT,
    ip_address      INET,
    flagged_for_review BOOLEAN DEFAULT FALSE
);

-- ─────────────────────────────────────────────
-- TABLE: threat_patterns
-- Tracks recurring phishing patterns across scans
-- ─────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS threat_patterns (
    id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    pattern_text    TEXT NOT NULL,
    language        TEXT NOT NULL,
    occurrences     INTEGER DEFAULT 1,
    first_seen      TIMESTAMPTZ DEFAULT NOW(),
    last_seen       TIMESTAMPTZ DEFAULT NOW(),
    avg_score       NUMERIC(5,2)
);

-- ─────────────────────────────────────────────
-- TABLE: language_stats
-- Aggregated stats per language
-- ─────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS language_stats (
    language        TEXT PRIMARY KEY,
    total_scans     INTEGER DEFAULT 0,
    phishing_count  INTEGER DEFAULT 0,
    suspicious_count INTEGER DEFAULT 0,
    legitimate_count INTEGER DEFAULT 0,
    avg_threat_score NUMERIC(5,2),
    last_updated    TIMESTAMPTZ DEFAULT NOW()
);

-- ─────────────────────────────────────────────
-- INDEXES for fast query patterns
-- ─────────────────────────────────────────────
CREATE INDEX IF NOT EXISTS idx_scans_verdict      ON scans(verdict);
CREATE INDEX IF NOT EXISTS idx_scans_language     ON scans(language);
CREATE INDEX IF NOT EXISTS idx_scans_created_at   ON scans(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_scans_threat_score ON scans(threat_score DESC);
CREATE INDEX IF NOT EXISTS idx_scans_user_id      ON scans(user_id);

-- Full-text search on SMS content
CREATE INDEX IF NOT EXISTS idx_scans_sms_fts ON scans USING gin(to_tsvector('english', sms_text));

-- ─────────────────────────────────────────────
-- ROW LEVEL SECURITY
-- ─────────────────────────────────────────────
ALTER TABLE scans ENABLE ROW LEVEL SECURITY;

-- Public read for own scans (when user_id is set)
CREATE POLICY "users_read_own_scans"
    ON scans FOR SELECT
    USING (user_id = current_setting('app.user_id', TRUE)::TEXT OR user_id IS NULL);

-- Service role can write
CREATE POLICY "service_insert_scans"
    ON scans FOR INSERT
    WITH CHECK (TRUE);

-- ─────────────────────────────────────────────
-- VIEWS for dashboard analytics
-- ─────────────────────────────────────────────

-- Daily scan volume + phishing rate
CREATE OR REPLACE VIEW daily_threat_summary AS
SELECT
    DATE(created_at)                            AS scan_date,
    COUNT(*)                                    AS total_scans,
    COUNT(*) FILTER (WHERE verdict = 'PHISHING')   AS phishing_count,
    COUNT(*) FILTER (WHERE verdict = 'SUSPICIOUS') AS suspicious_count,
    COUNT(*) FILTER (WHERE verdict = 'LEGITIMATE') AS legitimate_count,
    ROUND(AVG(threat_score), 1)                 AS avg_threat_score,
    ROUND(
        100.0 * COUNT(*) FILTER (WHERE verdict = 'PHISHING') / COUNT(*), 1
    )                                           AS phishing_rate_pct
FROM scans
GROUP BY DATE(created_at)
ORDER BY scan_date DESC;

-- Top languages by phishing volume
CREATE OR REPLACE VIEW language_threat_breakdown AS
SELECT
    language,
    COUNT(*) AS total_scans,
    COUNT(*) FILTER (WHERE verdict = 'PHISHING')   AS phishing,
    COUNT(*) FILTER (WHERE verdict = 'SUSPICIOUS') AS suspicious,
    COUNT(*) FILTER (WHERE verdict = 'LEGITIMATE') AS legitimate,
    ROUND(AVG(threat_score), 1)                    AS avg_score
FROM scans
GROUP BY language
ORDER BY phishing DESC;

-- Recent high-threat scans (for admin review)
CREATE OR REPLACE VIEW high_threat_queue AS
SELECT
    id, created_at, language, verdict, threat_score, threat_type,
    LEFT(sms_text, 100) AS sms_preview,
    red_flags, confidence
FROM scans
WHERE verdict = 'PHISHING' AND threat_score >= 75
ORDER BY created_at DESC
LIMIT 100;

-- ─────────────────────────────────────────────
-- FUNCTION: auto-update language_stats on insert
-- ─────────────────────────────────────────────
CREATE OR REPLACE FUNCTION update_language_stats()
RETURNS TRIGGER AS $$
BEGIN
    INSERT INTO language_stats (language, total_scans, phishing_count, suspicious_count, legitimate_count, avg_threat_score, last_updated)
    VALUES (
        NEW.language, 1,
        CASE WHEN NEW.verdict = 'PHISHING'   THEN 1 ELSE 0 END,
        CASE WHEN NEW.verdict = 'SUSPICIOUS' THEN 1 ELSE 0 END,
        CASE WHEN NEW.verdict = 'LEGITIMATE' THEN 1 ELSE 0 END,
        NEW.threat_score,
        NOW()
    )
    ON CONFLICT (language) DO UPDATE SET
        total_scans      = language_stats.total_scans + 1,
        phishing_count   = language_stats.phishing_count   + CASE WHEN NEW.verdict = 'PHISHING'   THEN 1 ELSE 0 END,
        suspicious_count = language_stats.suspicious_count + CASE WHEN NEW.verdict = 'SUSPICIOUS' THEN 1 ELSE 0 END,
        legitimate_count = language_stats.legitimate_count + CASE WHEN NEW.verdict = 'LEGITIMATE' THEN 1 ELSE 0 END,
        avg_threat_score = ROUND((language_stats.avg_threat_score * language_stats.total_scans + NEW.threat_score) / (language_stats.total_scans + 1), 2),
        last_updated     = NOW();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_update_language_stats
    AFTER INSERT ON scans
    FOR EACH ROW EXECUTE FUNCTION update_language_stats();

-- ─────────────────────────────────────────────
-- SEED: language_stats baseline rows
-- ─────────────────────────────────────────────
INSERT INTO language_stats (language, total_scans, phishing_count, suspicious_count, legitimate_count, avg_threat_score)
VALUES
    ('Tamil',     0, 0, 0, 0, 0),
    ('Hindi',     0, 0, 0, 0, 0),
    ('Malayalam', 0, 0, 0, 0, 0),
    ('Telugu',    0, 0, 0, 0, 0),
    ('Kannada',   0, 0, 0, 0, 0),
    ('English',   0, 0, 0, 0, 0),
    ('Hinglish',  0, 0, 0, 0, 0)
ON CONFLICT (language) DO NOTHING;

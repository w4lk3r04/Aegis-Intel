-- Initialize database with extensions and default data

-- Enable extensions
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS "pg_trgm";  -- For text search

-- Create default admin user (password: changeme)
-- Password hash for 'changeme' using bcrypt
INSERT INTO users (id, email, username, hashed_password, full_name, role, is_active, is_verified)
VALUES (
    uuid_generate_v4(),
    'admin@tip.local',
    'admin',
    '$2b$12$LQv3c1yqBWVHxkd0LHAkCOYz6TtxMQJqhN8/LewY5NU0z1pQK.2Ui',
    'Administrator',
    'admin',
    true,
    true
) ON CONFLICT DO NOTHING;

-- Create indexes for better query performance
CREATE INDEX IF NOT EXISTS idx_feeds_source_id ON feeds(source_id);
CREATE INDEX IF NOT EXISTS idx_feeds_relevance_score ON feeds(relevance_score);
CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status);
CREATE INDEX IF NOT EXISTS idx_alerts_created_at ON alerts(created_at);
CREATE INDEX IF NOT EXISTS idx_vulnerabilities_cve_id ON vulnerabilities(cve_id);
CREATE INDEX IF NOT EXISTS idx_vulnerabilities_severity ON vulnerabilities(severity);
CREATE INDEX IF NOT EXISTS idx_indicators_type ON indicators(type);
CREATE INDEX IF NOT EXISTS idx_indicators_value ON indicators(value);
CREATE INDEX IF NOT EXISTS idx_audit_logs_user_id ON audit_logs(user_id);
CREATE INDEX IF NOT EXISTS idx_audit_logs_timestamp ON audit_logs(timestamp);

-- Create full-text search indexes
CREATE INDEX IF NOT EXISTS idx_feeds_title_trgm ON feeds USING gin (title gin_trgm_ops);
CREATE INDEX IF NOT EXISTS idx_feeds_description_trgm ON feeds USING gin (description gin_trgm_ops);
CREATE INDEX IF NOT EXISTS idx_vulnerabilities_description_trgm ON vulnerabilities USING gin (description gin_trgm_ops);

-- Database for the sensor portal (db-01 of each site). Run once: psql -d ssle -f schema.sql

CREATE TABLE IF NOT EXISTS users (
    username      TEXT PRIMARY KEY,
    password_hash TEXT NOT NULL            -- never the password itself (werkzeug pbkdf2 hash)
);

-- Per-account lockout state (credential-stuffing response, threat 2). The FK to users means a row can
-- exist ONLY for a real account, so a stuffing spray of random usernames can never grow this table
-- (a memory-DoS guard enforced by the database, not just the app). ON DELETE CASCADE keeps it tidy.
CREATE TABLE IF NOT EXISTS login_state (
    username       TEXT PRIMARY KEY REFERENCES users(username) ON DELETE CASCADE,
    failed_count   INT         NOT NULL DEFAULT 0,
    last_failed_at TIMESTAMPTZ,
    locked_until   TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS readings (
    id     BIGSERIAL PRIMARY KEY,
    sensor TEXT             NOT NULL,
    value  DOUBLE PRECISION NOT NULL,
    ts     TIMESTAMPTZ      NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS readings_sensor_ts ON readings (sensor, ts DESC);

-- Database roles, least privilege (see docs/architecture.md and docs/faults/mtd.md):
--   api_app    a NOLOGIN group role that HOLDS the API's privileges. Every API login role is a member and
--              inherits them, so the privileges live in one place. This is what makes Moving Target Defense
--              cheap: each rotation creates a fresh login role "IN ROLE api_app" (it inherits the grants and
--              matches pg_hba's "+api_app" automatically) and drops the old one, with no re-granting.
--   api        generation 1's login role (api-01/api-02); now a member of api_app, like every later gen.
--   analytics  read-only, so a compromised analytics-01 can't change data.
-- Passwords are set by the build script / rotator, not stored here (no secrets in git).
DO $$ BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'api_app')   THEN CREATE ROLE api_app NOLOGIN; END IF;
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'api')       THEN CREATE ROLE api LOGIN;       END IF;
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'analytics') THEN CREATE ROLE analytics LOGIN; END IF;
END $$;

-- Privileges go to the GROUP, never to a login role directly. Project 2: the API cannot INSERT into users,
-- so an attacker with the DB password can't plant an account that survives a rotation (accounts are seeded
-- by the DB admin in build.sh).
GRANT SELECT                         ON users       TO api_app;
GRANT SELECT, INSERT                 ON readings     TO api_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON login_state  TO api_app;   -- the app maintains lockout counters here
GRANT USAGE                          ON SEQUENCE readings_id_seq TO api_app;
GRANT SELECT                         ON readings TO analytics;

-- Generation 1 draws its privileges from the group, exactly like every rotated generation. Any direct
-- grant an older build gave the api role is revoked, so membership is the ONLY path (simpler to reason
-- about, and "drop the old role" then fully removes a generation's access).
GRANT api_app TO api;
REVOKE INSERT                         ON users       FROM api;
REVOKE SELECT                         ON users       FROM api;
REVOKE SELECT, INSERT                 ON readings     FROM api;
REVOKE SELECT, INSERT, UPDATE, DELETE ON login_state  FROM api;
REVOKE USAGE                          ON SEQUENCE readings_id_seq FROM api;

use crate::crypto::sha256_hex;
use crate::schema::SCHEMA_SQL;

pub const LATEST_MIGRATION_VERSION: i64 = 2;

pub struct Migration {
    pub version: i64,
    pub name: &'static str,
    pub statements: &'static [&'static str],
}

impl Migration {
    pub fn checksum(&self) -> String {
        let joined = self.statements.join("\n--migration-part--\n");
        sha256_hex(joined.as_bytes())
    }
}

pub const ADMIN_LISTING_INDEXES_SQL: &str = r#"
CREATE INDEX IF NOT EXISTS idx_users_tenant_created
    ON users (tenant_id, created_at_ms DESC);

CREATE INDEX IF NOT EXISTS idx_invites_tenant_expires
    ON invites (tenant_id, expires_at_ms DESC);

CREATE INDEX IF NOT EXISTS idx_groups_tenant_prefix
    ON groups (tenant_id, host_prefix ASC);
"#;

pub const MIGRATIONS: &[Migration] = &[
    Migration {
        version: 1,
        name: "0001_initial_schema",
        statements: &[SCHEMA_SQL, MIGRATIONS_SQL, RETRACTION_RECEIPTS_SQL],
    },
    Migration {
        version: 2,
        name: "0002_admin_listing_indexes",
        statements: &[ADMIN_LISTING_INDEXES_SQL],
    },
];

pub const RETRACTION_RECEIPTS_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS retraction_receipts (
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    operation_key BYTEA NOT NULL,
    target_key BYTEA NOT NULL,
    outcome_json TEXT NOT NULL,
    PRIMARY KEY(project_id, operation_key)
);
CREATE INDEX IF NOT EXISTS idx_retraction_receipts_target ON retraction_receipts(project_id, target_key);
"#;

pub const MIGRATIONS_SQL: &str = r#"
CREATE INDEX IF NOT EXISTS idx_sessions_project_sid_c
    ON sessions (project_id, session_id COLLATE "C");
CREATE INDEX IF NOT EXISTS idx_retracted_sessions_project_sid_c
    ON retracted_sessions (project_id, session_id COLLATE "C");

DROP INDEX IF EXISTS idx_session_search_project_ts;
ALTER TABLE session_search_index DROP COLUMN IF EXISTS sort_ts_ms;
ALTER TABLE session_search_index DROP COLUMN IF EXISTS source_lower;

INSERT INTO session_search_meta (project_id, session_id, sort_ts_ms, source_lower)
SELECT
    s.project_id,
    s.session_id,
    CASE
        WHEN COALESCE(s.updated_at, s.started_at) > 0
             AND COALESCE(s.updated_at, s.started_at) < 100000000000
        THEN COALESCE(s.updated_at, s.started_at) * 1000
        ELSE COALESCE(s.updated_at, s.started_at)
    END,
    LOWER(s.source)
FROM sessions s
WHERE s.retract_state = 'active'
  AND NOT EXISTS (
      SELECT 1 FROM session_search_meta sm
      WHERE sm.project_id = s.project_id AND sm.session_id = s.session_id
  )
ON CONFLICT (project_id, session_id) DO NOTHING;

DO $$
DECLARE
    has_blind BOOLEAN := to_regclass(format('%I.session_blind_tokens', current_schema())) IS NOT NULL;
    has_file BOOLEAN := to_regclass(format('%I.session_file_tokens', current_schema())) IS NOT NULL;
BEGIN
    IF has_blind OR has_file THEN
        INSERT INTO session_search_index (
            project_id, session_id, tokens_digest, blind_hashes, file_hashes
        )
        SELECT
            s.project_id,
            s.session_id,
            decode('00', 'hex'),
            ARRAY[]::BIGINT[],
            ARRAY[]::BIGINT[]
        FROM sessions s
        WHERE s.retract_state = 'active'
          AND NOT EXISTS (
              SELECT 1 FROM session_search_index si
              WHERE si.project_id = s.project_id AND si.session_id = s.session_id
          );

        IF has_blind THEN
            EXECUTE $sql$
                UPDATE session_search_index si
                SET blind_hashes = agg.hashes
                FROM (
                    SELECT
                        project_id,
                        session_id,
                        ARRAY_AGG(h ORDER BY h) AS hashes
                    FROM (
                        SELECT DISTINCT
                            project_id,
                            session_id,
                            ('x' || encode(substring(token_hmac from 1 for 8), 'hex'))::bit(64)::bigint AS h
                        FROM session_blind_tokens
                        WHERE octet_length(token_hmac) >= 8
                    ) d
                    GROUP BY project_id, session_id
                ) agg
                WHERE si.project_id = agg.project_id
                  AND si.session_id = agg.session_id
                  AND si.tokens_digest = decode('00', 'hex')
            $sql$;
            EXECUTE 'DROP TABLE IF EXISTS session_blind_tokens';
        END IF;

        IF has_file THEN
            EXECUTE $sql$
                UPDATE session_search_index si
                SET file_hashes = agg.hashes
                FROM (
                    SELECT
                        project_id,
                        session_id,
                        ARRAY_AGG(h ORDER BY h) AS hashes
                    FROM (
                        SELECT DISTINCT
                            project_id,
                            session_id,
                            ('x' || encode(substring(path_hmac from 1 for 8), 'hex'))::bit(64)::bigint AS h
                        FROM session_file_tokens
                        WHERE octet_length(path_hmac) >= 8
                    ) d
                    GROUP BY project_id, session_id
                ) agg
                WHERE si.project_id = agg.project_id
                  AND si.session_id = agg.session_id
                  AND si.tokens_digest = decode('00', 'hex')
            $sql$;
            EXECUTE 'DROP TABLE IF EXISTS session_file_tokens';
        END IF;
    END IF;
END $$;

CREATE OR REPLACE FUNCTION recall_sync_session_stats_shard()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    v_shard SMALLINT;
    v_ts BIGINT;
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.retract_state = 'active' THEN
            v_shard := (abs(hashtext(NEW.session_id)::BIGINT) % 64)::SMALLINT;
            v_ts := CASE
                WHEN COALESCE(NEW.updated_at, NEW.started_at) > 0
                     AND COALESCE(NEW.updated_at, NEW.started_at) < 100000000000
                THEN COALESCE(NEW.updated_at, NEW.started_at) * 1000
                ELSE COALESCE(NEW.updated_at, NEW.started_at)
            END;
            INSERT INTO project_session_stats_shards (project_id, shard, active_count, max_sort_ts_ms)
            VALUES (NEW.project_id, v_shard, 1, v_ts)
            ON CONFLICT (project_id, shard) DO UPDATE SET
                active_count = project_session_stats_shards.active_count + 1,
                max_sort_ts_ms = GREATEST(COALESCE(project_session_stats_shards.max_sort_ts_ms, 0), EXCLUDED.max_sort_ts_ms);
        END IF;
        RETURN NEW;
    ELSIF TG_OP = 'DELETE' THEN
        IF OLD.retract_state = 'active' THEN
            v_shard := (abs(hashtext(OLD.session_id)::BIGINT) % 64)::SMALLINT;
            UPDATE project_session_stats_shards
            SET active_count = GREATEST(0, active_count - 1),
                max_sort_ts_ms = CASE WHEN active_count <= 1 THEN NULL ELSE max_sort_ts_ms END
            WHERE project_id = OLD.project_id AND shard = v_shard;
        END IF;
        RETURN OLD;
    ELSIF TG_OP = 'UPDATE' THEN
        v_shard := (abs(hashtext(NEW.session_id)::BIGINT) % 64)::SMALLINT;
        v_ts := CASE
            WHEN COALESCE(NEW.updated_at, NEW.started_at) > 0
                 AND COALESCE(NEW.updated_at, NEW.started_at) < 100000000000
            THEN COALESCE(NEW.updated_at, NEW.started_at) * 1000
            ELSE COALESCE(NEW.updated_at, NEW.started_at)
        END;
        IF OLD.retract_state = 'active' AND NEW.retract_state <> 'active' THEN
            UPDATE project_session_stats_shards
            SET active_count = GREATEST(0, active_count - 1),
                max_sort_ts_ms = CASE WHEN active_count <= 1 THEN NULL ELSE max_sort_ts_ms END
            WHERE project_id = OLD.project_id AND shard = v_shard;
        ELSIF OLD.retract_state <> 'active' AND NEW.retract_state = 'active' THEN
            INSERT INTO project_session_stats_shards (project_id, shard, active_count, max_sort_ts_ms)
            VALUES (NEW.project_id, v_shard, 1, v_ts)
            ON CONFLICT (project_id, shard) DO UPDATE SET
                active_count = project_session_stats_shards.active_count + 1,
                max_sort_ts_ms = GREATEST(COALESCE(project_session_stats_shards.max_sort_ts_ms, 0), EXCLUDED.max_sort_ts_ms);
        ELSIF NEW.retract_state = 'active' AND (
            NEW.updated_at IS DISTINCT FROM OLD.updated_at
            OR NEW.started_at IS DISTINCT FROM OLD.started_at
        ) THEN
            INSERT INTO project_session_stats_shards (project_id, shard, active_count, max_sort_ts_ms)
            VALUES (NEW.project_id, v_shard, 0, v_ts)
            ON CONFLICT (project_id, shard) DO UPDATE SET
                max_sort_ts_ms = GREATEST(COALESCE(project_session_stats_shards.max_sort_ts_ms, 0), EXCLUDED.max_sort_ts_ms)
            WHERE COALESCE(project_session_stats_shards.max_sort_ts_ms, 0) < EXCLUDED.max_sort_ts_ms;
        END IF;
        RETURN NEW;
    END IF;
    RETURN NULL;
END;
$$;

DROP TRIGGER IF EXISTS trg_sessions_stats_shard ON sessions;
CREATE TRIGGER trg_sessions_stats_shard
    AFTER INSERT OR DELETE OR UPDATE OF retract_state, updated_at, started_at
    ON sessions
    FOR EACH ROW
    EXECUTE FUNCTION recall_sync_session_stats_shard();

INSERT INTO project_session_stats_shards (project_id, shard, active_count, max_sort_ts_ms)
SELECT
    s.project_id,
    (abs(hashtext(s.session_id)::BIGINT) % 64)::SMALLINT,
    COUNT(*)::BIGINT,
    MAX(CASE
        WHEN COALESCE(s.updated_at, s.started_at) > 0
             AND COALESCE(s.updated_at, s.started_at) < 100000000000
        THEN COALESCE(s.updated_at, s.started_at) * 1000
        ELSE COALESCE(s.updated_at, s.started_at)
    END)
FROM sessions s
WHERE s.retract_state = 'active'
  AND NOT EXISTS (
      SELECT 1 FROM project_session_stats_shards ps WHERE ps.project_id = s.project_id
  )
GROUP BY s.project_id, (abs(hashtext(s.session_id)::BIGINT) % 64)::SMALLINT
ON CONFLICT (project_id, shard) DO NOTHING;

CREATE OR REPLACE FUNCTION recall_clear_chunks_on_base_blob_update()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    DELETE FROM session_blob_chunks
    WHERE project_id = NEW.project_id AND session_id = NEW.session_id;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_sessions_clear_orphan_chunks ON sessions;
CREATE TRIGGER trg_sessions_clear_orphan_chunks
    AFTER UPDATE OF encrypted_messages, encrypted_events
    ON sessions
    FOR EACH ROW
    EXECUTE FUNCTION recall_clear_chunks_on_base_blob_update();

CREATE OR REPLACE FUNCTION recall_reset_session_lineage_eval_seq()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    v_pid TEXT;
    v_sid TEXT;
BEGIN
    IF TG_TABLE_NAME = 'session_blob_chunks' THEN
        IF TG_OP = 'DELETE' THEN
            IF OLD.kind = 'events' THEN
                UPDATE sessions
                SET lineage_eval_seq = 0,
                    lineage_input_seq = lineage_input_seq + 1
                WHERE project_id = OLD.project_id
                  AND session_id = OLD.session_id;
            END IF;
            RETURN OLD;
        END IF;
        IF NEW.kind = 'events' OR (TG_OP = 'UPDATE' AND OLD.kind = 'events') THEN
            UPDATE sessions
            SET lineage_eval_seq = 0,
                lineage_input_seq = lineage_input_seq + 1
            WHERE project_id = NEW.project_id
              AND session_id = NEW.session_id;
        END IF;
        RETURN NEW;
    ELSIF TG_TABLE_NAME = 'session_lineage_links' THEN
        IF TG_OP = 'DELETE' THEN
            v_pid := OLD.project_id;
            v_sid := OLD.session_id;
        ELSE
            v_pid := NEW.project_id;
            v_sid := NEW.session_id;
        END IF;
        UPDATE sessions
        SET lineage_eval_seq = 0,
            lineage_input_seq = lineage_input_seq + 1
        WHERE project_id = v_pid
          AND session_id = v_sid;
        IF TG_OP = 'DELETE' THEN
            RETURN OLD;
        END IF;
        RETURN NEW;
    END IF;
    IF NEW.started_at IS DISTINCT FROM OLD.started_at
       OR NEW.updated_at IS DISTINCT FROM OLD.updated_at
       OR NEW.git_branch IS DISTINCT FROM OLD.git_branch
       OR NEW.head_commit IS DISTINCT FROM OLD.head_commit
       OR NEW.encrypted_header IS DISTINCT FROM OLD.encrypted_header
       OR NEW.encrypted_events IS DISTINCT FROM OLD.encrypted_events
       OR (OLD.is_merged_pr = TRUE AND NEW.is_merged_pr = FALSE) THEN
        NEW.lineage_eval_seq := 0;
        NEW.lineage_input_seq := OLD.lineage_input_seq + 1;
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_sessions_reset_lineage_eval_seq ON sessions;
CREATE TRIGGER trg_sessions_reset_lineage_eval_seq
    BEFORE UPDATE OF started_at, updated_at, git_branch, head_commit, encrypted_header, encrypted_events, is_merged_pr
    ON sessions
    FOR EACH ROW
    EXECUTE FUNCTION recall_reset_session_lineage_eval_seq();

DROP TRIGGER IF EXISTS trg_chunks_reset_lineage_eval_seq ON session_blob_chunks;
CREATE TRIGGER trg_chunks_reset_lineage_eval_seq
    AFTER INSERT OR UPDATE OR DELETE
    ON session_blob_chunks
    FOR EACH ROW
    EXECUTE FUNCTION recall_reset_session_lineage_eval_seq();

DROP TRIGGER IF EXISTS trg_sll_reset_lineage_eval_seq ON session_lineage_links;
CREATE TRIGGER trg_sll_reset_lineage_eval_seq
    AFTER INSERT OR UPDATE OR DELETE
    ON session_lineage_links
    FOR EACH ROW
    EXECUTE FUNCTION recall_reset_session_lineage_eval_seq();

UPDATE projects p
SET merged_pr_seq = GREATEST(p.merged_pr_seq, 1)
WHERE p.merged_pr_seq = 0
  AND EXISTS (
      SELECT 1 FROM project_pull_requests pr
      WHERE pr.project_id = p.id AND pr.state = 'merged' AND pr.is_default_branch = TRUE
  );

DO $$
DECLARE
    v_now BIGINT := (EXTRACT(EPOCH FROM clock_timestamp()) * 1000)::BIGINT;
    v_cap BIGINT := v_now + 300000;
BEGIN
    UPDATE sessions
    SET started_at = LEAST(
            CASE
                WHEN started_at >= 100000000000000000 THEN started_at / 1000000
                WHEN started_at >= 100000000000000 THEN started_at / 1000
                WHEN started_at > 0 AND started_at < 100000000000 THEN started_at * 1000
                ELSE started_at
            END,
            v_now
        ),
        updated_at = CASE
            WHEN updated_at IS NULL THEN NULL
            ELSE GREATEST(
                LEAST(
                    CASE
                        WHEN started_at >= 100000000000000000 THEN started_at / 1000000
                        WHEN started_at >= 100000000000000 THEN started_at / 1000
                        WHEN started_at > 0 AND started_at < 100000000000 THEN started_at * 1000
                        ELSE started_at
                    END,
                    v_now
                ),
                CASE
                    WHEN (
                        CASE
                            WHEN updated_at >= 100000000000000000 THEN updated_at / 1000000
                            WHEN updated_at >= 100000000000000 THEN updated_at / 1000
                            WHEN updated_at > 0 AND updated_at < 100000000000 THEN updated_at * 1000
                            ELSE updated_at
                        END
                    ) > v_cap THEN v_now
                    ELSE (
                        CASE
                            WHEN updated_at >= 100000000000000000 THEN updated_at / 1000000
                            WHEN updated_at >= 100000000000000 THEN updated_at / 1000
                            WHEN updated_at > 0 AND updated_at < 100000000000 THEN updated_at * 1000
                            ELSE updated_at
                        END
                    )
                END
            )
        END
    WHERE started_at >= 100000000000000
       OR started_at > v_cap
       OR (started_at > 0 AND started_at < 100000000000 AND started_at * 1000 > v_cap)
       OR (
           updated_at IS NOT NULL
           AND (
               updated_at >= 100000000000000
               OR updated_at > v_cap
               OR (updated_at > 0 AND updated_at < 100000000000 AND updated_at * 1000 > v_cap)
           )
       );

    UPDATE session_search_meta sm
    SET sort_ts_ms = CASE
        WHEN COALESCE(s.updated_at, s.started_at) > 0
             AND COALESCE(s.updated_at, s.started_at) < 100000000000
        THEN COALESCE(s.updated_at, s.started_at) * 1000
        ELSE COALESCE(s.updated_at, s.started_at)
    END
    FROM sessions s
    WHERE sm.project_id = s.project_id
      AND sm.session_id = s.session_id
      AND (
          sm.sort_ts_ms > v_cap
          OR sm.sort_ts_ms >= 100000000000000
          OR (sm.sort_ts_ms > 0 AND sm.sort_ts_ms < 100000000000 AND sm.sort_ts_ms * 1000 > v_cap)
          OR sm.sort_ts_ms IS DISTINCT FROM (
              CASE
                  WHEN COALESCE(s.updated_at, s.started_at) > 0
                       AND COALESCE(s.updated_at, s.started_at) < 100000000000
                  THEN COALESCE(s.updated_at, s.started_at) * 1000
                  ELSE COALESCE(s.updated_at, s.started_at)
              END
          )
      );

    UPDATE project_session_stats_shards ps
    SET max_sort_ts_ms = (
        SELECT MAX(
            CASE
                WHEN COALESCE(s.updated_at, s.started_at) > 0
                     AND COALESCE(s.updated_at, s.started_at) < 100000000000
                THEN COALESCE(s.updated_at, s.started_at) * 1000
                ELSE COALESCE(s.updated_at, s.started_at)
            END
        )
        FROM sessions s
        WHERE s.project_id = ps.project_id
          AND s.retract_state = 'active'
          AND (abs(hashtext(s.session_id)::BIGINT) % 64)::SMALLINT = ps.shard
    )
    WHERE ps.max_sort_ts_ms > v_cap
       OR ps.max_sort_ts_ms >= 100000000000000
       OR (ps.max_sort_ts_ms > 0 AND ps.max_sort_ts_ms < 100000000000 AND ps.max_sort_ts_ms * 1000 > v_cap)
       OR ps.max_sort_ts_ms IS DISTINCT FROM (
           SELECT MAX(
               CASE
                   WHEN COALESCE(s.updated_at, s.started_at) > 0
                        AND COALESCE(s.updated_at, s.started_at) < 100000000000
                   THEN COALESCE(s.updated_at, s.started_at) * 1000
                   ELSE COALESCE(s.updated_at, s.started_at)
               END
           )
           FROM sessions s
           WHERE s.project_id = ps.project_id
             AND s.retract_state = 'active'
             AND (abs(hashtext(s.session_id)::BIGINT) % 64)::SMALLINT = ps.shard
       );
END $$;
"#;

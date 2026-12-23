pub const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS tenants (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    pii_patterns_json TEXT NOT NULL DEFAULT '[]',
    kms_revoked BOOLEAN NOT NULL DEFAULT FALSE,
    key_epoch BIGINT NOT NULL DEFAULT 0,
    created_at_ms BIGINT NOT NULL
);

ALTER TABLE tenants ADD COLUMN IF NOT EXISTS key_epoch BIGINT NOT NULL DEFAULT 0;

CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    email TEXT NOT NULL,
    tenant_role TEXT,
    active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at_ms BIGINT NOT NULL,
    revoked_at_ms BIGINT,
    UNIQUE(tenant_id, email)
);

CREATE TABLE IF NOT EXISTS invites (
    code_hash TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    email TEXT NOT NULL,
    tenant_role TEXT,
    group_id TEXT,
    group_role TEXT,
    expires_at_ms BIGINT NOT NULL,
    consumed_at_ms BIGINT
);

CREATE TABLE IF NOT EXISTS api_tokens (
    token_hash TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id),
    is_admin BOOLEAN NOT NULL DEFAULT FALSE,
    created_at_ms BIGINT NOT NULL,
    revoked_at_ms BIGINT
);

CREATE TABLE IF NOT EXISTS groups (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    host_prefix TEXT NOT NULL,
    visibility TEXT NOT NULL,
    maintainer_only_create BOOLEAN NOT NULL DEFAULT FALSE,
    created_at_ms BIGINT NOT NULL,
    UNIQUE(tenant_id, host_prefix)
);

CREATE TABLE IF NOT EXISTS group_members (
    group_id TEXT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role TEXT NOT NULL,
    PRIMARY KEY(group_id, user_id)
);

CREATE TABLE IF NOT EXISTS projects (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    group_id TEXT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    slug TEXT NOT NULL,
    canonical_remote TEXT NOT NULL,
    visibility TEXT NOT NULL,
    wrapped_dek BYTEA NOT NULL,
    merged_pr_seq BIGINT NOT NULL DEFAULT 0,
    created_at_ms BIGINT NOT NULL,
    UNIQUE(tenant_id, canonical_remote)
);

CREATE TABLE IF NOT EXISTS project_aliases (
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    normalized_remote TEXT NOT NULL,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    PRIMARY KEY(tenant_id, normalized_remote)
);

CREATE TABLE IF NOT EXISTS project_members (
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role TEXT NOT NULL,
    PRIMARY KEY(project_id, user_id)
);

CREATE TABLE IF NOT EXISTS sessions (
    session_id TEXT NOT NULL,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    tenant_id TEXT NOT NULL,
    author_user_id TEXT,
    author_label TEXT,
    source TEXT NOT NULL,
    source_id TEXT NOT NULL,
    started_at BIGINT NOT NULL,
    updated_at BIGINT,
    git_branch TEXT,
    head_commit TEXT,
    is_merged_pr BOOLEAN NOT NULL DEFAULT FALSE,
    lineage_eval_seq BIGINT NOT NULL DEFAULT 0,
    lineage_input_seq BIGINT NOT NULL DEFAULT 0,
    outcome_badge TEXT,
    web_url TEXT,
    retract_state TEXT NOT NULL DEFAULT 'active',
    encrypted_header BYTEA NOT NULL,
    encrypted_messages BYTEA NOT NULL,
    encrypted_events BYTEA NOT NULL,
    ingested_at_ms BIGINT NOT NULL,
    PRIMARY KEY(project_id, session_id)
);

CREATE INDEX IF NOT EXISTS idx_sessions_project_sid_c
    ON sessions (project_id, session_id COLLATE "C");

CREATE INDEX IF NOT EXISTS idx_sessions_project_active_recent
    ON sessions (project_id, (COALESCE(updated_at, started_at)) DESC, session_id)
    WHERE retract_state = 'active';

CREATE INDEX IF NOT EXISTS idx_sessions_project_branch
    ON sessions (project_id, git_branch)
    WHERE retract_state = 'active' AND git_branch IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_sessions_project_head_commit7
    ON sessions (project_id, (LOWER(LEFT(head_commit, 7))))
    WHERE retract_state = 'active' AND head_commit IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_sessions_project_updated_ms
    ON sessions (
        project_id,
        (CASE
            WHEN COALESCE(updated_at, started_at) > 0 AND COALESCE(updated_at, started_at) < 100000000000
            THEN COALESCE(updated_at, started_at) * 1000
            ELSE COALESCE(updated_at, started_at)
         END) DESC
    )
    WHERE retract_state = 'active';

CREATE INDEX IF NOT EXISTS idx_sessions_project_stale_unbadged
    ON sessions (
        project_id,
        (CASE
            WHEN COALESCE(updated_at, started_at) > 0 AND COALESCE(updated_at, started_at) < 100000000000
            THEN COALESCE(updated_at, started_at) * 1000
            ELSE COALESCE(updated_at, started_at)
         END)
    )
    WHERE retract_state = 'active' AND outcome_badge IS NULL AND git_branch IS NOT NULL;

CREATE TABLE IF NOT EXISTS retracted_sessions (
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    session_id TEXT NOT NULL,
    retracted_at_ms BIGINT NOT NULL,
    PRIMARY KEY(project_id, session_id)
);

CREATE INDEX IF NOT EXISTS idx_retracted_sessions_project_sid_c
    ON retracted_sessions (project_id, session_id COLLATE "C");

CREATE TABLE IF NOT EXISTS session_search_index (
    project_id TEXT NOT NULL,
    session_id TEXT NOT NULL,
    tokens_digest BYTEA NOT NULL,
    blind_hashes BIGINT[] NOT NULL,
    file_hashes BIGINT[] NOT NULL,
    PRIMARY KEY (project_id, session_id),
    FOREIGN KEY (project_id, session_id) REFERENCES sessions(project_id, session_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_session_search_blind_gin
    ON session_search_index USING GIN (blind_hashes);

CREATE INDEX IF NOT EXISTS idx_session_search_file_gin
    ON session_search_index USING GIN (file_hashes);

CREATE TABLE IF NOT EXISTS session_search_meta (
    project_id TEXT NOT NULL,
    session_id TEXT NOT NULL,
    sort_ts_ms BIGINT NOT NULL,
    source_lower TEXT NOT NULL,
    PRIMARY KEY (project_id, session_id),
    FOREIGN KEY (project_id, session_id) REFERENCES sessions(project_id, session_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_session_search_meta_project_ts
    ON session_search_meta (project_id, sort_ts_ms DESC, session_id COLLATE "C");

CREATE TABLE IF NOT EXISTS project_session_stats_shards (
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    shard SMALLINT NOT NULL,
    active_count BIGINT NOT NULL DEFAULT 0,
    max_sort_ts_ms BIGINT,
    PRIMARY KEY (project_id, shard)
);

CREATE TABLE IF NOT EXISTS retract_daily_counts (
    user_id TEXT NOT NULL,
    day_bucket BIGINT NOT NULL,
    count INTEGER NOT NULL,
    PRIMARY KEY(user_id, day_bucket)
);

CREATE TABLE IF NOT EXISTS read_audit_logs (
    id BIGSERIAL PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    session_id TEXT NOT NULL,
    viewer_user_id TEXT NOT NULL,
    viewer_email TEXT NOT NULL,
    viewer_role TEXT NOT NULL,
    surface TEXT NOT NULL,
    viewed_at_ms BIGINT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_read_audit_logs_tenant_id
    ON read_audit_logs (tenant_id, id DESC);

ALTER TABLE tenants ADD COLUMN IF NOT EXISTS github_webhook_wrapped_dek BYTEA;
ALTER TABLE tenants ADD COLUMN IF NOT EXISTS github_webhook_secret_enc BYTEA;

CREATE TABLE IF NOT EXISTS webhook_deliveries (
    scope_key TEXT NOT NULL,
    delivery_id TEXT NOT NULL,
    received_at_ms BIGINT NOT NULL,
    PRIMARY KEY(scope_key, delivery_id)
);

CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_received
    ON webhook_deliveries (received_at_ms);

CREATE TABLE IF NOT EXISTS project_pull_requests (
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    pr_number BIGINT NOT NULL,
    title TEXT NOT NULL,
    state TEXT NOT NULL,
    head_branch TEXT NOT NULL,
    base_branch TEXT NOT NULL,
    head_sha TEXT NOT NULL,
    merge_commit_sha TEXT,
    is_default_branch BOOLEAN NOT NULL DEFAULT FALSE,
    reverts_pr_number BIGINT,
    superseded_by_pr BIGINT,
    touched_files TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    html_url TEXT,
    opened_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL,
    merged_at_ms BIGINT,
    PRIMARY KEY(project_id, pr_number)
);

CREATE INDEX IF NOT EXISTS idx_ppr_project_window
    ON project_pull_requests (project_id, (COALESCE(merged_at_ms, updated_at_ms)) DESC, opened_at_ms);

CREATE INDEX IF NOT EXISTS idx_ppr_project_head_branch
    ON project_pull_requests (project_id, head_branch);

CREATE INDEX IF NOT EXISTS idx_ppr_project_head_sha7
    ON project_pull_requests (project_id, (LOWER(LEFT(head_sha, 7))));

CREATE INDEX IF NOT EXISTS idx_ppr_project_merge_sha7
    ON project_pull_requests (project_id, (LOWER(LEFT(merge_commit_sha, 7))))
    WHERE merge_commit_sha IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_ppr_project_html_url
    ON project_pull_requests (project_id, (RTRIM(html_url, '/')))
    WHERE html_url IS NOT NULL;

CREATE TABLE IF NOT EXISTS project_commits (
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    commit_sha TEXT NOT NULL,
    branch TEXT,
    pr_number BIGINT,
    message TEXT NOT NULL DEFAULT '',
    touched_files TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    committed_at_ms BIGINT NOT NULL,
    PRIMARY KEY(project_id, commit_sha)
);

CREATE INDEX IF NOT EXISTS idx_pcommits_project_pr
    ON project_commits (project_id, pr_number)
    WHERE pr_number IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_pcommits_project_branch
    ON project_commits (project_id, branch)
    WHERE branch IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_pcommits_project_sha7
    ON project_commits (project_id, (LOWER(LEFT(commit_sha, 7))));

CREATE TABLE IF NOT EXISTS session_lineage_links (
    project_id TEXT NOT NULL,
    session_id TEXT NOT NULL,
    pr_number BIGINT NOT NULL,
    confidence_tier TEXT NOT NULL,
    confidence_score INTEGER NOT NULL,
    matched_signals TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    matched_files TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    updated_at_ms BIGINT NOT NULL,
    PRIMARY KEY(project_id, session_id, pr_number),
    FOREIGN KEY (project_id, session_id) REFERENCES sessions(project_id, session_id) ON DELETE CASCADE,
    FOREIGN KEY (project_id, pr_number) REFERENCES project_pull_requests(project_id, pr_number) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_session_lineage_pr
    ON session_lineage_links (project_id, pr_number, confidence_score DESC);

CREATE TABLE IF NOT EXISTS session_commit_links (
    project_id TEXT NOT NULL,
    commit_sha TEXT NOT NULL,
    session_id TEXT NOT NULL,
    pr_number BIGINT,
    confidence_tier TEXT NOT NULL,
    confidence_score INTEGER NOT NULL,
    updated_at_ms BIGINT NOT NULL,
    PRIMARY KEY(project_id, commit_sha, session_id),
    FOREIGN KEY (project_id, session_id) REFERENCES sessions(project_id, session_id) ON DELETE CASCADE
);

DROP INDEX IF EXISTS idx_session_commit_lookup;
CREATE INDEX IF NOT EXISTS idx_session_commit_session
    ON session_commit_links (project_id, session_id);

CREATE TABLE IF NOT EXISTS web_sessions (
    session_token_hash TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    csrf_token TEXT NOT NULL,
    expires_at_ms BIGINT NOT NULL,
    created_at_ms BIGINT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_web_sessions_expires
    ON web_sessions (expires_at_ms);

CREATE TABLE IF NOT EXISTS session_blob_chunks (
    project_id TEXT NOT NULL,
    session_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    chunk_seq INTEGER NOT NULL,
    encrypted_payload BYTEA NOT NULL,
    PRIMARY KEY (project_id, session_id, kind, chunk_seq),
    FOREIGN KEY (project_id, session_id) REFERENCES sessions(project_id, session_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS webhook_lineage_jobs (
    id BIGSERIAL PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    scope_json TEXT NOT NULL,
    after_linked_session_id TEXT,
    linked_done BOOLEAN NOT NULL DEFAULT FALSE,
    status TEXT NOT NULL DEFAULT 'pending',
    attempts INTEGER NOT NULL DEFAULT 0,
    next_run_at_ms BIGINT NOT NULL,
    lease_until_ms BIGINT,
    last_error TEXT,
    created_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_webhook_lineage_jobs_runnable
    ON webhook_lineage_jobs (next_run_at_ms ASC, id ASC)
    WHERE status = 'pending';

CREATE TABLE IF NOT EXISTS web_login_tickets (
    ticket_hash TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at_ms BIGINT NOT NULL,
    created_at_ms BIGINT NOT NULL
);

ALTER TABLE projects ADD COLUMN IF NOT EXISTS merged_pr_seq BIGINT NOT NULL DEFAULT 0;
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS lineage_eval_seq BIGINT NOT NULL DEFAULT 0;
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS lineage_input_seq BIGINT NOT NULL DEFAULT 0;

CREATE OR REPLACE FUNCTION recall_commit_touches_merged_pr(
    p_project_id TEXT,
    p_sha TEXT,
    p_branch TEXT,
    p_pr_number BIGINT,
    p_committed_at_ms BIGINT
)
RETURNS BOOLEAN
LANGUAGE sql
STABLE
AS $$
    SELECT EXISTS (
        SELECT 1 FROM project_pull_requests pr
        WHERE pr.project_id = p_project_id
          AND pr.state = 'merged'
          AND pr.is_default_branch = TRUE
          AND (
              (p_pr_number IS NOT NULL AND pr.pr_number = p_pr_number)
              OR (
                  p_branch IS NOT NULL
                  AND pr.head_branch = p_branch
                  AND (p_pr_number IS NULL OR p_pr_number = pr.pr_number)
                  AND (
                      (LENGTH(p_sha) >= 7 AND LOWER(LEFT(pr.head_sha, 7)) = LOWER(LEFT(p_sha, 7)))
                      OR (
                          p_committed_at_ms >= pr.opened_at_ms - 1209600000
                          AND p_committed_at_ms <= COALESCE(pr.merged_at_ms, pr.updated_at_ms) + 7200000
                      )
                  )
              )
              OR (
                  LENGTH(p_sha) >= 7
                  AND (
                      LOWER(LEFT(pr.head_sha, 7)) = LOWER(LEFT(p_sha, 7))
                      OR (pr.merge_commit_sha IS NOT NULL AND LOWER(LEFT(pr.merge_commit_sha, 7)) = LOWER(LEFT(p_sha, 7)))
                  )
              )
          )
    );
$$;

CREATE OR REPLACE FUNCTION recall_bump_project_merged_pr_seq()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    IF TG_TABLE_NAME = 'project_pull_requests' THEN
        IF TG_OP = 'DELETE' THEN
            IF OLD.state = 'merged' AND OLD.is_default_branch = TRUE THEN
                UPDATE projects SET merged_pr_seq = merged_pr_seq + 1 WHERE id = OLD.project_id;
            END IF;
            RETURN OLD;
        ELSIF TG_OP = 'INSERT' THEN
            IF NEW.state = 'merged' AND NEW.is_default_branch = TRUE THEN
                UPDATE projects SET merged_pr_seq = merged_pr_seq + 1 WHERE id = NEW.project_id;
            END IF;
            RETURN NEW;
        ELSIF TG_OP = 'UPDATE' THEN
            IF ((OLD.state = 'merged' AND OLD.is_default_branch = TRUE)
                IS DISTINCT FROM (NEW.state = 'merged' AND NEW.is_default_branch = TRUE))
               OR (NEW.state = 'merged' AND NEW.is_default_branch = TRUE AND (
                   NEW.head_branch IS DISTINCT FROM OLD.head_branch
                   OR NEW.base_branch IS DISTINCT FROM OLD.base_branch
                   OR NEW.head_sha IS DISTINCT FROM OLD.head_sha
                   OR NEW.merge_commit_sha IS DISTINCT FROM OLD.merge_commit_sha
                   OR NEW.touched_files IS DISTINCT FROM OLD.touched_files
                   OR NEW.html_url IS DISTINCT FROM OLD.html_url
                   OR NEW.opened_at_ms IS DISTINCT FROM OLD.opened_at_ms
                   OR COALESCE(NEW.merged_at_ms, NEW.updated_at_ms)
                      IS DISTINCT FROM COALESCE(OLD.merged_at_ms, OLD.updated_at_ms)
               )) THEN
                UPDATE projects SET merged_pr_seq = merged_pr_seq + 1 WHERE id = NEW.project_id;
            END IF;
            RETURN NEW;
        END IF;
    ELSIF TG_TABLE_NAME = 'project_commits' THEN
        IF TG_OP = 'UPDATE'
           AND NEW.commit_sha IS NOT DISTINCT FROM OLD.commit_sha
           AND NEW.branch IS NOT DISTINCT FROM OLD.branch
           AND NEW.pr_number IS NOT DISTINCT FROM OLD.pr_number
           AND NEW.touched_files IS NOT DISTINCT FROM OLD.touched_files
           AND NEW.committed_at_ms IS NOT DISTINCT FROM OLD.committed_at_ms THEN
            RETURN NEW;
        END IF;
        IF TG_OP <> 'DELETE'
           AND recall_commit_touches_merged_pr(NEW.project_id, NEW.commit_sha, NEW.branch, NEW.pr_number, NEW.committed_at_ms) THEN
            UPDATE projects SET merged_pr_seq = merged_pr_seq + 1 WHERE id = NEW.project_id;
            RETURN NEW;
        END IF;
        IF TG_OP <> 'INSERT'
           AND recall_commit_touches_merged_pr(OLD.project_id, OLD.commit_sha, OLD.branch, OLD.pr_number, OLD.committed_at_ms) THEN
            UPDATE projects SET merged_pr_seq = merged_pr_seq + 1 WHERE id = OLD.project_id;
        END IF;
        IF TG_OP = 'DELETE' THEN
            RETURN OLD;
        END IF;
        RETURN NEW;
    END IF;
    RETURN NULL;
END;
$$;

DROP TRIGGER IF EXISTS trg_ppr_bump_merged_pr_seq ON project_pull_requests;
CREATE TRIGGER trg_ppr_bump_merged_pr_seq
    AFTER INSERT OR UPDATE OR DELETE
    ON project_pull_requests
    FOR EACH ROW
    EXECUTE FUNCTION recall_bump_project_merged_pr_seq();

DROP TRIGGER IF EXISTS trg_pcommits_bump_merged_pr_seq ON project_commits;
CREATE TRIGGER trg_pcommits_bump_merged_pr_seq
    AFTER INSERT OR UPDATE OR DELETE
    ON project_commits
    FOR EACH ROW
    EXECUTE FUNCTION recall_bump_project_merged_pr_seq();
"#;

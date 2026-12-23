use std::collections::BTreeSet;

use serde::Deserialize;
use team_proto::remote::normalize_remote;

#[derive(Debug, Deserialize)]
pub struct WebhookRepo {
    #[serde(default)]
    pub full_name: Option<String>,
    #[serde(default)]
    pub html_url: Option<String>,
    #[serde(default)]
    pub clone_url: Option<String>,
    #[serde(default)]
    pub ssh_url: Option<String>,
    #[serde(default)]
    pub default_branch: Option<String>,
}

impl WebhookRepo {
    pub fn normalized_candidates(&self) -> Vec<String> {
        let mut set = BTreeSet::new();
        for raw in [&self.html_url, &self.clone_url, &self.ssh_url]
            .into_iter()
            .flatten()
        {
            let norm = normalize_remote(raw);
            if !norm.is_empty() {
                set.insert(norm);
            }
        }
        if let Some(full) = &self.full_name {
            let norm = normalize_remote(&format!("github.com/{full}"));
            if !norm.is_empty() {
                set.insert(norm);
            }
        }
        set.into_iter().collect()
    }
}

#[derive(Debug, Deserialize)]
pub struct PushCommitPayload {
    pub id: String,
    #[serde(default)]
    pub message: String,
    #[serde(default)]
    pub timestamp: Option<String>,
    #[serde(default)]
    pub added: Vec<String>,
    #[serde(default)]
    pub modified: Vec<String>,
    #[serde(default)]
    pub removed: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct PushWebhookPayload {
    #[serde(rename = "ref", default)]
    pub git_ref: String,
    pub repository: WebhookRepo,
    #[serde(default)]
    pub commits: Vec<PushCommitPayload>,
}

#[derive(Debug, Deserialize)]
pub struct PullRefPayload {
    #[serde(rename = "ref")]
    pub branch: String,
    pub sha: String,
}

#[derive(Debug, Deserialize)]
pub struct PullFileEntry {
    pub filename: String,
}

#[derive(Debug, Deserialize)]
pub struct PullRequestBody {
    pub number: i64,
    pub title: String,
    pub state: String,
    #[serde(default)]
    pub merged: bool,
    #[serde(default)]
    pub body: Option<String>,
    pub head: PullRefPayload,
    pub base: PullRefPayload,
    #[serde(default)]
    pub merge_commit_sha: Option<String>,
    #[serde(default)]
    pub html_url: Option<String>,
    #[serde(default)]
    pub created_at: Option<String>,
    #[serde(default)]
    pub updated_at: Option<String>,
    #[serde(default)]
    pub merged_at: Option<String>,
    #[serde(default)]
    pub changed_files_paths: Vec<String>,
    #[serde(default)]
    pub files: Vec<PullFileEntry>,
}

#[derive(Debug, Deserialize)]
pub struct PullRequestWebhookPayload {
    pub pull_request: PullRequestBody,
    pub repository: WebhookRepo,
}

pub(crate) const UPSERT_PULL_REQUEST_SQL: &str = "INSERT INTO project_pull_requests (
    project_id, pr_number, title, state, head_branch, base_branch,
    head_sha, merge_commit_sha, is_default_branch, reverts_pr_number,
    touched_files, html_url, opened_at_ms, updated_at_ms, merged_at_ms
 ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
 ON CONFLICT (project_id, pr_number) DO UPDATE SET
    title = CASE
        WHEN (EXCLUDED.state = 'merged' AND (project_pull_requests.state <> 'merged' OR EXCLUDED.updated_at_ms >= project_pull_requests.updated_at_ms))
          OR (project_pull_requests.state <> 'merged' AND EXCLUDED.updated_at_ms >= project_pull_requests.updated_at_ms)
        THEN EXCLUDED.title
        ELSE project_pull_requests.title
    END,
    state = CASE
        WHEN project_pull_requests.state = 'merged' OR EXCLUDED.state = 'merged' THEN 'merged'
        WHEN EXCLUDED.updated_at_ms >= project_pull_requests.updated_at_ms THEN EXCLUDED.state
        ELSE project_pull_requests.state
    END,
    head_branch = CASE
        WHEN (EXCLUDED.state = 'merged' AND (project_pull_requests.state <> 'merged' OR EXCLUDED.updated_at_ms >= project_pull_requests.updated_at_ms))
          OR (project_pull_requests.state <> 'merged' AND EXCLUDED.updated_at_ms >= project_pull_requests.updated_at_ms)
        THEN EXCLUDED.head_branch
        ELSE project_pull_requests.head_branch
    END,
    base_branch = CASE
        WHEN (EXCLUDED.state = 'merged' AND (project_pull_requests.state <> 'merged' OR EXCLUDED.updated_at_ms >= project_pull_requests.updated_at_ms))
          OR (project_pull_requests.state <> 'merged' AND EXCLUDED.updated_at_ms >= project_pull_requests.updated_at_ms)
        THEN EXCLUDED.base_branch
        ELSE project_pull_requests.base_branch
    END,
    head_sha = CASE
        WHEN (EXCLUDED.state = 'merged' AND (project_pull_requests.state <> 'merged' OR EXCLUDED.updated_at_ms >= project_pull_requests.updated_at_ms))
          OR (project_pull_requests.state <> 'merged' AND EXCLUDED.updated_at_ms >= project_pull_requests.updated_at_ms)
        THEN EXCLUDED.head_sha
        ELSE project_pull_requests.head_sha
    END,
    merge_commit_sha = CASE
        WHEN EXCLUDED.state = 'merged' AND project_pull_requests.state <> 'merged'
        THEN EXCLUDED.merge_commit_sha
        WHEN EXCLUDED.state = 'merged' AND project_pull_requests.state = 'merged'
             AND EXCLUDED.updated_at_ms >= project_pull_requests.updated_at_ms
        THEN COALESCE(EXCLUDED.merge_commit_sha, project_pull_requests.merge_commit_sha)
        ELSE project_pull_requests.merge_commit_sha
    END,
    is_default_branch = CASE
        WHEN (EXCLUDED.state = 'merged' AND (project_pull_requests.state <> 'merged' OR EXCLUDED.updated_at_ms >= project_pull_requests.updated_at_ms))
          OR (project_pull_requests.state <> 'merged' AND EXCLUDED.updated_at_ms >= project_pull_requests.updated_at_ms)
        THEN EXCLUDED.is_default_branch
        ELSE project_pull_requests.is_default_branch
    END,
    reverts_pr_number = COALESCE(EXCLUDED.reverts_pr_number, project_pull_requests.reverts_pr_number),
    touched_files = CASE
        WHEN project_pull_requests.state = 'merged' AND EXCLUDED.state <> 'merged'
        THEN project_pull_requests.touched_files
        WHEN project_pull_requests.state = EXCLUDED.state
             AND EXCLUDED.updated_at_ms < project_pull_requests.updated_at_ms
             AND cardinality(project_pull_requests.touched_files) > 0
        THEN project_pull_requests.touched_files
        ELSE ARRAY(
            SELECT DISTINCT f FROM unnest(project_pull_requests.touched_files || EXCLUDED.touched_files) AS f
        )
    END,
    html_url = COALESCE(EXCLUDED.html_url, project_pull_requests.html_url),
    opened_at_ms = LEAST(project_pull_requests.opened_at_ms, EXCLUDED.opened_at_ms),
    updated_at_ms = GREATEST(project_pull_requests.updated_at_ms, EXCLUDED.updated_at_ms),
    merged_at_ms = COALESCE(project_pull_requests.merged_at_ms, EXCLUDED.merged_at_ms)
 RETURNING opened_at_ms, COALESCE(merged_at_ms, updated_at_ms), merge_commit_sha, html_url, head_branch, base_branch, head_sha";

use std::collections::BTreeSet;

use team_proto::api::LineageConfidenceTier;
use tokio_postgres::Transaction;

use crate::state::ApiError;

pub const HOUR_MS: i64 = 3_600_000;
pub const DAY_MS: i64 = 86_400_000;

pub fn to_epoch_ms(ts: i64) -> i64 {
    if ts > 0 && ts < 100_000_000_000 {
        ts.saturating_mul(1000)
    } else {
        ts
    }
}

pub fn parse_rfc3339_ms(input: &str) -> Option<i64> {
    let s = input.trim();
    if s.len() < 20 || !s.is_ascii() {
        return None;
    }
    let bytes = s.as_bytes();
    if bytes[4] != b'-' || bytes[7] != b'-' || (bytes[10] != b'T' && bytes[10] != b't') {
        return None;
    }
    if bytes[13] != b':' || bytes[16] != b':' {
        return None;
    }
    let year: i64 = s[0..4].parse().ok()?;
    let month: u32 = s[5..7].parse().ok()?;
    let day: u32 = s[8..10].parse().ok()?;
    let hour: i64 = s[11..13].parse().ok()?;
    let minute: i64 = s[14..16].parse().ok()?;
    let second: i64 = s[17..19].parse().ok()?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=60).contains(&second)
    {
        return None;
    }
    let mut idx = 19usize;
    let mut millis: i64 = 0;
    if idx < bytes.len() && bytes[idx] == b'.' {
        idx += 1;
        let frac_start = idx;
        while idx < bytes.len() && bytes[idx].is_ascii_digit() {
            idx += 1;
        }
        let frac = &s[frac_start..idx];
        if frac.is_empty() {
            return None;
        }
        let mut scale = 100i64;
        for ch in frac.bytes().take(3) {
            millis += i64::from(ch - b'0') * scale;
            scale /= 10;
        }
    }
    if idx >= bytes.len() {
        return None;
    }
    let offset_secs: i64 = match bytes[idx] {
        b'Z' | b'z' if idx + 1 == bytes.len() => 0,
        b'+' | b'-' if idx + 6 == bytes.len() && bytes[idx + 3] == b':' => {
            let sign = if bytes[idx] == b'+' { 1 } else { -1 };
            let oh: i64 = s[idx + 1..idx + 3].parse().ok()?;
            let om: i64 = s[idx + 4..idx + 6].parse().ok()?;
            if oh > 23 || om > 59 {
                return None;
            }
            sign * (oh * 3600 + om * 60)
        }
        _ => return None,
    };
    let days = days_from_civil(year, month, day);
    let secs = days
        .checked_mul(86_400)?
        .checked_add(hour * 3600 + minute * 60 + second)?
        .checked_sub(offset_secs)?;
    secs.checked_mul(1000)?.checked_add(millis)
}

fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

pub fn sha_matches(a: &str, b: &str) -> bool {
    let a = a.trim().to_ascii_lowercase();
    let b = b.trim().to_ascii_lowercase();
    if a.len() < 7 || b.len() < 7 {
        return false;
    }
    if !a.bytes().all(|c| c.is_ascii_hexdigit()) || !b.bytes().all(|c| c.is_ascii_hexdigit()) {
        return false;
    }
    a == b || a.starts_with(&b) || b.starts_with(&a)
}

pub fn extract_revert_pr_hint(head_branch: &str, title: &str, body: &str) -> Option<i64> {
    if let Some(rest) = head_branch.strip_prefix("revert-")
        && let Some(num_str) = rest.split('-').next()
        && let Ok(num) = num_str.parse::<i64>()
        && num > 0
    {
        return Some(num);
    }
    for text in [title, body] {
        let lower = text.to_ascii_lowercase();
        let bytes = lower.as_bytes();
        let mut idx = 0usize;
        while idx < bytes.len() {
            let Some(pos) = lower[idx..].find("revert") else {
                break;
            };
            let start = idx + pos;
            let before_ok = start == 0 || !bytes[start - 1].is_ascii_alphanumeric();
            let mut cursor = start + 6;
            if cursor < bytes.len() && bytes[cursor] == b's' {
                cursor += 1;
            }
            if before_ok && cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
                while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
                    cursor += 1;
                }
                if cursor < bytes.len() && bytes[cursor] == b'#' {
                    cursor += 1;
                    let num_start = cursor;
                    while cursor < bytes.len() && bytes[cursor].is_ascii_digit() {
                        cursor += 1;
                    }
                    if cursor > num_start
                        && let Ok(num) = lower[num_start..cursor].parse::<i64>()
                        && num > 0
                    {
                        return Some(num);
                    }
                }
            }
            idx = start + 6;
        }
    }
    None
}

pub fn extract_reverted_commit_sha(text: &str) -> Option<String> {
    let lower = text.to_ascii_lowercase();
    let marker = "this reverts commit";
    let pos = lower.find(marker)?;
    let rest = lower[pos + marker.len()..].trim_start();
    let hex_len = rest.bytes().take_while(|b| b.is_ascii_hexdigit()).count();
    if (7..=40).contains(&hex_len) {
        Some(rest[..hex_len].to_string())
    } else {
        None
    }
}

pub fn extract_revert_quoted_title(title: &str) -> Option<String> {
    let trimmed = title.trim();
    let rest = trimmed
        .strip_prefix("Revert \"")
        .or_else(|| trimmed.strip_prefix("revert \""))?;
    let inner = rest.strip_suffix('"')?;
    let clean = inner.trim();
    if clean.is_empty() {
        None
    } else {
        Some(clean.to_string())
    }
}

pub async fn detect_and_mark_reverted_pr(
    tx: &Transaction<'_>,
    project_id: &str,
    pr_number: i64,
    head_branch: &str,
    title: &str,
    body: &str,
) -> Result<Option<i64>, ApiError> {
    let mut target_pr =
        extract_revert_pr_hint(head_branch, title, body).filter(|n| *n != pr_number);
    if target_pr.is_none()
        && let Some(sha) =
            extract_reverted_commit_sha(body).or_else(|| extract_reverted_commit_sha(title))
    {
        let rows = tx
            .query(
                "SELECT pr_number, head_sha, merge_commit_sha
                 FROM project_pull_requests
                 WHERE project_id = $1 AND state = 'merged' AND pr_number <> $2",
                &[&project_id, &pr_number],
            )
            .await
            .map_err(ApiError::internal)?;
        for row in rows {
            let num: i64 = row.get(0);
            let head_sha: String = row.get(1);
            let merge_sha: Option<String> = row.get(2);
            if sha_matches(&sha, &head_sha)
                || merge_sha.as_deref().is_some_and(|m| sha_matches(&sha, m))
            {
                target_pr = Some(num);
                break;
            }
        }
    }
    if target_pr.is_none()
        && let Some(orig_title) = extract_revert_quoted_title(title)
    {
        let row = tx
            .query_opt(
                "SELECT pr_number FROM project_pull_requests
                 WHERE project_id = $1 AND state = 'merged' AND pr_number <> $2 AND title = $3
                 ORDER BY pr_number DESC LIMIT 1",
                &[&project_id, &pr_number, &orig_title],
            )
            .await
            .map_err(ApiError::internal)?;
        if let Some(row) = row {
            target_pr = Some(row.get(0));
        }
    }
    if let Some(reverted) = target_pr {
        let updated = tx
            .execute(
                "UPDATE project_pull_requests
                 SET superseded_by_pr = $1
                 WHERE project_id = $2 AND pr_number = $3 AND state = 'merged'",
                &[&pr_number, &project_id, &reverted],
            )
            .await
            .map_err(ApiError::internal)?;
        if updated > 0 {
            return Ok(Some(reverted));
        }
    }
    Ok(None)
}

#[derive(Debug, Clone)]
pub struct PrRecord {
    pub pr_number: i64,
    pub state: String,
    pub head_branch: String,
    pub base_branch: String,
    pub head_sha: String,
    pub merge_commit_sha: Option<String>,
    pub is_default_branch: bool,
    pub superseded_by_pr: Option<i64>,
    pub touched_files: BTreeSet<String>,
    pub commit_shas: Vec<String>,
    pub html_url: Option<String>,
    pub opened_at_ms: i64,
    pub updated_at_ms: i64,
    pub merged_at_ms: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct SessionRecord {
    pub session_id: String,
    pub started_at_ms: i64,
    pub updated_at_ms: i64,
    pub git_branch: Option<String>,
    pub head_commit: Option<String>,
    pub touched_files: BTreeSet<String>,
    pub raw_targets: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct MatchScore {
    pub tier: LineageConfidenceTier,
    pub score: i32,
    pub signals: Vec<String>,
    pub matched_files: Vec<String>,
}

pub fn strip_branch_ref(raw: &str) -> &str {
    let trimmed = raw.trim();
    trimmed
        .strip_prefix("refs/heads/")
        .or_else(|| trimmed.strip_prefix("origin/"))
        .unwrap_or(trimmed)
}

pub fn is_generic_branch(branch: &str, base_branch: &str) -> bool {
    let b = strip_branch_ref(branch);
    let base = strip_branch_ref(base_branch);
    b.is_empty()
        || b.eq_ignore_ascii_case("HEAD")
        || (!base.is_empty() && b == base)
        || matches!(
            b,
            "main" | "master" | "trunk" | "develop" | "dev" | "staging" | "production" | "prod"
        )
}

fn contains_bounded(target: &str, pat: &str) -> bool {
    let mut i = 0;
    while !pat.is_empty()
        && let Some(p) = target[i..].find(pat)
    {
        i += p + pat.len();
        if target
            .as_bytes()
            .get(i)
            .is_none_or(|b| !b.is_ascii_alphanumeric())
        {
            return true;
        }
    }
    false
}

fn contains_pr_number_path(target: &str, pr_number: i64) -> bool {
    contains_bounded(target, &format!("/pull/{pr_number}"))
}

pub fn score_session_pr(session: &SessionRecord, pr: &PrRecord) -> Option<MatchScore> {
    let mut signals = Vec::new();
    let mut exact = false;

    let matched_files: Vec<String> = session
        .touched_files
        .intersection(&pr.touched_files)
        .cloned()
        .collect();

    let non_generic_session_branch = session
        .git_branch
        .as_deref()
        .map(strip_branch_ref)
        .filter(|b| !is_generic_branch(b, &pr.base_branch));

    let branch_match =
        non_generic_session_branch.is_some_and(|b| b == strip_branch_ref(&pr.head_branch));

    let pr_end = pr.merged_at_ms.unwrap_or(pr.updated_at_ms);
    let in_window = session.started_at_ms <= pr_end.saturating_add(2 * HOUR_MS)
        && session.updated_at_ms.saturating_add(14 * DAY_MS) >= pr.opened_at_ms;

    if let Some(hc) = &session.head_commit
        && non_generic_session_branch.is_some()
        && ((branch_match && (in_window || sha_matches(hc, &pr.head_sha)))
            || (!matched_files.is_empty() && in_window))
        && !pr
            .merge_commit_sha
            .as_deref()
            .is_some_and(|m| !sha_matches(&pr.head_sha, m) && sha_matches(hc, m))
        && (sha_matches(hc, &pr.head_sha) || pr.commit_shas.iter().any(|c| sha_matches(hc, c)))
    {
        exact = true;
        signals.push("exact_sha".to_string());
    }
    if !exact {
        for target in &session.raw_targets {
            if (pr.head_sha.is_ascii()
                && pr.head_sha.len() >= 7
                && target.contains(&pr.head_sha[..7]))
                || pr
                    .merge_commit_sha
                    .as_deref()
                    .is_some_and(|m| m.is_ascii() && m.len() >= 7 && target.contains(&m[..7]))
                || pr
                    .html_url
                    .as_deref()
                    .is_some_and(|u| contains_bounded(target, u.trim_end_matches('/')))
                || contains_pr_number_path(target, pr.pr_number)
            {
                exact = true;
                signals.push("direct_observation".to_string());
                break;
            }
        }
    }

    if branch_match {
        signals.push("branch_match".to_string());
    }
    if in_window {
        signals.push("time_window".to_string());
    }
    if !matched_files.is_empty() {
        signals.push("file_overlap".to_string());
    }

    if exact {
        let score = if !matched_files.is_empty() || branch_match {
            98
        } else {
            95
        };
        return Some(MatchScore {
            tier: LineageConfidenceTier::ExactSha,
            score,
            signals,
            matched_files,
        });
    }

    if !in_window {
        return None;
    }

    let mut score = 0i32;
    if branch_match {
        score += 45;
    }
    if !matched_files.is_empty() {
        let denom = session
            .touched_files
            .len()
            .min(pr.touched_files.len())
            .max(1);
        let overlap_bonus = ((matched_files.len() * 20) / denom) as i32;
        score += 25 + overlap_bonus.min(20);
    }
    if in_window {
        score += 15;
    }

    if score >= 70 && (branch_match || !matched_files.is_empty()) {
        Some(MatchScore {
            tier: LineageConfidenceTier::BranchAndFiles,
            score: score.min(94),
            signals,
            matched_files,
        })
    } else if score >= 55 && !matched_files.is_empty() {
        Some(MatchScore {
            tier: LineageConfidenceTier::PatchCorrelated,
            score,
            signals,
            matched_files,
        })
    } else if branch_match && in_window {
        Some(MatchScore {
            tier: LineageConfidenceTier::PatchCorrelated,
            score: 60,
            signals,
            matched_files,
        })
    } else {
        None
    }
}

pub fn format_pr_badge(
    pr_number: i64,
    state: &str,
    head_branch: &str,
    superseded_by: Option<i64>,
) -> String {
    match state {
        "merged" => match superseded_by {
            Some(m) if m > 0 => format!("Merged in PR #{pr_number} (Superseded by PR #{m})"),
            Some(_) => format!("Merged in PR #{pr_number} (Superseded by revert commit)"),
            None => format!("Merged in PR #{pr_number}"),
        },
        "open" => format!("Open on branch {head_branch}"),
        _ => "Uncommitted / Abandoned".to_string(),
    }
}

#[cfg(test)]
#[path = "lineage_score_tests.rs"]
mod tests;

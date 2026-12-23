use super::*;

#[test]
fn rfc3339_and_epoch_normalization() {
    assert_eq!(parse_rfc3339_ms("1970-01-01T00:00:00Z"), Some(0));
    assert_eq!(
        parse_rfc3339_ms("2026-12-12T05:56:46Z"),
        Some(1_797_055_006_000)
    );
    assert_eq!(
        parse_rfc3339_ms("2026-12-11T21:56:46-08:00"),
        Some(1_797_055_006_000)
    );
    assert_eq!(to_epoch_ms(1_797_055_006), 1_797_055_006_000);
    assert_eq!(to_epoch_ms(1_797_055_006_000), 1_797_055_006_000);
}

#[test]
fn revert_hint_extraction() {
    assert_eq!(
        extract_revert_pr_hint("revert-42-feat-auth", "Revert \"add auth\"", ""),
        Some(42)
    );
    assert_eq!(
        extract_revert_pr_hint("fix/rollback", "Revert #19 auth change", ""),
        Some(19)
    );
    assert_eq!(
        extract_revert_quoted_title("Revert \"feat: add auth\""),
        Some("feat: add auth".to_string())
    );
    assert_eq!(
        extract_reverted_commit_sha("This reverts commit abcdef1234567890."),
        Some("abcdef1234567890".to_string())
    );
}

#[test]
fn squash_merge_correlates_without_commit_trailers() {
    let mut s_files = BTreeSet::new();
    s_files.insert("src/auth.rs".to_string());
    s_files.insert("src/router.rs".to_string());
    let mut p_files = BTreeSet::new();
    p_files.insert("src/auth.rs".to_string());
    p_files.insert("src/router.rs".to_string());

    let session = SessionRecord {
        session_id: "s1".to_string(),
        started_at_ms: 1_797_000_000_000,
        updated_at_ms: 1_797_000_600_000,
        git_branch: Some("feat/auth".to_string()),
        head_commit: Some("1111111111111111111111111111111111111111".to_string()),
        touched_files: s_files,
        raw_targets: Vec::new(),
    };
    let pr = PrRecord {
        pr_number: 42,
        state: "merged".to_string(),
        head_branch: "feat/auth".to_string(),
        base_branch: "main".to_string(),
        head_sha: "2222222222222222222222222222222222222222".to_string(),
        merge_commit_sha: Some("3333333333333333333333333333333333333333".to_string()),
        is_default_branch: true,
        superseded_by_pr: None,
        touched_files: p_files,
        commit_shas: Vec::new(),
        html_url: None,
        opened_at_ms: 1_797_000_300_000,
        updated_at_ms: 1_797_001_000_000,
        merged_at_ms: Some(1_797_001_000_000),
    };
    let scored = score_session_pr(&session, &pr).expect("should correlate");
    assert_eq!(scored.tier, LineageConfidenceTier::BranchAndFiles);
    assert!(scored.score >= 85);
    assert_eq!(
        format_pr_badge(42, "merged", "feat/auth", None),
        "Merged in PR #42"
    );
    assert_eq!(
        format_pr_badge(42, "merged", "feat/auth", Some(43)),
        "Merged in PR #42 (Superseded by PR #43)"
    );
    assert_eq!(
        format_pr_badge(42, "merged", "feat/auth", Some(0)),
        "Merged in PR #42 (Superseded by revert commit)"
    );
    assert!(!contains_pr_number_path(
        "https://github.com/acme/api/pull/12",
        1
    ));
    assert!(contains_pr_number_path(
        "https://github.com/acme/api/pull/12",
        12
    ));
    assert!(contains_pr_number_path(
        "https://github.com/acme/api/pull/12/files",
        12
    ));
}

#[test]
fn exact_sha_guards_generic_and_unrelated_branches() {
    let p_files = BTreeSet::from(["src/auth.rs".into()]);
    let pr = PrRecord {
        pr_number: 42,
        state: "merged".into(),
        head_branch: "feat/auth".into(),
        base_branch: "main".into(),
        head_sha: "2".repeat(40),
        merge_commit_sha: Some("3".repeat(40)),
        is_default_branch: true,
        superseded_by_pr: None,
        touched_files: p_files.clone(),
        commit_shas: vec!["2".repeat(40), "3".repeat(40)],
        html_url: None,
        opened_at_ms: 1_797_000_000_000,
        updated_at_ms: 1_797_001_000_000,
        merged_at_ms: Some(1_797_001_000_000),
    };
    let mk = |b: Option<&str>, sha: &str, f| SessionRecord {
        session_id: "s".into(),
        started_at_ms: 1_797_000_100_000,
        updated_at_ms: 1_797_000_500_000,
        git_branch: b.map(str::to_string),
        head_commit: Some(sha.into()),
        touched_files: f,
        raw_targets: Vec::new(),
    };
    for b in [
        Some("main"),
        Some("develop"),
        Some("HEAD"),
        None,
        Some("feat/b"),
    ] {
        assert!(score_session_pr(&mk(b, &pr.head_sha, BTreeSet::new()), &pr).is_none());
    }
    assert!(
        score_session_pr(
            &mk(Some("feat/auth"), &"3".repeat(40), BTreeSet::new()),
            &pr
        )
        .is_some_and(|m| m.tier != LineageConfidenceTier::ExactSha)
    );
    assert_eq!(
        score_session_pr(&mk(Some("wip/auth"), &pr.head_sha, p_files), &pr)
            .unwrap()
            .tier,
        LineageConfidenceTier::ExactSha
    );
}

use super::*;

#[test]
fn pii_rules_redact_all_fields_without_dollar_expansion() {
    let rules = CompiledPiiRules::compile(&[PiiPatternRule {
        name: "phone$0".into(),
        regex: r"\b\d{3}-\d{4}\b".into(),
    }])
    .unwrap();
    let good = r#"{"record_type":"session","session":{"id":"s1","source":"codex","source_id":"1","title":"Call 555-1234","git_branch":"feat/555-1234","repo_remote":"git@github.com:acme/api.git","started_at":100},"messages":[{"seq":1,"role":"user","content":"dial 555-1234 now"}],"events":[{"event_seq":1,"kind":"file_write","target":"src/555-1234.rs","files":[{"path":"src/555-1234.rs"}]}]}"#;
    let parsed: serde_json::Value = serde_json::from_str(good).unwrap();
    let session = payload(
        serde_json::from_value(parsed["session"].clone()).unwrap(),
        serde_json::from_value(parsed["messages"].clone()).unwrap(),
        serde_json::from_value(parsed["events"].clone()).unwrap(),
        "github.com/acme/api",
        &rules,
    );
    assert_eq!(session.title, "Call [REDACTED:phone$0]");
    assert_eq!(
        session.git_branch.as_deref(),
        Some("feat/[REDACTED:phone$0]")
    );
    assert_eq!(
        session.events[0].target.as_deref(),
        Some("src/[REDACTED:phone$0].rs")
    );
}

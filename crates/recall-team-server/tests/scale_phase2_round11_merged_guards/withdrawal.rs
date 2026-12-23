use super::*;

#[tokio::test]
async fn withdrawal_fences_late_uploads_only_for_the_original_author() {
    let Some((url, pool, owner)) = setup_r11m("withdraw").await else {
        return;
    };
    let repo = "github.com/acme/withdraw";
    enable_repo(&url, &owner, repo).await;
    let (uid, dev) = invite_dev(&url, &owner, "dev@withdraw.test").await;
    let db = pool.get().await.unwrap();
    let pid: String = db
        .query_one("SELECT id FROM projects", &[])
        .await
        .unwrap()
        .get(0);
    let endpoint = format!("{url}/v1/sessions/retract");
    let request = |sid: &str| {
        serde_json::json!({
            "project_id": pid, "session_id": sid, "operation_id": sid, "user_id": uid
        })
    };
    let retract = |sid: &str| post_json(endpoint.clone(), Some(dev.clone()), request(sid));
    let outcome = |(status, body): (u16, String)| {
        assert_eq!(status, 200);
        serde_json::from_str::<serde_json::Value>(&body).unwrap()["outcome"].clone()
    };
    let entry = |sid: &str| IngestV2SessionEntry {
        session: make_sess(
            sid,
            "codex",
            repo,
            now_ms(),
            "session",
            Some("body"),
            None,
            None,
            vec![],
        ),
        delta: None,
        replace_base: None,
    };
    assert_eq!(
        post_json(endpoint.clone(), Some(owner.clone()), request("late"))
            .await
            .0,
        403
    );
    assert_eq!(outcome(retract("late").await), "not_found");
    let late = send_v2(
        &url,
        &dev,
        repo,
        vec![entry("late"), entry("late~fork-123456abcdef")],
    )
    .await;
    assert_eq!(
        late.skipped_retracted_ids,
        ["late", "late~fork-123456abcdef"]
    );
    assert_eq!(
        send_v2(&url, &owner, repo, vec![entry("late")])
            .await
            .accepted,
        1
    );
    assert_eq!(outcome(retract("late").await), "not_found");
    assert_eq!(get_hit(&url, &owner, "late").await.session_id, "late");
    let fork = "merged~fork-123456abcdef";
    assert_eq!(
        send_v2(&url, &dev, repo, vec![entry("merged"), entry(fork)])
            .await
            .accepted,
        2
    );
    let mut conflict = request("merged");
    conflict["operation_id"] = "late".into();
    assert_eq!(
        post_json(endpoint.clone(), Some(dev.clone()), conflict)
            .await
            .0,
        409
    );
    db.execute(
        "UPDATE sessions SET is_merged_pr = TRUE,
         ingested_at_ms = CASE WHEN session_id = $1 THEN 1 ELSE ingested_at_ms END
         WHERE author_user_id = $2",
        &[&fork, &uid],
    )
    .await
    .unwrap();
    let (first, replay) = tokio::join!(retract("merged"), retract("merged"));
    assert_eq!(outcome(first), "anonymized_pending_maintainer");
    assert_eq!(outcome(replay), "anonymized_pending_maintainer");
    let row = db
        .query_one(
            "SELECT session_id, author_user_id FROM sessions WHERE session_id LIKE 'merged%'",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(row.get::<_, String>(0), fork);
    assert!(row.get::<_, Option<String>>(1).is_none());
    assert_eq!(
        db.query_one(
            "SELECT count FROM retract_daily_counts WHERE user_id = $1",
            &[&uid]
        )
        .await
        .unwrap()
        .get::<_, i32>(0),
        1
    );
    let mut repeated_target = request("merged");
    repeated_target["operation_id"] = "another".into();
    assert_eq!(
        outcome(post_json(endpoint.clone(), Some(dev.clone()), repeated_target).await),
        "anonymized_pending_maintainer"
    );
    let (withdrawal, _) = tokio::join!(
        retract("race"),
        send_v2(&url, &dev, repo, vec![entry("race")])
    );
    let result = outcome(withdrawal);
    assert!(result == "not_found" || result == "deleted");
    assert_eq!(outcome(retract("race").await), result);
    assert!(
        db.query_opt("SELECT 1 FROM sessions WHERE session_id = 'race'", &[])
            .await
            .unwrap()
            .is_none()
    );
}

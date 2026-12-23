use recall_team_server::admin::provision_owner_db;
use recall_team_server::db::connect_db_pool;
use recall_team_server::schema_migrations::{LATEST_MIGRATION_VERSION, MIGRATIONS};
use uuid::Uuid;

fn test_db_url() -> Option<String> {
    match std::env::var("TEST_DATABASE_URL") {
        Ok(url) if !url.trim().is_empty() => Some(url),
        _ if std::env::var("CI").is_ok() => panic!("TEST_DATABASE_URL must be set in CI"),
        _ => None,
    }
}

#[tokio::test]
async fn versioned_migrations_upgrade_checksum_and_concurrency() {
    let Some(db_url) = test_db_url() else {
        return;
    };
    let schema = format!("mig_{}", Uuid::new_v4().simple());

    let mut handles = Vec::new();
    for _ in 0..4 {
        let u = db_url.clone();
        let s = schema.clone();
        handles.push(tokio::spawn(async move {
            connect_db_pool(&u, Some(&s), 4).await
        }));
    }
    for handle in handles {
        handle
            .await
            .unwrap()
            .expect("concurrent bootstrap must succeed");
    }

    let pool = connect_db_pool(&db_url, Some(&schema), 4).await.unwrap();
    let db = pool.get().await.unwrap();
    let rows = db
        .query(
            "SELECT version, name, checksum FROM schema_migrations ORDER BY version ASC",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(rows.len(), MIGRATIONS.len());
    for (row, expected) in rows.iter().zip(MIGRATIONS.iter()) {
        assert_eq!(row.get::<_, i64>(0), expected.version);
        assert_eq!(row.get::<_, String>(1), expected.name);
        assert_eq!(row.get::<_, String>(2), expected.checksum());
    }

    let owner = provision_owner_db(&db, "Migration Co", "owner@mig.io")
        .await
        .unwrap();

    db.batch_execute(
        "DROP TABLE schema_migrations;
         CREATE TABLE IF NOT EXISTS schema_version (
             version INTEGER PRIMARY KEY,
             applied_at_ms BIGINT NOT NULL
         );
         INSERT INTO schema_version (version, applied_at_ms) VALUES (5, 1)
         ON CONFLICT (version) DO NOTHING;",
    )
    .await
    .unwrap();

    let upgraded = connect_db_pool(&db_url, Some(&schema), 4).await.unwrap();
    let upgraded_db = upgraded.get().await.unwrap();
    let max_ver: i64 = upgraded_db
        .query_one("SELECT MAX(version) FROM schema_migrations", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(max_ver, LATEST_MIGRATION_VERSION);
    let tenant_name: String = upgraded_db
        .query_one(
            "SELECT name FROM tenants WHERE id = $1",
            &[&owner.tenant_id],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(tenant_name, "Migration Co");

    upgraded_db
        .execute(
            "UPDATE schema_migrations SET checksum = 'tampered' WHERE version = 1",
            &[],
        )
        .await
        .unwrap();
    assert!(
        connect_db_pool(&db_url, Some(&schema), 4).await.is_err(),
        "checksum mismatch must be rejected"
    );
}

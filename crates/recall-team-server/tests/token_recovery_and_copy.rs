use std::sync::Arc;
use std::time::Duration;

use recall_team_server::admin::{issue_token_db, provision_owner_db};
use recall_team_server::crypto::{LocalEnvelopeKms, generate_random_32};
use recall_team_server::db::{DEFAULT_DB_POOL_SIZE, connect_db, connect_db_pool};
use recall_team_server::router::build_router;
use recall_team_server::state::AppState;
use team_proto::api::{
    ActivateInviteRequest, ActivateInviteResponse, ApiErrorBody, CreateGroupRequest,
    EnableProjectRequest, InviteUserRequest, InviteUserResponse, MeResponse, RevokeUserRequest,
    Role, Visibility,
};
use tokio::net::TcpListener;
use uuid::Uuid;

fn test_db_url() -> Option<String> {
    match std::env::var("TEST_DATABASE_URL") {
        Ok(url) if !url.trim().is_empty() => Some(url),
        _ if std::env::var("CI").is_ok() => {
            panic!("TEST_DATABASE_URL must be set in CI")
        }
        _ => None,
    }
}

struct TestServer {
    base_url: String,
    admin_token: String,
    schema: String,
    db_url: String,
}

async fn start_test_server() -> Option<TestServer> {
    let db_url = test_db_url()?;
    let schema = format!("t_{}", Uuid::new_v4().simple());
    let db = connect_db_pool(&db_url, Some(&schema), DEFAULT_DB_POOL_SIZE)
        .await
        .unwrap();
    let owner = {
        let client = db.get().await.unwrap();
        provision_owner_db(&client, "Acme Corp", "owner@acme.io")
            .await
            .unwrap()
    };
    let kms = Arc::new(LocalEnvelopeKms::new(generate_random_32()));
    let state = AppState::new(db, kms, Duration::from_secs(300)).unwrap();
    let app = build_router(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    Some(TestServer {
        base_url: format!("http://{addr}"),
        admin_token: owner.admin_token,
        schema,
        db_url,
    })
}

async fn post_raw<Req: serde::Serialize + Send + 'static>(
    url: String,
    token: Option<String>,
    body: Req,
) -> (u16, String) {
    tokio::task::spawn_blocking(move || {
        let agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build()
            .new_agent();
        let mut req = agent.post(&url);
        if let Some(t) = token {
            req = req.header("Authorization", &format!("Bearer {t}"));
        }
        let mut resp = req.send_json(&body).unwrap();
        let status = resp.status().as_u16();
        let text = resp.body_mut().read_to_string().unwrap();
        (status, text)
    })
    .await
    .unwrap()
}

async fn get_raw(url: String, token: String) -> (u16, String) {
    tokio::task::spawn_blocking(move || {
        let agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build()
            .new_agent();
        let mut resp = agent
            .get(&url)
            .header("Authorization", &format!("Bearer {token}"))
            .call()
            .unwrap();
        let status = resp.status().as_u16();
        let text = resp.body_mut().read_to_string().unwrap();
        (status, text)
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn issue_token_recovers_active_owner_disambiguates_tenants_and_rejects_unknown_or_revoked() {
    let Some(srv) = start_test_server().await else {
        return;
    };
    let db = connect_db(&srv.db_url, Some(&srv.schema)).await.unwrap();

    let recovered = issue_token_db(&db, "  OWNER@ACME.IO ", None).await.unwrap();
    assert!(recovered.token.starts_with("rtk_"));
    assert_eq!(recovered.email, "owner@acme.io");
    assert_eq!(recovered.tenant_name, "Acme Corp");
    assert!(recovered.is_admin);

    let (st, me_body) = get_raw(format!("{}/v1/me", srv.base_url), recovered.token.clone()).await;
    assert_eq!(st, 200, "{me_body}");
    let me: MeResponse = serde_json::from_str(&me_body).unwrap();
    assert_eq!(me.tenant_role, Some(Role::Owner));
    assert!(me.is_admin);

    let missing_err = issue_token_db(&db, "nobody@acme.io", None)
        .await
        .unwrap_err()
        .to_string();
    assert!(missing_err.contains("No user with email nobody@acme.io"));

    let (st, inv_body) = post_raw(
        format!("{}/v1/admin/invites", srv.base_url),
        Some(recovered.token.clone()),
        InviteUserRequest {
            email: "revoked@acme.io".into(),
            tenant_role: None,
            group_prefix: None,
            group_role: None,
            ttl_hours: Some(24),
        },
    )
    .await;
    assert_eq!(st, 200, "{inv_body}");
    let inv: InviteUserResponse = serde_json::from_str(&inv_body).unwrap();
    let (st, _) = post_raw(
        format!("{}/v1/auth/activate", srv.base_url),
        None,
        ActivateInviteRequest {
            invite_code: inv.invite_code,
        },
    )
    .await;
    assert_eq!(st, 200);
    let (st, _) = post_raw(
        format!("{}/v1/admin/users/revoke", srv.base_url),
        Some(recovered.token.clone()),
        RevokeUserRequest {
            email: "revoked@acme.io".into(),
        },
    )
    .await;
    assert_eq!(st, 200);

    let revoked_err = issue_token_db(&db, "revoked@acme.io", None)
        .await
        .unwrap_err()
        .to_string();
    assert!(revoked_err.contains("deactivated"));

    let second = provision_owner_db(&db, "Beta Corp", "owner@acme.io")
        .await
        .unwrap();
    let ambiguous_err = issue_token_db(&db, "owner@acme.io", None)
        .await
        .unwrap_err()
        .to_string();
    assert!(ambiguous_err.contains("--tenant"));

    let beta_token = issue_token_db(&db, "owner@acme.io", Some("Beta Corp"))
        .await
        .unwrap();
    assert_eq!(beta_token.tenant_id, second.tenant_id);
    assert_eq!(beta_token.tenant_name, "Beta Corp");
    assert!(beta_token.is_admin);
}

#[tokio::test]
async fn reinviting_owner_with_blank_tenant_role_preserves_owner_and_group_errors_are_clear() {
    let Some(srv) = start_test_server().await else {
        return;
    };

    let (st, no_group_body) = post_raw(
        format!("{}/v1/projects/enable", srv.base_url),
        Some(srv.admin_token.clone()),
        EnableProjectRequest {
            repo_remote: "git@github.com:acme/payments.git".into(),
            aliases: vec![],
            visibility: None,
        },
    )
    .await;
    assert_eq!(st, 403, "{no_group_body}");
    let no_group_err: ApiErrorBody = serde_json::from_str(&no_group_body).unwrap();
    assert_eq!(no_group_err.code, "outside_corporate_namespace");
    assert!(
        no_group_err
            .message
            .contains("No repository groups are configured for this workspace")
    );

    let (st, inv_body) = post_raw(
        format!("{}/v1/admin/invites", srv.base_url),
        Some(srv.admin_token.clone()),
        InviteUserRequest {
            email: "owner@acme.io".into(),
            tenant_role: None,
            group_prefix: None,
            group_role: None,
            ttl_hours: Some(24),
        },
    )
    .await;
    assert_eq!(st, 200, "{inv_body}");
    let inv: InviteUserResponse = serde_json::from_str(&inv_body).unwrap();

    let (st, act_body) = post_raw(
        format!("{}/v1/auth/activate", srv.base_url),
        None,
        ActivateInviteRequest {
            invite_code: inv.invite_code,
        },
    )
    .await;
    assert_eq!(st, 200, "{act_body}");
    let act: ActivateInviteResponse = serde_json::from_str(&act_body).unwrap();

    let (st, me_body) = get_raw(format!("{}/v1/me", srv.base_url), act.token.clone()).await;
    assert_eq!(st, 200, "{me_body}");
    let me: MeResponse = serde_json::from_str(&me_body).unwrap();
    assert_eq!(me.tenant_role, Some(Role::Owner));
    assert!(me.is_admin);

    let (st, grp_body) = post_raw(
        format!("{}/v1/admin/groups", srv.base_url),
        Some(act.token.clone()),
        CreateGroupRequest {
            host_prefix: "github.com/acme".into(),
            visibility: Visibility::Private,
            maintainer_only_create: false,
        },
    )
    .await;
    assert_eq!(st, 200, "{grp_body}");

    let (st, mismatch_body) = post_raw(
        format!("{}/v1/projects/enable", srv.base_url),
        Some(act.token),
        EnableProjectRequest {
            repo_remote: "git@github.com:other/repo.git".into(),
            aliases: vec![],
            visibility: None,
        },
    )
    .await;
    assert_eq!(st, 403, "{mismatch_body}");
    let mismatch_err: ApiErrorBody = serde_json::from_str(&mismatch_body).unwrap();
    assert_eq!(mismatch_err.code, "outside_corporate_namespace");
    assert!(
        mismatch_err
            .message
            .contains("does not match any allowed group prefix")
    );
}

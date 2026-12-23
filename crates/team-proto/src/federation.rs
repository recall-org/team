use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtensionManifest {
    pub name: String,
    pub version: String,
    pub protocol: u32,
    pub min_recall: String,
    pub service_version: u32,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub service_conflict: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case")]
pub enum TeamQueryRequest {
    SearchSessions {
        query: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        repo_remote: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        limit: Option<u32>,
    },
    SearchMessages {
        query: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        limit: Option<u32>,
    },
    ListSessions {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        repo_remote: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        author: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        limit: Option<u32>,
    },
    GetSession {
        session_id: String,
    },
    FileHistory {
        path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        repo_remote: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        limit: Option<u32>,
    },
    RetractSession {
        session_id: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TeamMessage {
    pub seq: u32,
    pub role: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<i64>,
    pub content: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TeamHit {
    pub session_id: String,
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub excerpt: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome_badge: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo_remote: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message_seq: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_seq: Option<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub messages: Vec<TeamMessage>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TeamErrorCode {
    NotConfigured,
    Offline,
    AccountRevoked,
    ProjectRevoked,
    InvalidRequest,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TeamQueryError {
    pub code: TeamErrorCode,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purge_repo_remote: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum TeamQueryResponse {
    Hits { hits: Vec<TeamHit> },
    Error { error: TeamQueryError },
}

impl TeamQueryResponse {
    pub fn error(code: TeamErrorCode, message: impl Into<String>) -> Self {
        Self::Error {
            error: TeamQueryError {
                code,
                message: message.into(),
                purge_repo_remote: None,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_uses_operation_tag() {
        let req: TeamQueryRequest =
            serde_json::from_str(r#"{"operation":"search_sessions","query":"x"}"#).unwrap();
        assert!(matches!(req, TeamQueryRequest::SearchSessions { .. }));
    }

    #[test]
    fn error_code_is_snake_case() {
        let json = serde_json::to_string(&TeamErrorCode::ProjectRevoked).unwrap();
        assert_eq!(json, "\"project_revoked\"");
    }

    #[test]
    fn response_round_trips() {
        let resp = TeamQueryResponse::error(TeamErrorCode::Offline, "down");
        let json = serde_json::to_string(&resp).unwrap();
        let back: TeamQueryResponse = serde_json::from_str(&json).unwrap();
        assert_eq!(resp, back);
        let hits = TeamQueryResponse::Hits { hits: vec![] };
        let json = serde_json::to_string(&hits).unwrap();
        assert_eq!(json, r#"{"hits":[]}"#);
        assert_eq!(
            serde_json::from_str::<TeamQueryResponse>(&json).unwrap(),
            hits
        );
    }

    #[test]
    fn minimal_hit_round_trips() {
        let json = r#"{"session_id":"s","source":"claude"}"#;
        let hit: TeamHit = serde_json::from_str(json).unwrap();
        assert_eq!(hit.title, None);
        assert!(hit.messages.is_empty());
        assert_eq!(serde_json::to_string(&hit).unwrap(), json);
    }

    #[test]
    fn full_hit_round_trips() {
        let hit = TeamHit {
            session_id: "s".into(),
            source: "claude".into(),
            title: Some("t".into()),
            excerpt: Some("e".into()),
            author: Some("a".into()),
            outcome_badge: Some("merged".into()),
            web_url: Some("https://example.com".into()),
            repo_remote: Some("github.com/o/r".into()),
            source_id: Some("sid".into()),
            started_at: Some(1),
            updated_at: Some(2),
            message_seq: Some(3),
            role: Some("user".into()),
            event_kind: Some("edit".into()),
            event_target: Some("src/lib.rs".into()),
            event_seq: Some(4),
            messages: vec![
                TeamMessage {
                    seq: 0,
                    role: "user".into(),
                    timestamp: Some(5),
                    content: "hi".into(),
                },
                TeamMessage {
                    seq: 1,
                    role: "assistant".into(),
                    timestamp: None,
                    content: "yo".into(),
                },
            ],
        };
        let json = serde_json::to_string(&hit).unwrap();
        assert_eq!(serde_json::from_str::<TeamHit>(&json).unwrap(), hit);
    }
}

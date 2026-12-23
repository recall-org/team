use std::io::{Read, Write};

use anyhow::{Context, Result};
use team_proto::federation::{TeamErrorCode, TeamQueryRequest, TeamQueryResponse};

use crate::config::load_config;
use crate::http::query_server;
use crate::keychain::load_token;

const MAX_QUERY_BYTES: u64 = 2 * 1024 * 1024;

pub fn run_query(input: impl Read, mut output: impl Write) -> Result<()> {
    let mut raw = Vec::new();
    input
        .take(MAX_QUERY_BYTES + 1)
        .read_to_end(&mut raw)
        .context("read request from stdin")?;
    let response = if raw.len() as u64 > MAX_QUERY_BYTES {
        TeamQueryResponse::error(TeamErrorCode::InvalidRequest, "request exceeds 2 MiB")
    } else {
        if let Ok(crate::retractions::Notification::Deliver {
            index_id,
            operation_id,
            session_key,
        }) = serde_json::from_slice(&raw)
        {
            let outcome = crate::retractions::immediate(&index_id, &operation_id, &session_key)
                .unwrap_or("unconfirmed");
            serde_json::to_writer(
                &mut output,
                &serde_json::json!({"operation_id":operation_id,"outcome":outcome}),
            )?;
            writeln!(output)?;
            return Ok(());
        }
        match serde_json::from_slice::<TeamQueryRequest>(&raw) {
            Ok(TeamQueryRequest::RetractSession { .. }) => TeamQueryResponse::error(
                TeamErrorCode::InvalidRequest,
                "Upgrade Recall to deliver retractions to the original account.",
            ),
            Ok(req) => handle_request(req),
            Err(err) => TeamQueryResponse::error(
                TeamErrorCode::InvalidRequest,
                format!("invalid request: {err}"),
            ),
        }
    };
    serde_json::to_writer(&mut output, &response)?;
    writeln!(output)?;
    Ok(())
}

fn handle_request(req: TeamQueryRequest) -> TeamQueryResponse {
    let Ok(Some(mut cfg)) = load_config() else {
        return TeamQueryResponse::error(
            TeamErrorCode::NotConfigured,
            "Recall Team is not configured on this machine. Run `recall team login --server <url> --invite <code>`.",
        );
    };
    let Ok(Some(token)) = load_token(&cfg.server_url) else {
        return TeamQueryResponse::error(
            TeamErrorCode::NotConfigured,
            "Saved API token is missing. Run `recall team login --server <url> --invite <code>` or pass `--token <token>`.",
        );
    };
    query_server(&mut cfg, &token, &req)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oversized_query_is_invalid() {
        let big = vec![b' '; (MAX_QUERY_BYTES + 10) as usize];
        let mut out = Vec::new();
        run_query(&big[..], &mut out).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(v["error"]["code"], "invalid_request");
    }
}

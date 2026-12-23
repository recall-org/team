use serde_json::{Value, json};
use sha2::{Digest, Sha256};

pub fn page(remote: &str, after: i64, update: Option<(i64, Value)>) -> String {
    let fields = "metadata,messages,events-hot";
    let hash = |value: Value| hex::encode(Sha256::digest(value.to_string()));
    let stream = hash(json!([2, "test", remote, null, fields, true]));
    let scope = json!({"record_type":"scope","protocol_version":2,"changes_version":2,"index_id":"test","stream_id":stream,"after":after.to_string(),"remote":remote,"sources":null,"include":fields,"filter_event_files_to_project":true});
    let mut lines = vec![scope.to_string()];
    let mut last = after;
    if let Some((revision, mut change)) = update {
        last = revision;
        change["record_type"] = json!("upsert");
        change["schema_version"] = json!(7);
        change["copy_id"] = change["session"]["id"].clone();
        change["stable_id"] = json!(hash(json!(["codex", "1"])));
        change["revision"] = json!(last.to_string());
        change["prior_removal"] = json!(false);
        change["session"]["repo_remote"] = json!(remote);
        lines.push(change.to_string());
    }
    lines.push(
        json!({"record_type":"cursor","cursor":format!("{stream}.{last}"),"count":lines.len()-1})
            .to_string(),
    );
    lines.join("\n") + "\n"
}

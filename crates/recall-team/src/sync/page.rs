use super::*;
use anyhow::ensure;
use serde_json::Value;
use sha2::{Digest, Sha256};

const FIELDS: &str = "metadata,messages,events-hot";
pub(super) const LIMIT: usize = 25;

pub(super) fn hash(input: impl AsRef<[u8]>) -> String {
    hex::encode(Sha256::digest(input))
}

pub(super) struct Page {
    pub cursor: String,
    pub changes: Vec<Change>,
    pub digest: String,
}

pub(super) struct Change {
    pub id: String,
    pub stable: String,
    pub prior_removal: bool,
    pub session: Option<IngestSessionPayload>,
}

#[derive(Deserialize)]
struct Record {
    record_type: String,
    revision: String,
    copy_id: String,
    stable_id: String,
}

#[derive(Deserialize)]
struct Update {
    schema_version: u32,
    prior_removal: bool,
    session: RawSession,
    messages: Vec<TeamMessage>,
    events: Vec<RawEvent>,
}

fn relative(path: &str) -> bool {
    !path.is_empty()
        && !path.starts_with(['/', '\\', '~'])
        && path.as_bytes().get(1) != Some(&b':')
        && !path.split(['/', '\\']).any(|p| p == "..")
}

fn parse_change(
    line: &[u8],
    remote: &str,
    destination: &str,
    pii: &CompiledPiiRules,
    last: &mut i64,
) -> Result<Change> {
    let record: Record = serde_json::from_slice(line)?;
    let revision: i64 = record.revision.parse()?;
    ensure!(
        revision > *last
            && revision.to_string() == record.revision
            && !record.copy_id.is_empty()
            && record.stable_id.len() == 64
            && record
                .stable_id
                .bytes()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
        "Invalid Recall change identity or order."
    );
    *last = revision;
    let mut change = Change {
        id: record.copy_id,
        stable: record.stable_id,
        prior_removal: false,
        session: None,
    };
    match record.record_type.as_str() {
        "delete" | "retract" => {
            ensure!(
                serde_json::from_slice::<Value>(line)?
                    .as_object()
                    .is_some_and(|o| o.len() == 4),
                "Invalid Recall removal."
            );
        }
        "upsert" => {
            let Update {
                schema_version,
                prior_removal,
                session,
                messages,
                events,
            } = serde_json::from_slice(line)?;
            ensure!(
                schema_version == 7
                    && !session.local_only
                    && session.repo_remote.as_deref() == Some(remote)
                    && session.id == change.id
                    && !session.source.is_empty()
                    && !session.source_id.is_empty()
                    && hash(serde_json::to_vec(&(&session.source, &session.source_id))?)
                        == change.stable,
                "Recall returned a different session or project."
            );
            ensure!(
                messages.windows(2).all(|w| w[0].seq < w[1].seq)
                    && events.windows(2).all(|w| w[0].seq < w[1].seq)
                    && events.iter().all(|e| e.target.as_deref().is_none_or(|t| {
                        (t.is_empty() && !e.kind.starts_with("file_")) || relative(t)
                    }) && e.files.iter().all(|f| relative(&f.path))),
                "Invalid message order, event order or project file path."
            );
            change.prior_removal = prior_removal;
            change.session = Some(payload(session, messages, events, destination, pii));
        }
        _ => bail!("Unknown Recall change type."),
    }
    Ok(change)
}

pub(super) fn command(mut cmd: Command, remote: &str, cursor: &str) -> Command {
    cmd.args([
        "export",
        "--changes",
        cursor,
        "--include",
        FIELDS,
        "--filter-event-files-to-project",
        "--limit",
        &LIMIT.to_string(),
        "--project",
        remote,
    ]);
    cmd
}

impl Page {
    pub fn load(
        bytes: Vec<u8>,
        index: &str,
        remote: &str,
        destination: &str,
        cursor: &str,
        pii: &CompiledPiiRules,
    ) -> Result<Self> {
        let mut lines = bytes
            .strip_suffix(b"\n")
            .context("Incomplete Recall page.")?
            .split(|b| *b == b'\n');
        let scope: Value = serde_json::from_slice(lines.next().context("Missing Recall scope.")?)?;
        let stream = hash(serde_json::to_vec(&(
            2,
            index,
            remote,
            Value::Null,
            FIELDS,
            true,
        ))?);
        let mut last = if cursor == "0" {
            0
        } else {
            let (prefix, seq) = cursor.split_once('.').context("Invalid Recall cursor.")?;
            ensure!(
                prefix == stream,
                "Recall index or project changed. Reconcile the project before syncing."
            );
            seq.parse::<i64>()?
        };
        if scope["record_type"] == "scope"
            && scope["protocol_version"] == 2
            && scope["changes_version"] != 2
        {
            bail!(
                "Unsupported Recall export changes_version ({}). Upgrade Recall Core to a compatible version.",
                scope["changes_version"]
            );
        }
        ensure!(
            scope["record_type"] == "scope"
                && scope["protocol_version"] == 2
                && scope["changes_version"] == 2
                && scope["index_id"] == index
                && scope["stream_id"] == stream
                && scope["after"].as_str() == Some(last.to_string().as_str())
                && scope["remote"] == remote
                && scope.get("sources") == Some(&Value::Null)
                && scope["include"] == FIELDS
                && scope["filter_event_files_to_project"] == true,
            "Invalid Recall export scope. Upgrade Recall Core if your local version is outdated."
        );
        let end: Value =
            serde_json::from_slice(lines.next_back().context("Missing Recall cursor.")?)?;
        let mut changes = Vec::new();
        let mut ids = std::collections::HashSet::new();
        for line in lines {
            ensure!(changes.len() < LIMIT, "Recall exceeded the page limit.");
            let change = parse_change(line, remote, destination, pii, &mut last)?;
            ensure!(!ids.contains(&change.id), "Duplicate Recall session.");
            if change.session.is_some() {
                ids.insert(change.id.clone());
            }
            changes.push(change);
        }
        let cursor = format!("{stream}.{last}");
        ensure!(
            end["record_type"] == "cursor"
                && end["cursor"] == cursor
                && end["count"] == changes.len(),
            "Incomplete Recall change page."
        );
        Ok(Self {
            cursor,
            changes,
            digest: hash(bytes),
        })
    }
}

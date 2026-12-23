use std::collections::BTreeMap;

use crate::api::{IngestSessionPayload, advance_event_chain, advance_message_chain};

struct Ranked {
    orig_idx: usize,
    ts: i64,
    msg_chain: [u8; 32],
    ev_chain: [u8; 32],
    session: IngestSessionPayload,
}

type MetaKey<'a> = (
    &'a str,
    Option<&'a str>,
    Option<&'a str>,
    Option<&'a str>,
    i64,
    Option<i64>,
);

fn meta_key(s: &IngestSessionPayload) -> MetaKey<'_> {
    (
        &s.title,
        s.summary.as_deref(),
        s.git_branch.as_deref(),
        s.head_commit.as_deref(),
        s.started_at,
        s.updated_at,
    )
}

fn move_meta(dst: &mut IngestSessionPayload, src: IngestSessionPayload) {
    dst.title = src.title;
    dst.summary = src.summary;
    dst.git_branch = src.git_branch;
    dst.head_commit = src.head_commit;
    dst.started_at = src.started_at;
    dst.updated_at = src.updated_at;
}

pub fn coalesce_session_group<F>(
    group: Vec<IngestSessionPayload>,
    mut ts_of: F,
) -> Vec<IngestSessionPayload>
where
    F: FnMut(&IngestSessionPayload) -> i64,
{
    if group.len() <= 1 {
        return group;
    }
    let mut dedup: BTreeMap<(usize, usize, [u8; 32], [u8; 32]), Ranked> = BTreeMap::new();
    for (orig_idx, session) in group.into_iter().enumerate() {
        let ts = ts_of(&session);
        let msg_chain = advance_message_chain([0u8; 32], &session.messages);
        let ev_chain = advance_event_chain([0u8; 32], &session.events);
        let key = (
            session.messages.len(),
            session.events.len(),
            msg_chain,
            ev_chain,
        );
        match dedup.entry(key) {
            std::collections::btree_map::Entry::Vacant(v) => {
                v.insert(Ranked {
                    orig_idx,
                    ts,
                    msg_chain,
                    ev_chain,
                    session,
                });
            }
            std::collections::btree_map::Entry::Occupied(mut o) => {
                let prev = o.get_mut();
                prev.orig_idx = prev.orig_idx.min(orig_idx);
                if ts > prev.ts || (ts == prev.ts && meta_key(&session) > meta_key(&prev.session)) {
                    move_meta(&mut prev.session, session);
                    prev.ts = ts;
                }
            }
        }
    }
    let mut items: Vec<Ranked> = dedup.into_values().collect();
    items.sort_by(|a, b| {
        let a_len = a.session.messages.len() + a.session.events.len();
        let b_len = b.session.messages.len() + b.session.events.len();
        b_len
            .cmp(&a_len)
            .then_with(|| b.ts.cmp(&a.ts))
            .then_with(|| b.session.messages.len().cmp(&a.session.messages.len()))
            .then_with(|| b.msg_chain.cmp(&a.msg_chain))
            .then_with(|| b.ev_chain.cmp(&a.ev_chain))
    });
    let mut maximals: Vec<Ranked> = Vec::new();
    for item in items {
        let mut dom_count = 0usize;
        let mut only_idx = 0usize;
        for (idx, m) in maximals.iter().enumerate() {
            if item.session.messages.len() <= m.session.messages.len()
                && item.session.events.len() <= m.session.events.len()
                && item.msg_chain
                    == advance_message_chain(
                        [0u8; 32],
                        &m.session.messages[..item.session.messages.len()],
                    )
                && item.ev_chain
                    == advance_event_chain(
                        [0u8; 32],
                        &m.session.events[..item.session.events.len()],
                    )
            {
                dom_count += 1;
                only_idx = idx;
                if dom_count > 1 {
                    break;
                }
            }
        }
        if dom_count == 0 {
            maximals.push(item);
        } else if dom_count == 1 && item.ts > maximals[only_idx].ts {
            let ts = item.ts;
            move_meta(&mut maximals[only_idx].session, item.session);
            maximals[only_idx].ts = ts;
        }
    }
    maximals.sort_by_key(|m| m.orig_idx);
    maximals.into_iter().map(|m| m.session).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::IngestEventPayload;
    use crate::federation::TeamMessage;

    fn mk_payload(
        title: &str,
        ts: i64,
        msgs: Vec<TeamMessage>,
        events: Vec<IngestEventPayload>,
    ) -> IngestSessionPayload {
        IngestSessionPayload {
            session_id: "s-1".into(),
            source: "claude-code".into(),
            source_id: "src-1".into(),
            title: title.into(),
            summary: None,
            repo_remote: None,
            started_at: 1_000,
            updated_at: Some(ts),
            git_branch: None,
            head_commit: None,
            local_only: false,
            is_merged_pr: false,
            outcome_badge: None,
            web_url: None,
            messages: msgs,
            events,
        }
    }

    #[test]
    fn partial_order_triple_is_identical_across_all_six_permutations() {
        let ma = TeamMessage {
            seq: 1,
            role: "user".into(),
            content: "a".into(),
            timestamp: Some(1_000),
        };
        let mx = TeamMessage {
            seq: 2,
            role: "assistant".into(),
            content: "x".into(),
            timestamp: Some(2_000),
        };
        let ev = IngestEventPayload {
            seq: 1,
            kind: "file_edit".into(),
            target: Some("src/lib.rs".into()),
            files: vec!["src/lib.rs".into()],
        };
        for (tp, tq, tl, expected_title) in [
            (2_000, 2_500, 3_000, "TitleL"),
            (4_000, 3_500, 3_000, "TitleP"),
            (3_500, 4_000, 3_000, "TitleQ"),
            (4_000, 4_000, 3_000, "TitleP"),
        ] {
            let p = mk_payload("TitleP", tp, vec![ma.clone(), mx.clone()], vec![]);
            let q = mk_payload("TitleQ", tq, vec![ma.clone()], vec![ev.clone()]);
            let l = mk_payload("TitleL", tl, vec![ma.clone(), mx.clone()], vec![ev.clone()]);
            let base = [p, q, l];
            for perm in [
                [0, 1, 2],
                [0, 2, 1],
                [1, 0, 2],
                [1, 2, 0],
                [2, 0, 1],
                [2, 1, 0],
            ] {
                let input = vec![
                    base[perm[0]].clone(),
                    base[perm[1]].clone(),
                    base[perm[2]].clone(),
                ];
                let out = coalesce_session_group(input, |s| s.updated_at.unwrap_or(s.started_at));
                assert_eq!(out.len(), 1, "perm={perm:?}");
                assert_eq!(out[0].messages.len(), 2, "perm={perm:?}");
                assert_eq!(out[0].events.len(), 1, "perm={perm:?}");
                assert_eq!(out[0].title, expected_title, "perm={perm:?}");
            }
        }
    }

    #[test]
    fn shared_root_prefix_does_not_amplify_metadata_across_divergent_branches() {
        let ma = TeamMessage {
            seq: 1,
            role: "user".into(),
            content: "root".into(),
            timestamp: Some(1_000),
        };
        let mut root = mk_payload("RootMeta", 9_000, vec![ma.clone()], vec![]);
        root.summary = Some("huge_shared_root_summary".into());
        let mut branches = Vec::new();
        for (i, label) in ["b1", "b2", "b3"].into_iter().enumerate() {
            let mut b = mk_payload(
                label,
                2_000 + i as i64,
                vec![
                    ma.clone(),
                    TeamMessage {
                        seq: 2,
                        role: "assistant".into(),
                        content: label.into(),
                        timestamp: Some(2_000 + i as i64),
                    },
                ],
                vec![],
            );
            b.summary = Some(format!("sum_{label}"));
            branches.push(b);
        }
        for root_first in [true, false] {
            let mut input = Vec::new();
            if root_first {
                input.push(root.clone());
                input.extend(branches.clone());
            } else {
                input.extend(branches.clone());
                input.push(root.clone());
            }
            let out = coalesce_session_group(input, |s| s.updated_at.unwrap_or(s.started_at));
            assert_eq!(out.len(), 3);
            assert_eq!(out[0].summary.as_deref(), Some("sum_b1"));
            assert_eq!(out[1].summary.as_deref(), Some("sum_b2"));
            assert_eq!(out[2].summary.as_deref(), Some("sum_b3"));
        }
    }
}

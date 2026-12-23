use std::collections::BTreeSet;

use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroize;

const BLIND_TOKEN_CONTEXT: &[u8] = b"recall-team/blind-token/v1";
const OBSERVATION_TOKEN_CONTEXT: &[u8] = b"recall-team/observation-token/v1";
const FILE_PATH_CONTEXT: &[u8] = b"recall-team/file-path/v1";

fn is_cjk(c: char) -> bool {
    matches!(c, '\u{4E00}'..='\u{9FFF}' | '\u{3400}'..='\u{4DBF}')
}

fn split_camel(word: &str) -> Vec<String> {
    let chars: Vec<char> = word.chars().collect();
    let mut parts = Vec::new();
    let mut current = String::new();
    for (i, &c) in chars.iter().enumerate() {
        if i > 0 && !current.is_empty() {
            let prev = chars[i - 1];
            let next = chars.get(i + 1).copied();
            let boundary = (c.is_ascii_uppercase()
                && (prev.is_ascii_lowercase() || prev.is_ascii_digit()))
                || (c.is_ascii_uppercase()
                    && prev.is_ascii_uppercase()
                    && next.is_some_and(|n| n.is_ascii_lowercase()))
                || (c.is_ascii_digit() != prev.is_ascii_digit());
            if boundary {
                parts.push(std::mem::take(&mut current));
            }
        }
        current.push(c);
    }
    if !current.is_empty() {
        parts.push(current);
    }
    parts
}

fn emit_ascii(run: &str, out: &mut BTreeSet<String>) {
    let mut full = String::new();
    for segment in run.split(|c: char| !c.is_ascii_alphanumeric()) {
        if segment.is_empty() {
            continue;
        }
        full.push_str(segment);
        for sub in split_camel(segment) {
            if sub.len() >= 2 {
                out.insert(sub.to_ascii_lowercase());
            }
        }
    }
    if full.len() >= 2 {
        out.insert(full.to_ascii_lowercase());
    }
}

fn emit_cjk(run: &[char], out: &mut BTreeSet<String>) {
    if run.len() == 1 {
        out.insert(run[0].to_string());
        return;
    }
    for pair in run.windows(2) {
        out.insert(pair.iter().collect());
    }
}

pub fn tokenize_blind_v1(text: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut ascii = String::new();
    let mut cjk: Vec<char> = Vec::new();

    for c in text.chars() {
        if is_cjk(c) {
            if !ascii.is_empty() {
                emit_ascii(&ascii, &mut out);
                ascii.clear();
            }
            cjk.push(c);
            continue;
        }
        if !cjk.is_empty() {
            emit_cjk(&cjk, &mut out);
            cjk.clear();
        }
        if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
            ascii.push(c);
        } else if !ascii.is_empty() {
            emit_ascii(&ascii, &mut out);
            ascii.clear();
        }
    }
    if !cjk.is_empty() {
        emit_cjk(&cjk, &mut out);
    }
    if !ascii.is_empty() {
        emit_ascii(&ascii, &mut out);
    }
    out
}

pub fn hmac_blind_tokens(project_dek: &[u8; 32], text: &str) -> Vec<[u8; 32]> {
    let tokens = tokenize_blind_v1(text);
    let mut digests = blind_digests(project_dek, tokens.iter().map(String::as_str));
    digests.sort();
    digests.dedup();
    digests
}

pub fn hmac_query_terms_i64(project_dek: &[u8; 32], terms: &[&str]) -> Vec<i64> {
    blind_digests(project_dek, terms.iter().copied())
        .iter()
        .map(digest32_to_i64)
        .collect()
}

fn blind_digests<'a>(
    project_dek: &[u8; 32],
    tokens: impl Iterator<Item = &'a str>,
) -> Vec<[u8; 32]> {
    let mut subkey: [u8; 32] = {
        let mut mac =
            Hmac::<Sha256>::new_from_slice(project_dek).expect("hmac accepts any key length");
        mac.update(BLIND_TOKEN_CONTEXT);
        mac.finalize().into_bytes().into()
    };
    let digests = tokens
        .map(|token| {
            let mut mac =
                Hmac::<Sha256>::new_from_slice(&subkey).expect("hmac accepts any key length");
            mac.update(token.as_bytes());
            mac.finalize().into_bytes().into()
        })
        .collect();
    subkey.zeroize();
    digests
}

pub fn extract_observation_tokens(target: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let bytes = target.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i].is_ascii_hexdigit() {
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_hexdigit() {
                i += 1;
            }
            if i - start >= 7 {
                let prefix = target[start..start + 7].to_ascii_lowercase();
                out.insert(format!("obs:sha7:{prefix}"));
            }
        } else {
            i += 1;
        }
    }

    let mut pull_idx = 0usize;
    while let Some(pos) = target[pull_idx..].find("/pull/") {
        let num_start = pull_idx + pos + 6;
        let mut end = num_start;
        while end < bytes.len() && bytes[end].is_ascii_digit() {
            end += 1;
        }
        if end > num_start {
            out.insert(format!("obs:pull:{}", &target[num_start..end]));
        }
        pull_idx = end.max(num_start);
    }

    let mut url_idx = 0usize;
    while url_idx < target.len() {
        let next = target[url_idx..]
            .find("https://")
            .map(|p| url_idx + p)
            .into_iter()
            .chain(target[url_idx..].find("http://").map(|p| url_idx + p))
            .min();
        let Some(start) = next else {
            break;
        };
        let mut end = start;
        while end < bytes.len()
            && !bytes[end].is_ascii_whitespace()
            && !matches!(bytes[end], b'"' | b'\'' | b'<' | b'>' | b')' | b']')
        {
            end += 1;
        }
        let raw_url = target[start..end].trim_end_matches(['.', ',', ';']);
        if !raw_url.is_empty() {
            let base = raw_url
                .split(['#', '?'])
                .next()
                .unwrap_or(raw_url)
                .trim_end_matches('/');
            if let Some(scheme_end) = base.find("://") {
                let after_scheme = scheme_end + 3;
                if let Some(first_slash_rel) = base[after_scheme..].find('/') {
                    let mut cursor = after_scheme + first_slash_rel;
                    loop {
                        match base[cursor + 1..].find('/') {
                            Some(rel) => {
                                cursor = cursor + 1 + rel;
                                out.insert(format!("obs:url:{}", &base[..cursor]));
                            }
                            None => {
                                out.insert(format!("obs:url:{base}"));
                                break;
                            }
                        }
                    }
                }
            }
            let trimmed_raw = raw_url.trim_end_matches('/');
            if trimmed_raw != base {
                out.insert(format!("obs:url:{trimmed_raw}"));
            }
        }
        url_idx = end.max(start + 1);
    }

    out
}

pub fn hmac_observation_token(project_dek: &[u8; 32], exact: &str) -> [u8; 32] {
    let mut subkey: [u8; 32] = {
        let mut mac =
            Hmac::<Sha256>::new_from_slice(project_dek).expect("hmac accepts any key length");
        mac.update(OBSERVATION_TOKEN_CONTEXT);
        mac.finalize().into_bytes().into()
    };
    let mut mac = Hmac::<Sha256>::new_from_slice(&subkey).expect("hmac accepts any key length");
    mac.update(exact.as_bytes());
    let out: [u8; 32] = mac.finalize().into_bytes().into();
    subkey.zeroize();
    out
}

pub fn hmac_observation_tokens(project_dek: &[u8; 32], target: &str) -> Vec<[u8; 32]> {
    let tokens = extract_observation_tokens(target);
    if tokens.is_empty() {
        return Vec::new();
    }
    let mut subkey: [u8; 32] = {
        let mut mac =
            Hmac::<Sha256>::new_from_slice(project_dek).expect("hmac accepts any key length");
        mac.update(OBSERVATION_TOKEN_CONTEXT);
        mac.finalize().into_bytes().into()
    };
    let mut digests: Vec<[u8; 32]> = tokens
        .iter()
        .map(|token| {
            let mut mac =
                Hmac::<Sha256>::new_from_slice(&subkey).expect("hmac accepts any key length");
            mac.update(token.as_bytes());
            mac.finalize().into_bytes().into()
        })
        .collect();
    subkey.zeroize();
    digests.sort();
    digests.dedup();
    digests
}

pub fn normalize_file_path(path: &str) -> String {
    let replaced = path.trim().replace('\\', "/");
    let stripped = replaced.trim_start_matches("./").trim_start_matches('/');
    stripped.to_ascii_lowercase()
}

pub fn hmac_file_path_tokens(project_dek: &[u8; 32], path: &str) -> Vec<[u8; 32]> {
    let norm = normalize_file_path(path);
    if norm.is_empty() {
        return Vec::new();
    }
    let mut subkey: [u8; 32] = {
        let mut mac =
            Hmac::<Sha256>::new_from_slice(project_dek).expect("hmac accepts any key length");
        mac.update(FILE_PATH_CONTEXT);
        mac.finalize().into_bytes().into()
    };
    let mut candidates = BTreeSet::new();
    candidates.insert(norm.clone());
    let parts: Vec<&str> = norm.split('/').filter(|s| !s.is_empty()).collect();
    for i in 1..parts.len() {
        candidates.insert(parts[i..].join("/"));
    }
    let mut digests: Vec<[u8; 32]> = candidates
        .iter()
        .map(|candidate| {
            let mut mac =
                Hmac::<Sha256>::new_from_slice(&subkey).expect("hmac accepts any key length");
            mac.update(candidate.as_bytes());
            mac.finalize().into_bytes().into()
        })
        .collect();
    subkey.zeroize();
    digests.sort();
    digests.dedup();
    digests
}

pub fn hmac_file_path_query(project_dek: &[u8; 32], path: &str) -> Option<[u8; 32]> {
    let norm = normalize_file_path(path);
    if norm.is_empty() {
        return None;
    }
    let mut subkey: [u8; 32] = {
        let mut mac =
            Hmac::<Sha256>::new_from_slice(project_dek).expect("hmac accepts any key length");
        mac.update(FILE_PATH_CONTEXT);
        mac.finalize().into_bytes().into()
    };
    let mut mac = Hmac::<Sha256>::new_from_slice(&subkey).expect("hmac accepts any key length");
    mac.update(norm.as_bytes());
    let out: [u8; 32] = mac.finalize().into_bytes().into();
    subkey.zeroize();
    Some(out)
}

pub fn digest32_to_i64(digest: &[u8; 32]) -> i64 {
    i64::from_be_bytes([
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ])
}

fn digests_to_i64(digests: Vec<[u8; 32]>) -> Vec<i64> {
    let mut hashes: Vec<i64> = digests.iter().map(digest32_to_i64).collect();
    hashes.sort_unstable();
    hashes.dedup();
    hashes
}

pub fn hmac_blind_hashes_i64(project_dek: &[u8; 32], text: &str) -> Vec<i64> {
    digests_to_i64(hmac_blind_tokens(project_dek, text))
}

pub fn hmac_observation_hashes_i64(project_dek: &[u8; 32], target: &str) -> Vec<i64> {
    digests_to_i64(hmac_observation_tokens(project_dek, target))
}

pub fn hmac_observation_hash_i64(project_dek: &[u8; 32], exact: &str) -> i64 {
    digest32_to_i64(&hmac_observation_token(project_dek, exact))
}

pub fn hmac_file_path_hashes_i64(project_dek: &[u8; 32], path: &str) -> Vec<i64> {
    digests_to_i64(hmac_file_path_tokens(project_dek, path))
}

pub fn hmac_file_path_query_i64(project_dek: &[u8; 32], path: &str) -> Option<i64> {
    hmac_file_path_query(project_dek, path).map(|digest| digest32_to_i64(&digest))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(items: &[&str]) -> BTreeSet<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn pascal_case_yields_full_and_subwords() {
        let t = tokenize_blind_v1("IdempotencyKey");
        assert!(t.is_superset(&set(&["idempotency", "key", "idempotencykey"])));
    }

    #[test]
    fn snake_case_yields_same_subwords() {
        let t = tokenize_blind_v1("idempotency_key");
        assert!(t.is_superset(&set(&["idempotency", "key", "idempotencykey"])));
    }

    #[test]
    fn kebab_case_yields_subwords() {
        let t = tokenize_blind_v1("retry-after");
        assert!(t.is_superset(&set(&["retry", "after"])));
    }

    #[test]
    fn camel_case_splits_acronyms() {
        let t = tokenize_blind_v1("parseHTTPResponse");
        assert!(t.is_superset(&set(&["parse", "http", "response"])));
    }

    #[test]
    fn single_ascii_chars_are_dropped() {
        assert!(tokenize_blind_v1("a b c").is_empty());
    }

    #[test]
    fn cjk_bigrams() {
        let t = tokenize_blind_v1("唯一键幂等表");
        assert!(t.contains("幂等"));
        assert!(t.contains("唯一"));
        assert_eq!(t.len(), 5);
    }

    #[test]
    fn single_cjk_char_is_emitted() {
        assert_eq!(tokenize_blind_v1("a 键 b"), set(&["键"]));
    }

    #[test]
    fn different_deks_give_disjoint_digests() {
        let a = hmac_blind_tokens(&[1u8; 32], "IdempotencyKey 幂等");
        let b = hmac_blind_tokens(&[2u8; 32], "IdempotencyKey 幂等");
        assert!(!a.is_empty());
        assert!(a.iter().all(|d| !b.contains(d)));
    }

    #[test]
    fn digests_are_sorted_deduped_and_deterministic() {
        let dek = [7u8; 32];
        let a = hmac_blind_tokens(&dek, "key Key KEY key");
        let b = hmac_blind_tokens(&dek, "KEY key");
        assert_eq!(a, b);
        assert_eq!(a.len(), 1);
        let many = hmac_blind_tokens(&dek, "alpha beta gamma delta");
        let mut sorted = many.clone();
        sorted.sort();
        assert_eq!(many, sorted);
    }

    #[test]
    fn digests_use_derived_subkey_not_raw_dek() {
        let dek = [5u8; 32];
        let digests = hmac_blind_tokens(&dek, "alpha");
        let mut mac = Hmac::<Sha256>::new_from_slice(&dek).unwrap();
        mac.update(b"alpha");
        let raw: [u8; 32] = mac.finalize().into_bytes().into();
        assert_eq!(digests.len(), 1);
        assert_ne!(digests[0], raw);
    }

    #[test]
    fn observation_tokens_cover_shas_single_digit_prs_and_urls() {
        let dek = [9u8; 32];
        let full_sha = "a1b2c3d4e5f678901234567890abcdef12345678";
        let short_sha = "DEADBEEF99";
        let target = format!(
            "git show {full_sha}..{short_sha} and https://github.com/acme/api/pull/7/files#diff"
        );
        let tokens = extract_observation_tokens(&target);
        assert!(tokens.contains("obs:sha7:a1b2c3d"));
        assert!(tokens.contains("obs:sha7:deadbee"));
        assert!(tokens.contains("obs:pull:7"));
        assert!(tokens.contains("obs:url:https://github.com/acme/api/pull/7"));

        let digests = hmac_observation_tokens(&dek, &target);
        assert!(digests.contains(&hmac_observation_token(&dek, "obs:sha7:a1b2c3d")));
        assert!(digests.contains(&hmac_observation_token(&dek, "obs:pull:7")));
        assert!(digests.contains(&hmac_observation_token(
            &dek,
            "obs:url:https://github.com/acme/api/pull/7"
        )));
    }

    #[test]
    fn digest32_to_i64_signed_big_endian_edge_cases() {
        let zero = [0x00u8; 32];
        assert_eq!(digest32_to_i64(&zero), 0);

        let mut max_bytes = [0x00u8; 32];
        max_bytes[0] = 0x7f;
        max_bytes[1..8].fill(0xff);
        assert_eq!(digest32_to_i64(&max_bytes), i64::MAX);

        let mut min_bytes = [0xffu8; 32];
        min_bytes[0] = 0x80;
        min_bytes[1..8].fill(0x00);
        assert_eq!(digest32_to_i64(&min_bytes), i64::MIN);

        let all_ff = [0xffu8; 32];
        assert_eq!(digest32_to_i64(&all_ff), -1);

        let mut ordered = [0x00u8; 32];
        ordered[..8].copy_from_slice(&[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]);
        assert_eq!(digest32_to_i64(&ordered), 0x0102_0304_0506_0708_i64);
    }

    #[test]
    fn i64_hash_helpers_are_deterministic_sorted_and_deduped() {
        let dek = [11u8; 32];
        let blind_a = hmac_blind_hashes_i64(&dek, "IdempotencyKey key KEY alpha beta");
        let blind_b = hmac_blind_hashes_i64(&dek, "beta alpha KEY idempotency_key");
        assert_eq!(blind_a, blind_b);
        assert!(blind_a.windows(2).all(|w| w[0] < w[1]));
        let expected_blind: BTreeSet<i64> = hmac_blind_tokens(&dek, "IdempotencyKey alpha beta")
            .iter()
            .map(digest32_to_i64)
            .collect();
        assert_eq!(blind_a, expected_blind.into_iter().collect::<Vec<_>>());

        let target = "commit a1b2c3d4e5f67890 https://github.com/acme/api/pull/42/files";
        let obs = hmac_observation_hashes_i64(&dek, target);
        assert!(obs.windows(2).all(|w| w[0] < w[1]));
        assert!(obs.contains(&hmac_observation_hash_i64(&dek, "obs:sha7:a1b2c3d")));
        assert!(obs.contains(&hmac_observation_hash_i64(&dek, "obs:pull:42")));
        assert!(obs.contains(&hmac_observation_hash_i64(
            &dek,
            "obs:url:https://github.com/acme/api/pull/42"
        )));

        assert!(hmac_file_path_hashes_i64(&dek, "   /  ").is_empty());
        assert_eq!(hmac_file_path_query_i64(&dek, "   /  "), None);
        let path_hashes = hmac_file_path_hashes_i64(&dek, "./Crates\\Team-Proto/Src/Lib.rs");
        assert!(path_hashes.windows(2).all(|w| w[0] < w[1]));
        let full_query = hmac_file_path_query_i64(&dek, "crates/team-proto/src/lib.rs").unwrap();
        let suffix_query = hmac_file_path_query_i64(&dek, "src/lib.rs").unwrap();
        assert!(path_hashes.contains(&full_query));
        assert!(path_hashes.contains(&suffix_query));
    }
}

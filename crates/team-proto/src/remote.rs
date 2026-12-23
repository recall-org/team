pub fn normalize_remote(value: &str) -> String {
    let mut rest = value.trim().to_ascii_lowercase();
    let mut had_scheme = false;
    for scheme in ["git+ssh://", "https://", "http://", "ssh://", "git://"] {
        if let Some(stripped) = rest.strip_prefix(scheme) {
            rest = stripped.to_string();
            had_scheme = true;
            break;
        }
    }
    let authority_end = rest.find('/').unwrap_or(rest.len());
    if let Some(at) = rest[..authority_end].rfind('@') {
        rest = rest[at + 1..].to_string();
    }
    let authority_end = rest.find('/').unwrap_or(rest.len());
    if had_scheme {
        if let Some(colon) = rest[..authority_end].rfind(':')
            && !rest[colon + 1..authority_end].is_empty()
            && rest[colon + 1..authority_end]
                .bytes()
                .all(|byte| byte.is_ascii_digit())
        {
            rest.replace_range(colon..authority_end, "");
        }
    } else if let Some(colon) = rest[..authority_end].find(':') {
        rest.replace_range(colon..=colon, "/");
    }
    let trimmed = rest.trim_end_matches('/').trim_end_matches("/*");
    let without_git = trimmed.strip_suffix(".git").unwrap_or(trimmed);
    let mut collapsed = String::with_capacity(without_git.len());
    let mut prev_slash = false;
    for ch in without_git.chars() {
        if ch == '/' {
            if !prev_slash {
                collapsed.push(ch);
            }
            prev_slash = true;
        } else {
            collapsed.push(ch);
            prev_slash = false;
        }
    }
    collapsed.trim_end_matches('/').to_string()
}

pub fn remote_matches_prefix(remote: &str, prefix: &str) -> bool {
    let norm_remote = normalize_remote(remote);
    let norm_prefix = normalize_remote(prefix);
    if norm_remote.is_empty() || norm_prefix.is_empty() {
        return false;
    }
    norm_remote == norm_prefix
        || norm_remote
            .strip_prefix(&norm_prefix)
            .is_some_and(|rest| rest.starts_with('/'))
}

pub fn project_slug_from_remote(remote: &str) -> String {
    let norm = normalize_remote(remote);
    norm.rsplit('/')
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or(&norm)
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_all_git_url_forms() {
        assert_eq!(
            normalize_remote("git@github.com:Acme/api.git"),
            "github.com/acme/api"
        );
        assert_eq!(
            normalize_remote("https://GitHub.com/acme/sub/repo.git/"),
            "github.com/acme/sub/repo"
        );
        assert_eq!(
            normalize_remote("ssh://git@github.com:2222/acme/api.git"),
            "github.com/acme/api"
        );
        assert_eq!(
            normalize_remote("git+ssh://git@github.com/acme/api.git"),
            "github.com/acme/api"
        );
        assert_eq!(normalize_remote("git@github.com:Acme/*"), "github.com/acme");
    }

    #[test]
    fn prefix_matching_enforces_segment_boundary() {
        assert!(remote_matches_prefix(
            "git@github.com:acme/api.git",
            "github.com/acme"
        ));
        assert!(remote_matches_prefix(
            "https://github.com/acme/sub/repo",
            "github.com/acme"
        ));
        assert!(!remote_matches_prefix(
            "github.com/acme-personal/api",
            "github.com/acme"
        ));
        assert!(!remote_matches_prefix("", "github.com/acme"));
        assert!(!remote_matches_prefix("github.com/acme/api", ""));
    }
}

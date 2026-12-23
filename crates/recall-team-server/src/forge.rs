use anyhow::{Result, bail};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroize;

pub trait ForgeProvider {
    fn verify_webhook(&self, signature_header: &str, body: &[u8]) -> bool;
    fn forge_name(&self) -> &'static str;
}

pub struct GitHubApp {
    webhook_secret: Vec<u8>,
}

impl GitHubApp {
    pub fn new(webhook_secret: impl Into<Vec<u8>>) -> Result<Self> {
        let webhook_secret = webhook_secret.into();
        if webhook_secret.is_empty() {
            bail!("webhook secret must not be empty");
        }
        Ok(Self { webhook_secret })
    }
}

impl Drop for GitHubApp {
    fn drop(&mut self) {
        self.webhook_secret.zeroize();
    }
}

impl ForgeProvider for GitHubApp {
    fn verify_webhook(&self, signature_header: &str, body: &[u8]) -> bool {
        let Some(hex_digest) = signature_header.strip_prefix("sha256=") else {
            return false;
        };
        let Some(expected) = decode_hex(hex_digest) else {
            return false;
        };
        let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(&self.webhook_secret) else {
            return false;
        };
        mac.update(body);
        mac.verify_slice(&expected).is_ok()
    }

    fn forge_name(&self) -> &'static str {
        "github"
    }
}

fn decode_hex(input: &str) -> Option<Vec<u8>> {
    if !input.len().is_multiple_of(2) || !input.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..input.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&input[i..i + 2], 16).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sign(secret: &[u8], body: &[u8]) -> String {
        let mut mac = Hmac::<Sha256>::new_from_slice(secret).unwrap();
        mac.update(body);
        let bytes = mac.finalize().into_bytes();
        let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        format!("sha256={hex}")
    }

    #[test]
    fn valid_signature_passes() {
        let app = GitHubApp::new(b"secret".to_vec()).unwrap();
        let body = b"{\"action\":\"opened\"}";
        assert!(app.verify_webhook(&sign(b"secret", body), body));
        assert_eq!(app.forge_name(), "github");
    }

    #[test]
    fn tampered_body_fails() {
        let app = GitHubApp::new(b"secret".to_vec()).unwrap();
        let sig = sign(b"secret", b"original");
        assert!(!app.verify_webhook(&sig, b"tampered"));
    }

    #[test]
    fn wrong_secret_fails() {
        let app = GitHubApp::new(b"secret".to_vec()).unwrap();
        let sig = sign(b"other", b"body");
        assert!(!app.verify_webhook(&sig, b"body"));
    }

    #[test]
    fn missing_prefix_fails() {
        let app = GitHubApp::new(b"secret".to_vec()).unwrap();
        let sig = sign(b"secret", b"body");
        let bare = sig.trim_start_matches("sha256=");
        assert!(!app.verify_webhook(bare, b"body"));
    }

    #[test]
    fn malformed_hex_fails() {
        let app = GitHubApp::new(b"secret".to_vec()).unwrap();
        assert!(!app.verify_webhook("sha256=zz", b"body"));
    }

    #[test]
    fn empty_secret_is_rejected() {
        assert!(GitHubApp::new(Vec::new()).is_err());
    }

    #[test]
    fn plus_prefixed_hex_is_rejected() {
        assert_eq!(decode_hex("+1"), None);
        assert_eq!(decode_hex("0a"), Some(vec![10]));
        let app = GitHubApp::new(b"secret".to_vec()).unwrap();
        assert!(!app.verify_webhook("sha256=+1", b"body"));
    }
}

use std::collections::HashMap;
use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

pub const MAX_DEK_TTL: Duration = Duration::from_secs(300);
pub const MAX_DEK_CACHE_ENTRIES: usize = 4_096;

pub trait KmsProvider {
    fn wrap_dek(&self, dek: &[u8; 32]) -> Result<Vec<u8>>;
    fn unwrap_dek(&self, wrapped: &[u8]) -> Result<[u8; 32]>;
}

pub trait Clock {
    fn now_ms(&self) -> u64;
}

pub struct SystemClock {
    start: Instant,
}

impl SystemClock {
    pub fn new() -> Self {
        Self {
            start: Instant::now(),
        }
    }
}

impl Default for SystemClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for SystemClock {
    fn now_ms(&self) -> u64 {
        self.start.elapsed().as_millis() as u64
    }
}

struct Entry {
    dek: [u8; 32],
    wrapped_hash: [u8; 32],
    expires_at_ms: u64,
}

impl Drop for Entry {
    fn drop(&mut self) {
        self.dek.zeroize();
        #[cfg(test)]
        assert_eq!(self.dek, [0u8; 32]);
    }
}

pub struct RamDekCache<C: Clock> {
    clock: C,
    ttl_ms: u64,
    entries: HashMap<String, Entry>,
}

impl<C: Clock> RamDekCache<C> {
    pub fn new(clock: C, ttl: Duration) -> Result<Self> {
        if ttl > MAX_DEK_TTL {
            bail!(
                "dek cache ttl must not exceed {} seconds",
                MAX_DEK_TTL.as_secs()
            );
        }
        Ok(Self {
            clock,
            ttl_ms: ttl.as_millis() as u64,
            entries: HashMap::new(),
        })
    }

    pub fn get_or_unwrap(
        &mut self,
        project_id: &str,
        wrapped: &[u8],
        kms: &dyn KmsProvider,
    ) -> Result<[u8; 32]> {
        let now = self.clock.now_ms();
        let wrapped_hash: [u8; 32] = Sha256::digest(wrapped).into();
        if let Some(entry) = self.entries.get(project_id)
            && now < entry.expires_at_ms
            && entry.wrapped_hash == wrapped_hash
        {
            return Ok(entry.dek);
        }
        self.entries.remove(project_id);
        let dek = kms.unwrap_dek(wrapped)?;
        if self.entries.len() >= MAX_DEK_CACHE_ENTRIES {
            self.entries.retain(|_, entry| now < entry.expires_at_ms);
        }
        while self.entries.len() >= MAX_DEK_CACHE_ENTRIES {
            let earliest_key = self
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.expires_at_ms)
                .map(|(key, _)| key.clone());
            let Some(key) = earliest_key else {
                break;
            };
            self.entries.remove(&key);
        }
        self.entries.insert(
            project_id.to_string(),
            Entry {
                dek,
                wrapped_hash,
                expires_at_ms: now.saturating_add(self.ttl_ms),
            },
        );
        Ok(dek)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn flush_keys(&mut self) {
        self.entries.clear();
    }

    pub fn flush_prefix(&mut self, prefix: &str) {
        self.entries.retain(|key, _| !key.starts_with(prefix));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::rc::Rc;

    #[derive(Clone)]
    struct FakeClock(Rc<Cell<u64>>);

    impl Clock for FakeClock {
        fn now_ms(&self) -> u64 {
            self.0.get()
        }
    }

    struct FakeKms {
        revoked: Cell<bool>,
        calls: Cell<u32>,
    }

    impl FakeKms {
        fn new() -> Self {
            Self {
                revoked: Cell::new(false),
                calls: Cell::new(0),
            }
        }
    }

    impl KmsProvider for FakeKms {
        fn wrap_dek(&self, dek: &[u8; 32]) -> Result<Vec<u8>> {
            Ok(dek.to_vec())
        }

        fn unwrap_dek(&self, wrapped: &[u8]) -> Result<[u8; 32]> {
            self.calls.set(self.calls.get() + 1);
            if self.revoked.get() {
                bail!("grant revoked");
            }
            let mut out = [0u8; 32];
            out.copy_from_slice(wrapped);
            Ok(out)
        }
    }

    fn setup() -> (RamDekCache<FakeClock>, Rc<Cell<u64>>, FakeKms, Vec<u8>) {
        let time = Rc::new(Cell::new(0));
        let cache = RamDekCache::new(FakeClock(time.clone()), Duration::from_secs(300)).unwrap();
        let kms = FakeKms::new();
        let wrapped = kms.wrap_dek(&[9u8; 32]).unwrap();
        (cache, time, kms, wrapped)
    }

    #[test]
    fn cached_value_served_within_ttl() {
        let (mut cache, time, kms, wrapped) = setup();
        assert_eq!(cache.get_or_unwrap("p", &wrapped, &kms).unwrap(), [9u8; 32]);
        kms.revoked.set(true);
        time.set(299_999);
        assert_eq!(cache.get_or_unwrap("p", &wrapped, &kms).unwrap(), [9u8; 32]);
        assert_eq!(kms.calls.get(), 1);
    }

    #[test]
    fn unwrap_is_retried_after_ttl_and_fails_when_revoked() {
        let (mut cache, time, kms, wrapped) = setup();
        cache.get_or_unwrap("p", &wrapped, &kms).unwrap();
        kms.revoked.set(true);
        time.set(300_000);
        assert!(cache.get_or_unwrap("p", &wrapped, &kms).is_err());
        assert_eq!(kms.calls.get(), 2);
    }

    #[test]
    fn flush_keys_forces_kms_call() {
        let (mut cache, _time, kms, wrapped) = setup();
        cache.get_or_unwrap("p", &wrapped, &kms).unwrap();
        kms.revoked.set(true);
        cache.flush_keys();
        assert!(cache.get_or_unwrap("p", &wrapped, &kms).is_err());
        assert_eq!(kms.calls.get(), 2);
    }

    #[test]
    fn ttl_above_five_minutes_is_rejected() {
        let clock = FakeClock(Rc::new(Cell::new(0)));
        assert!(RamDekCache::new(clock.clone(), Duration::from_secs(301)).is_err());
        assert!(RamDekCache::new(clock, Duration::from_secs(300)).is_ok());
    }

    #[test]
    fn rewrapped_ciphertext_misses_cache_within_ttl() {
        let (mut cache, time, kms, wrapped) = setup();
        assert_eq!(cache.get_or_unwrap("p", &wrapped, &kms).unwrap(), [9u8; 32]);
        let rewrapped = kms.wrap_dek(&[4u8; 32]).unwrap();
        assert_ne!(rewrapped, wrapped);
        time.set(1_000);
        assert_eq!(
            cache.get_or_unwrap("p", &rewrapped, &kms).unwrap(),
            [4u8; 32]
        );
        assert_eq!(kms.calls.get(), 2);
    }

    #[test]
    fn cache_enforces_max_entries_evicts_expired_then_earliest_and_zeroizes() {
        assert!(std::mem::needs_drop::<Entry>());
        let (mut cache, time, kms, wrapped) = setup();
        for i in 0..MAX_DEK_CACHE_ENTRIES {
            time.set(i as u64);
            let key = format!("p-{i}");
            assert_eq!(
                cache.get_or_unwrap(&key, &wrapped, &kms).unwrap(),
                [9u8; 32]
            );
        }
        assert_eq!(cache.len(), MAX_DEK_CACHE_ENTRIES);

        time.set(MAX_DEK_CACHE_ENTRIES as u64);
        cache.get_or_unwrap("p-overflow", &wrapped, &kms).unwrap();
        assert_eq!(cache.len(), MAX_DEK_CACHE_ENTRIES);
        assert!(!cache.entries.contains_key("p-0"));
        assert!(cache.entries.contains_key("p-1"));
        assert!(cache.entries.contains_key("p-overflow"));

        let calls_before = kms.calls.get();
        cache.get_or_unwrap("p-1", &wrapped, &kms).unwrap();
        assert_eq!(kms.calls.get(), calls_before);

        time.set(300_050);
        cache.get_or_unwrap("p-fresh", &wrapped, &kms).unwrap();
        assert_eq!(cache.len(), MAX_DEK_CACHE_ENTRIES - 49);
        assert!(!cache.entries.contains_key("p-1"));
        assert!(!cache.entries.contains_key("p-50"));
        assert!(cache.entries.contains_key("p-51"));
        assert!(cache.entries.contains_key("p-fresh"));
    }
}

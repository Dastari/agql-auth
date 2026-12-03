//! Bounded process-local abuse state with atomic TTL reclamation.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::num::NonZeroUsize;
use std::panic::AssertUnwindSafe;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{
    AuthError, AuthRateLimitFlow, AuthRateLimitKey, AuthRateLimitSnapshot, AuthRateLimitState,
    AuthRateLimitStore, AuthResult, Clock, SystemClock,
};

/// Default maximum number of process-local abuse-control records.
pub const DEFAULT_MEMORY_AUTH_RATE_LIMIT_CAPACITY: usize = 16_384;

/// Maximum expired entries reclaimed during a single normal read/write/clear
/// operation so calls do not stall for O(capacity) frees under the global lock.
/// Capacity-pressured inserts keep purging in batches until space is reclaimed
/// or no expired entries remain.
const LAZY_PURGE_BATCH_SIZE: usize = 64;

/// In-memory abuse-protection store with bounded, lazily reclaimed TTL state.
///
/// Operations lazily reclaim expired entries in bounded batches under the same
/// mutex as compare and swap (and reclaim additional expired entries whenever
/// needed to satisfy capacity). At capacity, new keys fail closed with
/// [`AuthError::AuthServiceUnavailable`]; existing counters can still update or
/// clear. Active counters and lockouts are never evicted to admit a different
/// principal. The expiry index has exactly one entry per stored key, including
/// after repeated updates.
///
/// Request-initiation flows ([`AuthRateLimitFlow::PasswordResetRequest`] and
/// [`AuthRateLimitFlow::LoginCodeRequest`]) may hold at most half the capacity,
/// rounded down (at least 1), so request spam cannot use the space credential
/// verification needs to count attempts. Credential flows may use any free
/// entry.
///
/// Clones share the same state, capacity, and trusted clock. Hosts injecting an
/// authentication rate-limit clock must supply the same time basis here.
/// Multi-instance applications still need a durable [`AuthRateLimitStore`].
pub struct MemoryAuthRateLimitStore {
    states: Arc<Mutex<MemoryState>>,
    capacity: NonZeroUsize,
    // Every clock read occurs while holding states. A clock panic poisons that
    // mutex, and all subsequent authoritative operations fail closed before
    // reading the clock. Preserve the store's existing unwind-safe auto traits.
    clock: AssertUnwindSafe<Arc<dyn Clock>>,
}

impl Clone for MemoryAuthRateLimitStore {
    fn clone(&self) -> Self {
        Self {
            states: self.states.clone(),
            capacity: self.capacity,
            clock: AssertUnwindSafe(self.clock.0.clone()),
        }
    }
}

#[derive(Clone, Copy)]
struct MemoryEntry {
    revision: Uuid,
    attempts: u32,
    first_attempt_at: OffsetDateTime,
    last_attempt_at: OffsetDateTime,
    backoff_until: Option<OffsetDateTime>,
    locked_until: Option<OffsetDateTime>,
    expires_at: OffsetDateTime,
}

impl MemoryEntry {
    fn from_snapshot(snapshot: &AuthRateLimitSnapshot) -> Self {
        Self {
            revision: snapshot.revision,
            attempts: snapshot.state.attempts,
            first_attempt_at: snapshot.state.first_attempt_at,
            last_attempt_at: snapshot.state.last_attempt_at,
            backoff_until: snapshot.state.backoff_until,
            locked_until: snapshot.state.locked_until,
            expires_at: snapshot.state.expires_at,
        }
    }

    fn to_state(self, key: &AuthRateLimitKey) -> AuthRateLimitState {
        AuthRateLimitState {
            key: key.clone(),
            attempts: self.attempts,
            first_attempt_at: self.first_attempt_at,
            last_attempt_at: self.last_attempt_at,
            backoff_until: self.backoff_until,
            locked_until: self.locked_until,
            expires_at: self.expires_at,
        }
    }

    fn to_snapshot(self, key: &AuthRateLimitKey) -> AuthRateLimitSnapshot {
        AuthRateLimitSnapshot {
            revision: self.revision,
            state: self.to_state(key),
        }
    }
}

#[derive(Default)]
struct MemoryState {
    entries: HashMap<Arc<AuthRateLimitKey>, MemoryEntry>,
    expirations: BTreeMap<OffsetDateTime, HashSet<Arc<AuthRateLimitKey>>>,
    request_entries: usize,
}

fn is_request_flow(key: &AuthRateLimitKey) -> bool {
    matches!(
        key.flow,
        AuthRateLimitFlow::PasswordResetRequest | AuthRateLimitFlow::LoginCodeRequest
    )
}

fn request_flow_capacity(capacity: NonZeroUsize) -> usize {
    (capacity.get() / 2).max(1)
}

impl MemoryState {
    fn purge_expired(&mut self, now: OffsetDateTime) -> usize {
        self.purge_expired_bounded(now, usize::MAX)
    }

    fn purge_expired_bounded(&mut self, now: OffsetDateTime, limit: usize) -> usize {
        let mut removed = 0;
        while removed < limit {
            let Some(mut first_entry) = self.expirations.first_entry() else {
                break;
            };
            if *first_entry.key() > now {
                break;
            }
            let remaining = limit - removed;
            if first_entry.get().len() <= remaining {
                let keys = first_entry.remove();
                for key in keys {
                    if self.entries.remove(&key).is_some() {
                        removed += 1;
                        self.request_entries -= usize::from(is_request_flow(&key));
                    }
                }
            } else {
                let bucket = first_entry.get_mut();
                let batch: Vec<Arc<AuthRateLimitKey>> =
                    bucket.iter().take(remaining).cloned().collect();
                for key in batch {
                    bucket.remove(&key);
                    if self.entries.remove(&key).is_some() {
                        removed += 1;
                        self.request_entries -= usize::from(is_request_flow(&key));
                    }
                }
                if bucket.is_empty() {
                    first_entry.remove();
                }
            }
        }
        removed
    }

    fn evict_if_expired(&mut self, key: &AuthRateLimitKey, now: OffsetDateTime) {
        if self
            .entries
            .get(key)
            .is_some_and(|entry| entry.expires_at <= now)
        {
            self.remove(key);
        }
    }

    fn remove(&mut self, key: &AuthRateLimitKey) {
        if let Some(previous) = self.entries.remove(key) {
            self.request_entries -= usize::from(is_request_flow(key));
            let expiry = previous.expires_at;
            if let Some(keys) = self.expirations.get_mut(&expiry) {
                keys.remove(key);
                if keys.is_empty() {
                    self.expirations.remove(&expiry);
                }
            }
        }
    }

    fn upsert(&mut self, key: &AuthRateLimitKey, entry: MemoryEntry) {
        if let Some(existing) = self.entries.get_mut(key)
            && existing.expires_at == entry.expires_at
        {
            *existing = entry;
            return;
        }
        if let Some((stored_key, previous)) = self.entries.get_key_value(key) {
            let arc_key = Arc::clone(stored_key);
            let old_expiry = previous.expires_at;
            if let Some(keys) = self.expirations.get_mut(&old_expiry) {
                keys.remove(key);
                if keys.is_empty() {
                    self.expirations.remove(&old_expiry);
                }
            }
            self.expirations
                .entry(entry.expires_at)
                .or_default()
                .insert(arc_key);
            *self.entries.get_mut(key).expect("checked existing entry") = entry;
            return;
        }
        let arc_key = Arc::new(key.clone());
        self.expirations
            .entry(entry.expires_at)
            .or_default()
            .insert(Arc::clone(&arc_key));
        self.request_entries += usize::from(is_request_flow(&arc_key));
        self.entries.insert(arc_key, entry);
    }
}

impl Default for MemoryAuthRateLimitStore {
    fn default() -> Self {
        Self::with_capacity_and_clock(
            NonZeroUsize::new(DEFAULT_MEMORY_AUTH_RATE_LIMIT_CAPACITY)
                .expect("nonzero default capacity"),
            Arc::new(SystemClock),
        )
    }
}

impl MemoryAuthRateLimitStore {
    /// Creates a bounded store with an explicit trusted clock.
    ///
    /// Use the same clock as [`crate::AuthService::new_with_rate_limit_store_and_clock`].
    pub fn with_capacity_and_clock(capacity: NonZeroUsize, clock: Arc<dyn Clock>) -> Self {
        Self {
            states: Arc::default(),
            capacity,
            clock: AssertUnwindSafe(clock),
        }
    }

    /// Reclaims all expired entries and returns the number removed.
    ///
    /// Operations already reclaim expired records. Hosts may call this during
    /// idle periods if they want to release expired state before the next request.
    pub fn purge_expired(&self) -> AuthResult<usize> {
        let mut states = self
            .states
            .lock()
            .map_err(|_| AuthError::AuthServiceUnavailable)?;
        Ok(states.purge_expired(self.clock.now()))
    }

    /// Returns unexpired state for tests and diagnostics, reclaiming expired rows.
    ///
    /// Returns `None` if the internal lock is poisoned.
    pub fn get(&self, key: &AuthRateLimitKey) -> Option<AuthRateLimitState> {
        let mut states = self.states.lock().ok()?;
        let now = self.clock.now();
        states.purge_expired_bounded(now, LAZY_PURGE_BATCH_SIZE);
        states.evict_if_expired(key, now);
        states.entries.get(key).map(|entry| entry.to_state(key))
    }
}

#[async_trait]
impl AuthRateLimitStore for MemoryAuthRateLimitStore {
    async fn find_auth_rate_limit_state(
        &self,
        key: &AuthRateLimitKey,
    ) -> AuthResult<Option<AuthRateLimitSnapshot>> {
        let mut states = self
            .states
            .lock()
            .map_err(|_| AuthError::AuthServiceUnavailable)?;
        let now = self.clock.now();
        states.purge_expired_bounded(now, LAZY_PURGE_BATCH_SIZE);
        states.evict_if_expired(key, now);
        Ok(states.entries.get(key).map(|entry| entry.to_snapshot(key)))
    }

    async fn compare_exchange_auth_rate_limit_state(
        &self,
        key: &AuthRateLimitKey,
        expected_revision: Option<Uuid>,
        replacement: AuthRateLimitSnapshot,
    ) -> AuthResult<bool> {
        if replacement.state.key != *key {
            return Err(AuthError::Store(
                "rate-limit replacement key does not match compare key".into(),
            ));
        }
        let mut states = self
            .states
            .lock()
            .map_err(|_| AuthError::AuthServiceUnavailable)?;
        let now = self.clock.now();
        states.purge_expired_bounded(now, LAZY_PURGE_BATCH_SIZE);
        states.evict_if_expired(key, now);
        if states.entries.get(key).map(|entry| entry.revision) != expected_revision {
            return Ok(false);
        }
        if replacement.state.expires_at <= now {
            return Err(AuthError::Store(
                "rate-limit replacement is already expired under store clock".into(),
            ));
        }
        if !states.entries.contains_key(key) {
            let request_flow = is_request_flow(key);
            let request_capacity = request_flow_capacity(self.capacity);
            while states.entries.len() >= self.capacity.get()
                || (request_flow && states.request_entries >= request_capacity)
            {
                if states.purge_expired_bounded(now, LAZY_PURGE_BATCH_SIZE) == 0 {
                    return Err(AuthError::AuthServiceUnavailable);
                }
            }
        }
        states.upsert(key, MemoryEntry::from_snapshot(&replacement));
        Ok(true)
    }

    async fn clear_auth_rate_limit_state(
        &self,
        key: &AuthRateLimitKey,
        expected_revision: Option<Uuid>,
    ) -> AuthResult<bool> {
        let mut states = self
            .states
            .lock()
            .map_err(|_| AuthError::AuthServiceUnavailable)?;
        let now = self.clock.now();
        states.purge_expired_bounded(now, LAZY_PURGE_BATCH_SIZE);
        states.evict_if_expired(key, now);
        if states.entries.get(key).map(|entry| entry.revision) != expected_revision {
            return Ok(false);
        }
        if expected_revision.is_some() {
            states.remove(key);
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AuthRateLimitBucket, AuthRateLimitFlow};
    use time::Duration;

    #[test]
    fn repeated_revisions_do_not_accumulate_expiry_index_entries() {
        let key = AuthRateLimitKey {
            flow: AuthRateLimitFlow::PasswordLogin,
            bucket: AuthRateLimitBucket::Principal,
            value_hash: "synthetic-key".into(),
        };
        let now = OffsetDateTime::UNIX_EPOCH;
        let mut states = MemoryState::default();
        for n in 1..=1000 {
            let snapshot = AuthRateLimitSnapshot {
                revision: Uuid::new_v4(),
                state: AuthRateLimitState {
                    key: key.clone(),
                    attempts: n,
                    first_attempt_at: now,
                    last_attempt_at: now,
                    backoff_until: None,
                    locked_until: None,
                    expires_at: now + Duration::seconds(i64::from(n)),
                },
            };
            states.upsert(&key, MemoryEntry::from_snapshot(&snapshot));
        }
        assert_eq!(states.entries.len(), 1);
        assert_eq!(
            states.expirations.values().map(HashSet::len).sum::<usize>(),
            1
        );
        assert_eq!(states.purge_expired(now + Duration::seconds(999)), 0);
        assert_eq!(states.purge_expired(now + Duration::seconds(1000)), 1);
        assert!(states.expirations.is_empty());
    }

    #[test]
    fn same_expiry_upsert_updates_in_place_without_duplicating_index() {
        let key = AuthRateLimitKey {
            flow: AuthRateLimitFlow::PasswordLogin,
            bucket: AuthRateLimitBucket::Principal,
            value_hash: "same-expiry-key".into(),
        };
        let now = OffsetDateTime::UNIX_EPOCH;
        let expiry = now + Duration::seconds(60);
        let mut states = MemoryState::default();
        let first_rev = Uuid::new_v4();
        let second_rev = Uuid::new_v4();
        states.upsert(
            &key,
            MemoryEntry {
                revision: first_rev,
                attempts: 1,
                first_attempt_at: now,
                last_attempt_at: now,
                backoff_until: None,
                locked_until: None,
                expires_at: expiry,
            },
        );
        states.upsert(
            &key,
            MemoryEntry {
                revision: second_rev,
                attempts: 2,
                first_attempt_at: now,
                last_attempt_at: now + Duration::seconds(1),
                backoff_until: None,
                locked_until: None,
                expires_at: expiry,
            },
        );
        assert_eq!(states.entries.len(), 1);
        assert_eq!(
            states.expirations.values().map(HashSet::len).sum::<usize>(),
            1
        );
        let entry = states.entries.get(&key).unwrap();
        assert_eq!(entry.revision, second_rev);
        assert_eq!(entry.attempts, 2);
    }

    #[test]
    fn bounded_lazy_purge_caps_per_call_work_even_in_single_expiry_bucket() {
        let now = OffsetDateTime::UNIX_EPOCH;
        let expiry = now + Duration::seconds(10);
        let mut states = MemoryState::default();
        for n in 0..(LAZY_PURGE_BATCH_SIZE * 3) {
            let key = AuthRateLimitKey {
                flow: AuthRateLimitFlow::PasswordLogin,
                bucket: AuthRateLimitBucket::Principal,
                value_hash: format!("burst-{n}"),
            };
            states.upsert(
                &key,
                MemoryEntry {
                    revision: Uuid::new_v4(),
                    attempts: 1,
                    first_attempt_at: now,
                    last_attempt_at: now,
                    backoff_until: None,
                    locked_until: None,
                    expires_at: expiry,
                },
            );
        }
        assert_eq!(
            states.purge_expired_bounded(expiry, LAZY_PURGE_BATCH_SIZE),
            LAZY_PURGE_BATCH_SIZE
        );
        assert_eq!(states.entries.len(), LAZY_PURGE_BATCH_SIZE * 2);
        assert_eq!(states.purge_expired(expiry), LAZY_PURGE_BATCH_SIZE * 2);
        assert!(states.entries.is_empty());
        assert!(states.expirations.is_empty());
    }
}

#[cfg(test)]
mod unwind_tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[derive(Debug)]
    struct PanickingClock(AtomicBool);
    impl Clock for PanickingClock {
        fn now(&self) -> OffsetDateTime {
            assert!(
                !self.0.swap(false, Ordering::SeqCst),
                "synthetic clock panic"
            );
            OffsetDateTime::UNIX_EPOCH
        }
    }

    #[tokio::test]
    async fn clock_panics_poison_the_store_and_fail_closed_after_catch_unwind() {
        fn existing_auto_traits<T: std::panic::UnwindSafe + std::panic::RefUnwindSafe>() {}
        existing_auto_traits::<MemoryAuthRateLimitStore>();
        let store = MemoryAuthRateLimitStore::with_capacity_and_clock(
            NonZeroUsize::new(1).unwrap(),
            Arc::new(PanickingClock(AtomicBool::new(true))),
        );
        assert!(std::panic::catch_unwind(|| store.purge_expired()).is_err());
        assert!(matches!(
            store.purge_expired(),
            Err(AuthError::AuthServiceUnavailable)
        ));
        let key = AuthRateLimitKey {
            flow: crate::AuthRateLimitFlow::PasswordLogin,
            bucket: crate::AuthRateLimitBucket::Principal,
            value_hash: "synthetic-key".into(),
        };
        assert!(matches!(
            store.find_auth_rate_limit_state(&key).await,
            Err(AuthError::AuthServiceUnavailable)
        ));
        assert!(store.get(&key).is_none());
    }
}

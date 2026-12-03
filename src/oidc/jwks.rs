use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use jsonwebtoken::jwk::{JwkSet, KeyOperations, PublicKeyUse};
use jsonwebtoken::{Algorithm, DecodingKey};
use serde_json::Value as JsonValue;
use time::OffsetDateTime;

use super::OidcProvider;
use crate::{AuthError, AuthResult};

const FORCED_JWKS_REFRESH_FAILURE_BACKOFF: time::Duration = time::Duration::seconds(5);

pub(super) struct CachedJwkEntry {
    public_key_use: Option<PublicKeyUse>,
    key_operations: Option<Vec<KeyOperations>>,
    key_algorithm: Option<String>,
    pub(super) decoding_key: Option<Arc<DecodingKey>>,
    /// Per-key `issuer` metadata (Microsoft Entra), keyed by the first key
    /// with each `kid`, matching [`JwkSet::find`].
    pub(super) issuer: Option<String>,
}

pub(super) struct CachedJwks {
    jwks_uri: String,
    pub(super) keys: HashMap<String, CachedJwkEntry>,
    expires_at: OffsetDateTime,
}

#[derive(Default)]
pub(super) struct ForcedJwksRefreshState {
    in_flight: bool,
    last_succeeded: Option<OffsetDateTime>,
    last_failed: Option<OffsetDateTime>,
}

pub(super) struct ForcedJwksRefreshGuard<'a> {
    state: &'a Mutex<ForcedJwksRefreshState>,
    completed: bool,
}

impl ForcedJwksRefreshGuard<'_> {
    pub(super) fn record_success(mut self, now: OffsetDateTime) {
        self.completed = true;
        if let Ok(mut state) = self.state.lock() {
            state.in_flight = false;
            state.last_succeeded = Some(now);
            state.last_failed = None;
        }
    }

    pub(super) fn record_failure(mut self, now: OffsetDateTime) {
        self.completed = true;
        if let Ok(mut state) = self.state.lock() {
            state.in_flight = false;
            state.last_failed = Some(now);
        }
    }
}

impl Drop for ForcedJwksRefreshGuard<'_> {
    fn drop(&mut self) {
        if !self.completed
            && let Ok(mut state) = self.state.lock()
        {
            state.in_flight = false;
        }
    }
}

impl OidcProvider {
    pub(super) async fn jwks_with_uri(
        &self,
        jwks_uri: &str,
        force_refresh: bool,
    ) -> AuthResult<Arc<CachedJwks>> {
        let now = self.clock.now();
        if !force_refresh
            && let Some(cache) = self
                .jwks_cache
                .lock()
                .map_err(|_| AuthError::OidcDiscovery("JWKS cache lock poisoned".to_string()))?
                .as_ref()
                .cloned()
            && cache.jwks_uri == jwks_uri
            && cache.expires_at > now
        {
            return Ok(cache);
        }

        let raw =
            self.http_client.get_json(jwks_uri).await.map_err(|_| {
                AuthError::OidcDiscovery("provider JWKS request failed".to_string())
            })?;
        let mut key_issuers = jwks_key_issuers(&raw);
        let jwks: JwkSet = serde_json::from_value(raw).map_err(|_| {
            AuthError::OidcDiscovery("provider JWKS response was invalid".to_string())
        })?;
        let mut keys = HashMap::with_capacity(jwks.keys.len());
        for jwk in jwks.keys {
            let Some(kid) = jwk.common.key_id.clone() else {
                continue;
            };
            if let Entry::Vacant(slot) = keys.entry(kid) {
                let issuer = key_issuers.remove(slot.key());
                let decoding_key = DecodingKey::from_jwk(&jwk).ok().map(Arc::new);
                slot.insert(CachedJwkEntry {
                    public_key_use: jwk.common.public_key_use,
                    key_operations: jwk.common.key_operations,
                    key_algorithm: jwk.common.key_algorithm.map(|alg| alg.to_string()),
                    decoding_key,
                    issuer,
                });
            }
        }
        let expires_at = now
            .checked_add(self.config.jwks_cache_ttl)
            .ok_or_else(|| AuthError::OidcDiscovery("JWKS cache expiry overflowed".to_string()))?;
        let cache = Arc::new(CachedJwks {
            jwks_uri: jwks_uri.to_string(),
            keys,
            expires_at,
        });

        *self
            .jwks_cache
            .lock()
            .map_err(|_| AuthError::OidcDiscovery("JWKS cache lock poisoned".to_string()))? =
            Some(Arc::clone(&cache));

        Ok(cache)
    }

    pub(super) fn try_begin_forced_jwks_refresh(
        &self,
    ) -> AuthResult<Option<ForcedJwksRefreshGuard<'_>>> {
        let now = self.clock.now();
        let mut state = self.forced_jwks_refresh.lock().map_err(|_| {
            AuthError::OidcDiscovery("forced JWKS refresh lock poisoned".to_string())
        })?;
        if state.in_flight {
            return Ok(None);
        }
        if self.config.jwks_forced_refresh_cooldown > time::Duration::ZERO {
            if let Some(last_succeeded) = state.last_succeeded {
                let next = last_succeeded
                    .checked_add(self.config.jwks_forced_refresh_cooldown)
                    .ok_or_else(|| {
                        AuthError::OidcDiscovery(
                            "forced JWKS refresh time arithmetic overflowed".to_string(),
                        )
                    })?;
                if now < next {
                    return Ok(None);
                }
            }
            if let Some(last_failed) = state.last_failed {
                let failure_backoff = FORCED_JWKS_REFRESH_FAILURE_BACKOFF
                    .min(self.config.jwks_forced_refresh_cooldown);
                let next = last_failed.checked_add(failure_backoff).ok_or_else(|| {
                    AuthError::OidcDiscovery(
                        "forced JWKS refresh time arithmetic overflowed".to_string(),
                    )
                })?;
                if now < next {
                    return Ok(None);
                }
            }
        }
        state.in_flight = true;
        Ok(Some(ForcedJwksRefreshGuard {
            state: &self.forced_jwks_refresh,
            completed: false,
        }))
    }
}

fn jwks_key_issuers(raw: &JsonValue) -> HashMap<String, String> {
    let mut issuers = HashMap::new();
    let mut seen: HashSet<&str> = HashSet::new();
    for key in raw
        .get("keys")
        .and_then(JsonValue::as_array)
        .into_iter()
        .flatten()
    {
        let Some(kid) = key.get("kid").and_then(JsonValue::as_str) else {
            continue;
        };
        if !seen.insert(kid) {
            continue;
        }
        if let Some(issuer) = key.get("issuer").and_then(JsonValue::as_str) {
            issuers.insert(kid.to_string(), issuer.to_string());
        }
    }
    issuers
}

pub(super) fn validate_cached_jwk_for_header(
    entry: &CachedJwkEntry,
    alg: Algorithm,
) -> AuthResult<()> {
    if let Some(public_key_use) = &entry.public_key_use
        && public_key_use != &PublicKeyUse::Signature
    {
        return Err(AuthError::OidcTokenValidation(
            "JWK is not marked for signature verification".to_string(),
        ));
    }

    if let Some(key_operations) = &entry.key_operations
        && !key_operations.iter().any(|op| op == &KeyOperations::Verify)
    {
        return Err(AuthError::OidcTokenValidation(
            "JWK is not marked for verify operations".to_string(),
        ));
    }

    if let Some(key_alg) = &entry.key_algorithm
        && !algorithm_matches(key_alg, alg)
    {
        return Err(AuthError::OidcTokenValidation(
            "JWK alg does not match ID token header alg".to_string(),
        ));
    }

    Ok(())
}

fn algorithm_matches(key_alg: &str, alg: Algorithm) -> bool {
    match alg {
        Algorithm::HS256 => key_alg == "HS256",
        Algorithm::HS384 => key_alg == "HS384",
        Algorithm::HS512 => key_alg == "HS512",
        Algorithm::ES256 => key_alg == "ES256",
        Algorithm::ES384 => key_alg == "ES384",
        Algorithm::RS256 => key_alg == "RS256",
        Algorithm::RS384 => key_alg == "RS384",
        Algorithm::RS512 => key_alg == "RS512",
        Algorithm::PS256 => key_alg == "PS256",
        Algorithm::PS384 => key_alg == "PS384",
        Algorithm::PS512 => key_alg == "PS512",
        Algorithm::EdDSA => key_alg == "EdDSA",
        _ => key_alg == format!("{alg:?}"),
    }
}

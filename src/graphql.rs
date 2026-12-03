use async_graphql::Value as GqlValue;
use async_graphql::{Context, Data, ErrorExtensions, Result as GraphqlResult};

use std::any::{Any, TypeId};
use std::sync::{Arc, OnceLock};

use crate::{
    ApiTokenPrincipal, AuthError, AuthPrincipal, AuthPrincipalRef, AuthRuntime, AuthUser,
    ChannelIdentity, ExactScopeMatch, ScopeMatch,
};

static DEFAULT_SCOPE_MATCHER: OnceLock<Arc<dyn ScopeMatch>> = OnceLock::new();

/// Reads the authenticated user from an `async-graphql` context.
///
/// Returns an unauthenticated GraphQL error when no user has been injected.
pub fn auth_user_from_ctx<'a>(ctx: &'a Context<'_>) -> GraphqlResult<&'a AuthUser> {
    ctx.data_opt::<AuthUser>()
        .ok_or(AuthError::Unauthenticated.extend())
}

/// Reads the authenticated user from an `async-graphql` context, if present.
pub fn auth_user_from_ctx_opt<'a>(ctx: &'a Context<'_>) -> Option<&'a AuthUser> {
    ctx.data_opt::<AuthUser>()
}

/// Reads a borrowed generic authenticated principal from an `async-graphql`
/// context without cloning.
///
/// This accepts an explicitly injected [`AuthPrincipal`], a user-session
/// [`AuthUser`], or an API-token [`ApiTokenPrincipal`]. Returns an
/// unauthenticated GraphQL error when no principal has been injected.
pub fn principal_ref_from_ctx<'a>(ctx: &'a Context<'_>) -> GraphqlResult<AuthPrincipalRef<'a>> {
    principal_ref_from_ctx_opt(ctx).ok_or(AuthError::Unauthenticated.extend())
}

/// Reads a borrowed generic authenticated principal from an `async-graphql`
/// context without cloning, if present.
///
/// This accepts an explicitly injected [`AuthPrincipal`], a user-session
/// [`AuthUser`], or an API-token [`ApiTokenPrincipal`].
pub fn principal_ref_from_ctx_opt<'a>(ctx: &'a Context<'_>) -> Option<AuthPrincipalRef<'a>> {
    if let Some(principal) = ctx.data_opt::<AuthPrincipal>() {
        return Some(principal.as_ref());
    }

    if let Some(user) = ctx.data_opt::<AuthUser>() {
        return Some(AuthPrincipalRef::User(user));
    }

    ctx.data_opt::<ApiTokenPrincipal>()
        .map(AuthPrincipalRef::ApiToken)
}

/// Reads a generic authenticated principal from an `async-graphql` context.
///
/// This clones the principal into an owned [`AuthPrincipal`]. Prefer
/// [`principal_ref_from_ctx`] when a borrowed view is sufficient.
pub fn principal_from_ctx(ctx: &Context<'_>) -> GraphqlResult<AuthPrincipal> {
    principal_from_ctx_opt(ctx).ok_or(AuthError::Unauthenticated.extend())
}

/// Reads a generic authenticated principal from an `async-graphql` context, if present.
///
/// This clones the principal into an owned [`AuthPrincipal`]. Prefer
/// [`principal_ref_from_ctx_opt`] when a borrowed view is sufficient.
pub fn principal_from_ctx_opt(ctx: &Context<'_>) -> Option<AuthPrincipal> {
    principal_ref_from_ctx_opt(ctx).map(AuthPrincipalRef::to_owned_principal)
}

/// Strictly reads an optional borrowed authenticated principal across all four
/// `async-graphql` context data layers (`execute_data`, `query_data`,
/// `session_data`, and `schema_env.data`) without cloning.
///
/// Unlike [`principal_ref_from_ctx_opt`], which returns the first match from
/// `ctx.data_opt`, this helper fails closed with `AuthError::Forbidden` when:
///
/// - Any identity (`AuthPrincipal`, `AuthUser`, or `ApiTokenPrincipal`) is
///   installed only on `ctx.schema_env.data` without a matching request-scoped
///   principal in `execute_data`, `query_data`, or `session_data`.
/// - Conflicting or opposite-class principal values (`AuthPrincipal` vs
///   `AuthUser` vs `ApiTokenPrincipal`) coexist within a layer or across
///   layers.
///
/// Returns `Ok(None)` when no principal is present in any layer.
pub fn principal_ref_from_ctx_strict_opt<'a>(
    ctx: &'a Context<'_>,
) -> GraphqlResult<Option<AuthPrincipalRef<'a>>> {
    let mut request_principal: Option<AuthPrincipalRef<'a>> = None;
    if let Some(execute_data) = ctx.execute_data {
        collect_layer_principals(execute_data, &mut request_principal)?;
    }
    collect_layer_principals(&ctx.query_env.query_data, &mut request_principal)?;
    collect_layer_principals(&ctx.query_env.session_data, &mut request_principal)?;

    let mut schema_principal = request_principal;
    let saw_schema_principal =
        collect_layer_principals(&ctx.schema_env.data, &mut schema_principal)?;
    if saw_schema_principal && request_principal.is_none() {
        return Err(AuthError::Forbidden.extend());
    }

    Ok(request_principal)
}

/// Strictly reads a required borrowed authenticated principal across all four
/// `async-graphql` context data layers without cloning.
///
/// See [`principal_ref_from_ctx_strict_opt`] for coherence rules. Returns
/// `AuthError::Unauthenticated` when no principal is present in any layer, and
/// `AuthError::Forbidden` on schema-only or conflicting identity layers.
pub fn principal_ref_from_ctx_strict<'a>(
    ctx: &'a Context<'_>,
) -> GraphqlResult<AuthPrincipalRef<'a>> {
    principal_ref_from_ctx_strict_opt(ctx)?.ok_or(AuthError::Unauthenticated.extend())
}

/// Strictly reads an optional authenticated principal across all four
/// `async-graphql` context data layers (`execute_data`, `query_data`,
/// `session_data`, and `schema_env.data`).
///
/// This clones the principal into an owned [`AuthPrincipal`]. Prefer
/// [`principal_ref_from_ctx_strict_opt`] when a borrowed view is sufficient.
pub fn principal_from_ctx_strict_opt(ctx: &Context<'_>) -> GraphqlResult<Option<AuthPrincipal>> {
    principal_ref_from_ctx_strict_opt(ctx).map(|opt| opt.map(AuthPrincipalRef::to_owned_principal))
}

/// Strictly reads a required authenticated principal across all four
/// `async-graphql` context data layers.
///
/// See [`principal_from_ctx_strict_opt`] for coherence rules. Returns
/// `AuthError::Unauthenticated` when no principal is present in any layer, and
/// `AuthError::Forbidden` on schema-only or conflicting identity layers.
pub fn principal_from_ctx_strict(ctx: &Context<'_>) -> GraphqlResult<AuthPrincipal> {
    principal_ref_from_ctx_strict(ctx).map(AuthPrincipalRef::to_owned_principal)
}

/// Strictly reads an optional authenticated user across all four
/// `async-graphql` context data layers.
///
/// Applies the full coherence rules of [`principal_from_ctx_strict_opt`], and
/// additionally returns `AuthError::Forbidden` if an [`ApiTokenPrincipal`] is
/// present where a user session is expected.
pub fn auth_user_from_ctx_strict_opt(ctx: &Context<'_>) -> GraphqlResult<Option<AuthUser>> {
    match principal_ref_from_ctx_strict_opt(ctx)? {
        Some(AuthPrincipalRef::User(user)) => Ok(Some(user.clone())),
        Some(AuthPrincipalRef::ApiToken(_)) => Err(AuthError::Forbidden.extend()),
        None => Ok(None),
    }
}

/// Strictly reads a required authenticated user across all four
/// `async-graphql` context data layers.
///
/// Applies the full coherence rules of [`principal_from_ctx_strict_opt`].
/// Returns `AuthError::Unauthenticated` when no principal is present, and
/// `AuthError::Forbidden` on schema-only, conflicting, or API-token identity.
pub fn auth_user_from_ctx_strict(ctx: &Context<'_>) -> GraphqlResult<AuthUser> {
    match principal_ref_from_ctx_strict(ctx)? {
        AuthPrincipalRef::User(user) => Ok(user.clone()),
        AuthPrincipalRef::ApiToken(_) => Err(AuthError::Forbidden.extend()),
    }
}

fn layer_data_opt<T: Any + Send + Sync>(data: &Data) -> Option<&T> {
    data.get(&TypeId::of::<T>())
        .and_then(|value| value.downcast_ref::<T>())
}

fn collect_layer_principals<'a>(
    data: &'a Data,
    expected: &mut Option<AuthPrincipalRef<'a>>,
) -> GraphqlResult<bool> {
    let mut saw_any = false;
    let candidates = [
        layer_data_opt::<AuthPrincipal>(data).map(AuthPrincipal::as_ref),
        layer_data_opt::<AuthUser>(data).map(AuthPrincipalRef::User),
        layer_data_opt::<ApiTokenPrincipal>(data).map(AuthPrincipalRef::ApiToken),
    ];
    for candidate in candidates.into_iter().flatten() {
        saw_any = true;
        match expected {
            Some(existing) if *existing != candidate => {
                return Err(AuthError::Forbidden.extend());
            }
            Some(_) => {}
            None => *expected = Some(candidate),
        }
    }
    Ok(saw_any)
}

/// Reads auth runtime data from an `async-graphql` context, if present.
pub fn auth_runtime_from_ctx_opt<'a>(ctx: &'a Context<'_>) -> Option<&'a AuthRuntime> {
    ctx.data_opt::<AuthRuntime>()
}

/// Reads the configured scope matcher from context or returns exact matching.
pub fn scope_matcher_from_ctx(ctx: &Context<'_>) -> Arc<dyn ScopeMatch> {
    auth_runtime_from_ctx_opt(ctx)
        .map(|runtime| Arc::clone(&runtime.scope_matcher))
        .unwrap_or_else(|| {
            Arc::clone(DEFAULT_SCOPE_MATCHER.get_or_init(|| Arc::new(ExactScopeMatch)))
        })
}

/// Reads the host-verified channel identity from context.
pub fn channel_identity_from_ctx<'a>(ctx: &'a Context<'_>) -> GraphqlResult<&'a ChannelIdentity> {
    ctx.data_opt::<ChannelIdentity>()
        .ok_or(AuthError::Unauthenticated.extend())
}

/// Reads the host-verified channel identity from context, if present.
pub fn channel_identity_from_ctx_opt<'a>(ctx: &'a Context<'_>) -> Option<&'a ChannelIdentity> {
    ctx.data_opt::<ChannelIdentity>()
}

/// Top-level GraphQL field selected by a request.
///
/// `schema_field` is the real schema field name. `response_key` is the response
/// object key, which may be an alias. Passing a non-empty `response_key` on
/// every selected issuing field lets [`graphql_refresh_cookie_directive`]
/// restrict issuing-entry inspection and heuristic token wiping to those
/// entries; omitting `response_key` on any issuing field falls back to
/// scanning all top-level entries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GraphqlTopLevelField {
    /// Real schema field name selected by the operation.
    pub schema_field: String,
    /// Response object key, usually the alias when one was used.
    pub response_key: Option<String>,
}

impl GraphqlTopLevelField {
    /// Creates a selected field without response-key information.
    pub fn new(schema_field: impl Into<String>) -> Self {
        Self {
            schema_field: schema_field.into(),
            response_key: None,
        }
    }

    /// Creates a selected field with its response key.
    pub fn with_response_key(
        schema_field: impl Into<String>,
        response_key: impl Into<String>,
    ) -> Self {
        Self {
            schema_field: schema_field.into(),
            response_key: Some(response_key.into()),
        }
    }
}

/// Configures refresh-token extraction from GraphQL auth payloads.
#[derive(Debug, Clone)]
pub struct GraphqlRefreshCookieConfig {
    /// Schema fields whose successful payloads contain a session refresh token.
    pub issuing_fields: Vec<String>,
    /// Schema fields whose successful payloads should clear the refresh cookie.
    pub clearing_fields: Vec<String>,
    /// Field name containing the session payload.
    pub session_field: String,
    /// Field name containing the raw refresh token.
    pub refresh_token_field: String,
    /// Field name containing the refresh-token expiry timestamp.
    pub refresh_token_expires_at_field: String,
    /// Whether to remove raw refresh tokens from the GraphQL response.
    ///
    /// On by default. Turn it off only for clients that must read the token
    /// from the body; the response then keeps every token it contains.
    pub sanitize_response: bool,
}

impl GraphqlRefreshCookieConfig {
    /// Creates a config with conventional session field names.
    pub fn new<I, C>(issuing_fields: I, clearing_fields: C) -> Self
    where
        I: IntoIterator,
        I::Item: Into<String>,
        C: IntoIterator,
        C::Item: Into<String>,
    {
        Self {
            issuing_fields: issuing_fields.into_iter().map(Into::into).collect(),
            clearing_fields: clearing_fields.into_iter().map(Into::into).collect(),
            session_field: "session".to_string(),
            refresh_token_field: "refreshToken".to_string(),
            refresh_token_expires_at_field: "refreshTokenExpiresAt".to_string(),
            sanitize_response: true,
        }
    }
}

/// Refresh-cookie transport action derived from a GraphQL response.
///
/// `Debug` redacts the raw refresh token.
#[derive(Clone, PartialEq, Eq)]
pub enum GraphqlRefreshCookieDirective {
    /// Set or rotate the refresh cookie using this raw token and expiry.
    Set {
        /// Raw refresh token to place in the cookie.
        refresh_token: String,
        /// Refresh-token expiry timestamp from the GraphQL payload.
        refresh_token_expires_at: String,
    },
    /// Clear the refresh cookie.
    Clear,
}

impl std::fmt::Debug for GraphqlRefreshCookieDirective {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Set {
                refresh_token_expires_at,
                ..
            } => f
                .debug_struct("Set")
                .field("refresh_token", &"[redacted]")
                .field("refresh_token_expires_at", refresh_token_expires_at)
                .finish(),
            Self::Clear => f.write_str("Clear"),
        }
    }
}

/// Extracts a refresh-cookie directive from a GraphQL response and, unless
/// [`GraphqlRefreshCookieConfig::sanitize_response`] is off, removes every raw
/// refresh token from the response body.
///
/// This helper uses selected schema field names rather than GraphQL operation
/// names. When every selected issuing field includes a non-empty
/// `response_key`, only those response entries are treated as issuing entries.
/// If any selected issuing field omits `response_key` (or provides a blank
/// one), every top-level entry in `response.data` is scanned as a fail-closed
/// fallback so aliased batch mutations cannot bypass sanitization.
///
/// Top-level fields are evaluated in `selected_fields` order, matching
/// GraphQL's sequential root mutation execution:
///
/// - A selected issuing field updates the directive to `Set` when its
///   corresponding response entry contains a `session` object with both a
///   non-empty (non-whitespace) refresh token and a non-empty (non-whitespace)
///   expiry, also when other fields of the response failed.
/// - A selected clearing field updates the directive to `Clear` only when
///   `response.errors` is empty.
///
/// The last effective action in `selected_fields` order wins: for example,
/// `login` followed by `logout` returns `Clear` on an error-free response
/// (while still sanitizing `login`'s refresh token), whereas `logout` followed
/// by `login` returns `Set`.
///
/// Whenever any issuing field was selected, sanitizing runs regardless of the
/// final directive or response shape: in the issuing entries (or all top-level
/// entries when any issuing field lacks a non-empty `response_key`), at any
/// depth, every value under the configured refresh-token field name and every
/// string shaped like a token issued by [`crate::AuthService`] (64-character
/// non-hex ASCII base64url) is blanked, and every exact copy of a found
/// refresh token anywhere in the response is blanked. Client aliases therefore
/// cannot carry the token past it. Provide a non-empty `response_key` on every
/// issuing [`GraphqlTopLevelField`] to confine heuristic shape-wiping to
/// issuing entries and avoid affecting unrelated opaque values in sibling
/// top-level entries. To keep tokens out of the body by construction and avoid
/// heuristic wiping altogether, do not expose the refresh token in the schema
/// and set the cookie from the resolver instead, for example with
/// `async_graphql::Context::insert_http_header`.
pub fn graphql_refresh_cookie_directive(
    response: &mut async_graphql::Response,
    selected_fields: &[GraphqlTopLevelField],
    config: &GraphqlRefreshCookieConfig,
) -> Option<GraphqlRefreshCookieDirective> {
    let Some(scope) = issuing_scope(selected_fields, &config.issuing_fields) else {
        return (response.errors.is_empty()
            && selected_fields_match(selected_fields, &config.clearing_fields))
        .then_some(GraphqlRefreshCookieDirective::Clear);
    };

    let allow_clear = response.errors.is_empty();

    let GqlValue::Object(object) = &mut response.data else {
        // Fail closed: a non-object body cannot be inspected and is not returned.
        if config.sanitize_response && !matches!(response.data, GqlValue::Null) {
            response.data = GqlValue::Null;
        }
        return (allow_clear && selected_fields_match(selected_fields, &config.clearing_fields))
            .then_some(GraphqlRefreshCookieDirective::Clear);
    };

    let directive = resolve_directive_in_order(object, selected_fields, config, allow_clear);

    if config.sanitize_response {
        // In place, so response keys keep their selection order.
        sanitize_refresh_tokens(object, &scope, config);
    }

    directive
}

enum IssuingScope<'a> {
    /// Every matched issuing field supplied a non-empty response key.
    Explicit(Vec<&'a str>),
    /// At least one matched issuing field omitted a response key (or gave a blank one).
    AllTopLevel,
}

enum PendingDirective<'a> {
    Set {
        refresh_token: &'a str,
        refresh_token_expires_at: &'a str,
    },
    Clear,
}

fn matches_field_name(schema_field: &str, field_names: &[String]) -> bool {
    field_names.iter().any(|name| name == schema_field)
}

fn selected_fields_match(selected_fields: &[GraphqlTopLevelField], field_names: &[String]) -> bool {
    selected_fields
        .iter()
        .any(|field| matches_field_name(&field.schema_field, field_names))
}

fn non_empty_response_key(field: &GraphqlTopLevelField) -> Option<&str> {
    field
        .response_key
        .as_deref()
        .filter(|key| !key.trim().is_empty())
}

/// Resolves whether issuing entries can be narrowed to explicit response keys.
///
/// Only returns [`IssuingScope::Explicit`] when every matched issuing field
/// carries a non-empty `response_key`; otherwise returns
/// [`IssuingScope::AllTopLevel`] so aliased batch mutations are never skipped.
fn issuing_scope<'a>(
    selected_fields: &'a [GraphqlTopLevelField],
    issuing_fields: &[String],
) -> Option<IssuingScope<'a>> {
    let mut matched = false;
    let mut all_explicit = true;
    let mut keys = Vec::new();

    for field in selected_fields {
        if !matches_field_name(&field.schema_field, issuing_fields) {
            continue;
        }
        matched = true;
        if let Some(key) = non_empty_response_key(field) {
            if all_explicit && !keys.contains(&key) {
                keys.push(key);
            }
        } else {
            all_explicit = false;
            keys.clear();
        }
    }

    if !matched {
        None
    } else if all_explicit {
        Some(IssuingScope::Explicit(keys))
    } else {
        Some(IssuingScope::AllTopLevel)
    }
}

/// The raw refresh token at the configured `session.refreshToken` path.
fn canonical_refresh_token<'a>(
    entry: &'a GqlValue,
    config: &GraphqlRefreshCookieConfig,
) -> Option<&'a str> {
    gql_string(gql_get(
        gql_get(entry, &config.session_field)?,
        &config.refresh_token_field,
    )?)
    .filter(|token| !token.trim().is_empty())
}

/// The raw refresh token and non-empty expiry at the configured `session` path.
fn set_directive_parts<'a>(
    entry: &'a GqlValue,
    config: &GraphqlRefreshCookieConfig,
) -> Option<(&'a str, &'a str)> {
    let session = gql_get(entry, &config.session_field)?;
    let refresh_token = gql_string(gql_get(session, &config.refresh_token_field)?)
        .filter(|token| !token.trim().is_empty())?;
    let refresh_token_expires_at =
        gql_string(gql_get(session, &config.refresh_token_expires_at_field)?)
            .filter(|expires_at| !expires_at.trim().is_empty())?;
    Some((refresh_token, refresh_token_expires_at))
}

fn gql_get<'a>(value: &'a GqlValue, key: &str) -> Option<&'a GqlValue> {
    match value {
        GqlValue::Object(object) => object.get(key),
        _ => None,
    }
}

fn gql_string(value: &GqlValue) -> Option<&str> {
    match value {
        GqlValue::String(text) => Some(text),
        _ => None,
    }
}

fn resolve_directive_in_order(
    object: &async_graphql::indexmap::IndexMap<async_graphql::Name, GqlValue>,
    selected_fields: &[GraphqlTopLevelField],
    config: &GraphqlRefreshCookieConfig,
    allow_clear: bool,
) -> Option<GraphqlRefreshCookieDirective> {
    let mut pending = None;

    for field in selected_fields {
        let is_issuing = matches_field_name(&field.schema_field, &config.issuing_fields);
        let is_clearing = matches_field_name(&field.schema_field, &config.clearing_fields);

        let mut issued = false;
        if is_issuing {
            let parts = if let Some(key) = non_empty_response_key(field) {
                object
                    .get(key)
                    .and_then(|entry| set_directive_parts(entry, config))
            } else {
                unkeyed_set_directive_parts(object, selected_fields, config)
            };
            if let Some((refresh_token, refresh_token_expires_at)) = parts {
                pending = Some(PendingDirective::Set {
                    refresh_token,
                    refresh_token_expires_at,
                });
                issued = true;
            }
        }

        if !issued && is_clearing && allow_clear {
            pending = Some(PendingDirective::Clear);
        }
    }

    pending.map(|directive| match directive {
        PendingDirective::Set {
            refresh_token,
            refresh_token_expires_at,
        } => GraphqlRefreshCookieDirective::Set {
            refresh_token: refresh_token.to_string(),
            refresh_token_expires_at: refresh_token_expires_at.to_string(),
        },
        PendingDirective::Clear => GraphqlRefreshCookieDirective::Clear,
    })
}

fn unkeyed_set_directive_parts<'a>(
    object: &'a async_graphql::indexmap::IndexMap<async_graphql::Name, GqlValue>,
    selected_fields: &[GraphqlTopLevelField],
    config: &GraphqlRefreshCookieConfig,
) -> Option<(&'a str, &'a str)> {
    let mut found = None;
    for (key, entry) in object {
        let claimed_by_explicit_field = selected_fields
            .iter()
            .filter_map(non_empty_response_key)
            .any(|explicit| explicit == key.as_str());
        if claimed_by_explicit_field {
            continue;
        }
        if let Some(parts) = set_directive_parts(entry, config) {
            found = Some(parts);
        }
    }
    found
}

fn sanitize_refresh_tokens(
    object: &mut async_graphql::indexmap::IndexMap<async_graphql::Name, GqlValue>,
    scope: &IssuingScope<'_>,
    config: &GraphqlRefreshCookieConfig,
) {
    let mut found = Vec::new();
    match scope {
        IssuingScope::Explicit(keys) => {
            for key in keys {
                if let Some(token) = object
                    .get(*key)
                    .and_then(|entry| canonical_refresh_token(entry, config))
                {
                    push_unique_token(&mut found, token);
                }
            }
            for (key, entry) in object.iter_mut() {
                if keys.contains(&key.as_str()) {
                    sanitize_issuing_entry(entry, config, &mut found);
                }
            }
            if !found.is_empty() {
                for (key, entry) in object.iter_mut() {
                    if !keys.contains(&key.as_str()) {
                        blank_copies(entry, &found);
                    }
                }
            }
        }
        IssuingScope::AllTopLevel => {
            for entry in object.values() {
                if let Some(token) = canonical_refresh_token(entry, config) {
                    push_unique_token(&mut found, token);
                }
            }
            for entry in object.values_mut() {
                sanitize_issuing_entry(entry, config, &mut found);
            }
        }
    }
}

fn push_unique_token(found: &mut Vec<String>, token: &str) {
    if !found.iter().any(|existing| existing == token) {
        found.push(token.to_owned());
    }
}

/// Blanks token-carrying values at any depth of an issuing entry in one pass.
fn sanitize_issuing_entry(
    value: &mut GqlValue,
    config: &GraphqlRefreshCookieConfig,
    found: &mut Vec<String>,
) {
    match value {
        GqlValue::Object(object) => {
            for (key, child) in object.iter_mut() {
                if key.as_str() == config.refresh_token_field && !matches!(child, GqlValue::Null) {
                    if let GqlValue::String(text) = child
                        && !text.trim().is_empty()
                    {
                        push_unique_token(found, text);
                    }
                    *child = GqlValue::String(String::new());
                } else {
                    sanitize_issuing_entry(child, config, found);
                }
            }
        }
        GqlValue::List(items) => {
            for item in items {
                sanitize_issuing_entry(item, config, found);
            }
        }
        GqlValue::String(text)
            if crate::util::is_opaque_token_shape(text)
                || found.iter().any(|token| token == text) =>
        {
            text.clear();
        }
        _ => {}
    }
}

/// Blanks every string equal to a found token in a non-issuing entry.
fn blank_copies(value: &mut GqlValue, tokens: &[String]) {
    match value {
        GqlValue::Object(object) => {
            for child in object.values_mut() {
                blank_copies(child, tokens);
            }
        }
        GqlValue::List(items) => {
            for item in items {
                blank_copies(item, tokens);
            }
        }
        GqlValue::String(text) if tokens.iter().any(|token| token == text) => text.clear(),
        _ => {}
    }
}

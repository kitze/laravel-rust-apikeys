use std::fmt;
use std::time::Duration;

use laravel::cache;
use laravel::db;
use laravel::db::Json as DbJson;
use laravel::errors::Status;
use laravel::model::create;
use laravel::prelude::*;
use laravel::time::Timestamp;
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::config::ApiKeysConfig;
use crate::models::{ApiKey, ApiKeyUsageDaily};

const RAW_SECRET_LEN: usize = 36;
const PREVIEW_CHARS: usize = 6;
const MAX_TOKEN_LEN: usize = 128;

#[derive(Debug, thiserror::Error, Status)]
#[non_exhaustive]
pub enum ApiKeyError {
    #[error("API key not found.")]
    #[status(404)]
    NotFound,

    #[error("Invalid API key input: {0}")]
    #[status(422)]
    InvalidInput(String),

    #[error("API key rate limit exceeded.")]
    #[status(429)]
    RateLimited,
}

#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct IssueApiKey {
    pub owner_id: String,
    pub name: String,
    pub expires_at: Option<Timestamp>,
    pub scopes: Vec<String>,
    pub rate_limit_max: Option<i32>,
    pub rate_limit_window_secs: Option<i32>,
}

impl IssueApiKey {
    pub fn new(owner_id: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            owner_id: owner_id.into(),
            name: name.into(),
            expires_at: None,
            scopes: Vec::new(),
            rate_limit_max: None,
            rate_limit_window_secs: None,
        }
    }
}

/// Returned once when a key is created. `Debug` intentionally redacts `key`.
#[derive(Clone, Serialize)]
pub struct IssuedApiKey {
    pub record: ApiKey,
    pub key: String,
}

impl fmt::Debug for IssuedApiKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedApiKey")
            .field("record_id", &self.record.id)
            .field("start", &self.record.start)
            .field("key", &"[REDACTED]")
            .finish()
    }
}

/// Distinguishes absent credentials, invalid/expired keys, throttled keys, and valid auth.
#[derive(Debug, Clone)]
pub enum ApiKeyAuthOutcome {
    Missing,
    Invalid,
    RateLimited { key: ApiKey, retry_after_secs: u64 },
    Valid(ApiKey),
}

#[derive(Debug, Clone)]
pub struct ApiKeyService {
    config: ApiKeysConfig,
    accepted_prefixes: Vec<String>,
}

fn strip_bearer_scheme(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    if trimmed
        .get(..7)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("bearer "))
    {
        let token = trimmed[7..].trim();
        if !token.is_empty() {
            return Some(token);
        }
    }
    None
}

fn has_bearer_prefix(raw: &str) -> bool {
    let trimmed = raw.trim();
    trimmed
        .get(..6)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("bearer"))
        && (trimmed.len() == 6 || trimmed.as_bytes()[6].is_ascii_whitespace())
}

impl ApiKeyService {
    pub fn new(config: ApiKeysConfig) -> Self {
        let accepted_prefixes = config.accepted_prefixes();
        Self {
            config,
            accepted_prefixes,
        }
    }

    pub fn config(&self) -> &ApiKeysConfig {
        &self.config
    }

    pub fn hash_key(plaintext: &str) -> String {
        hex::encode(Sha256::digest(plaintext.as_bytes()))
    }

    fn matches_accepted_prefix(&self, token: &str) -> bool {
        if self.accepted_prefixes.is_empty() {
            return true;
        }
        self.accepted_prefixes
            .iter()
            .any(|prefix| token.starts_with(prefix))
    }

    fn is_plausible_token(&self, token: &str) -> bool {
        if token.is_empty() || token.len() > MAX_TOKEN_LEN || !token.is_ascii() {
            return false;
        }
        if token
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        {
            return false;
        }
        self.matches_accepted_prefix(token)
    }

    /// Extracts an API key candidate from `Authorization: Bearer`, the configured custom header,
    /// or (only when `API_KEYS_ALLOW_QUERY_PARAM=true`) the configured query parameter.
    pub fn extract_token(&self, request: &Request) -> Option<String> {
        if let Some(auth) = request.header("authorization")
            && let Some(token) = strip_bearer_scheme(auth)
            && self.is_plausible_token(token)
        {
            return Some(token.to_owned());
        }

        if let Some(header_val) = request.header(&self.config.header) {
            let candidate = strip_bearer_scheme(header_val).unwrap_or_else(|| header_val.trim());
            if self.is_plausible_token(candidate) {
                return Some(candidate.to_owned());
            }
        }

        if self.config.allow_query_param
            && let Some((_, query)) = request.full_url().split_once('?')
        {
            let query_without_fragment = query.split('#').next().unwrap_or(query);
            for (k, v) in url::form_urlencoded::parse(query_without_fragment.as_bytes()) {
                if k == self.config.query_param {
                    let trimmed = v.trim();
                    if self.is_plausible_token(trimmed) {
                        return Some(trimmed.to_owned());
                    }
                }
            }
        }

        None
    }

    pub async fn issue(&self, input: IssueApiKey) -> laravel::Result<IssuedApiKey> {
        ApiKeysConfig::validate_prefix(&self.config.prefix)
            .map_err(ApiKeyError::InvalidInput)?;

        let owner_id = input.owner_id.trim();
        let name = input.name.trim();
        if owner_id.is_empty() || owner_id.len() > 128 {
            return Err(ApiKeyError::InvalidInput("owner_id must be 1..=128 bytes".into()).into());
        }
        if name.is_empty() || name.len() > 120 {
            return Err(ApiKeyError::InvalidInput("name must be 1..=120 bytes".into()).into());
        }
        if let Some(max) = input.rate_limit_max
            && max <= 0
        {
            return Err(
                ApiKeyError::InvalidInput("rate_limit_max must be positive".into()).into(),
            );
        }
        if let Some(win) = input.rate_limit_window_secs
            && win <= 0
        {
            return Err(
                ApiKeyError::InvalidInput("rate_limit_window_secs must be positive".into()).into(),
            );
        }

        let prefix = self.config.prefix.clone();
        let raw_secret = laravel::str::random(RAW_SECRET_LEN);
        let plaintext = format!("{prefix}{raw_secret}");
        // Build display preview strictly from the random secret, never indexing byte len as chars.
        let preview: String = raw_secret.chars().take(PREVIEW_CHARS).collect();
        let start = format!("{prefix}{preview}");
        let key_hash = Self::hash_key(&plaintext);

        let record = create!(ApiKey {
            owner_id: owner_id.to_owned(),
            name: name.to_owned(),
            prefix,
            start,
            key_hash,
            enabled: true,
            rate_limit_max: input.rate_limit_max,
            rate_limit_window_secs: input.rate_limit_window_secs,
            expires_at: input.expires_at,
            scopes: DbJson(input.scopes),
        })
        .await?;

        tracing::info!(key_id = record.id, owner_id = %record.owner_id, "Issued API key");

        Ok(IssuedApiKey {
            record,
            key: plaintext,
        })
    }

    fn has_credential_attempt(&self, request: &Request) -> bool {
        if let Some(auth) = request.header("authorization")
            && has_bearer_prefix(auth)
        {
            if self.accepted_prefixes.is_empty() {
                return true;
            }
            if let Some(token) = strip_bearer_scheme(auth)
                && self.matches_accepted_prefix(token)
            {
                return true;
            }
        }

        if let Some(header_val) = request.header(&self.config.header)
            && !header_val.trim().is_empty()
        {
            return true;
        }

        if self.config.allow_query_param
            && let Some((_, query)) = request.full_url().split_once('?')
        {
            let query_without_fragment = query.split('#').next().unwrap_or(query);
            for (k, v) in url::form_urlencoded::parse(query_without_fragment.as_bytes()) {
                if k == self.config.query_param && !v.trim().is_empty() {
                    return true;
                }
            }
        }

        false
    }

    async fn lookup_active_by_hash(
        &self,
        hash: &str,
        now: Timestamp,
    ) -> laravel::Result<Option<ApiKey>> {
        db::query!(
            "SELECT id, owner_id, name, prefix, start, key_hash, enabled,
                    rate_limit_max, rate_limit_window_secs, request_count,
                    last_request_at, expires_at, scopes, created_at, updated_at
             FROM api_keys
             WHERE key_hash = {hash}
               AND enabled = true
               AND (expires_at IS NULL OR expires_at > {now})
             LIMIT 1"
        )
        .select_one_as::<ApiKey>()
        .await
    }

    async fn touch_active_by_hash(
        &self,
        hash: &str,
        now: Timestamp,
    ) -> laravel::Result<Option<ApiKey>> {
        db::query!(
            "UPDATE api_keys
             SET request_count = request_count + 1, last_request_at = {now}
             WHERE key_hash = {hash}
               AND enabled = true
               AND (expires_at IS NULL OR expires_at > {now})
             RETURNING id, owner_id, name, prefix, start, key_hash, enabled,
                       rate_limit_max, rate_limit_window_secs, request_count,
                       last_request_at, expires_at, scopes, created_at, updated_at"
        )
        .update_returning_as::<ApiKey>()
        .await
    }

    /// Atomically verifies a plaintext API key and increments its lifetime `request_count`
    /// in a single database statement (preventing lost updates and disable/delete TOCTOU races).
    pub async fn verify(&self, plaintext: &str) -> laravel::Result<Option<ApiKey>> {
        let trimmed = plaintext.trim();
        if !self.is_plausible_token(trimmed) {
            return Ok(None);
        }

        let hash = Self::hash_key(trimmed);
        let now = laravel::now().timestamp();
        self.touch_active_by_hash(&hash, now).await
    }

    /// Enforces per-key (or default config) fixed-window rate limits via Laravel's cache store,
    /// keyed on the SHA-256 hash of the raw API token.
    /// Returns `Ok(None)` when allowed, or `Ok(Some(retry_after_secs))` when throttled.
    pub async fn check_rate_limit(&self, key: &ApiKey) -> laravel::Result<Option<u64>> {
        let max_requests = key
            .rate_limit_max
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(self.config.default_rate_limit_max);
        if max_requests == 0 {
            return Ok(None);
        }

        let window_secs = key
            .rate_limit_window_secs
            .and_then(|v| u64::try_from(v).ok())
            .filter(|&v| v > 0)
            .unwrap_or(self.config.default_rate_limit_window_secs.max(1));

        self.check_rate_limit_by_hash(&key.key_hash, key.id, &key.owner_id, max_requests, window_secs)
            .await
    }

    async fn check_rate_limit_by_hash(
        &self,
        key_hash: &str,
        key_id: i64,
        owner_id: &str,
        max_requests: u32,
        window_secs: u64,
    ) -> laravel::Result<Option<u64>> {
        let now_secs = laravel::now().timestamp().as_second().max(0) as u64;
        let bucket = now_secs / window_secs;
        let cache_key = format!("apikeys:rl:{key_hash}:{bucket}");
        let count = cache::increment_or_add(&cache_key, 1, Duration::from_secs(window_secs)).await?;

        if count > i64::from(max_requests) {
            let remaining = window_secs.saturating_sub(now_secs % window_secs).max(1);
            tracing::warn!(
                key_id,
                owner_id = %owner_id,
                count,
                max_requests,
                "API key rate limit exceeded"
            );
            return Ok(Some(remaining));
        }

        Ok(None)
    }

    /// Full HTTP authentication outcome distinguishing missing credentials, invalid keys,
    /// rate-limited keys, and valid authenticated keys.
    ///
    /// Evaluates the cache-backed rate limiter (keyed on the SHA-256 hash of the raw token)
    /// BEFORE executing `UPDATE ... RETURNING` so throttled or abusive keys cannot amplify DB writes.
    pub async fn authenticate_request(
        &self,
        request: &Request,
    ) -> laravel::Result<ApiKeyAuthOutcome> {
        let Some(token) = self.extract_token(request) else {
            return Ok(if self.has_credential_attempt(request) {
                ApiKeyAuthOutcome::Invalid
            } else {
                ApiKeyAuthOutcome::Missing
            });
        };

        let hash = Self::hash_key(&token);
        let now = laravel::now().timestamp();

        let Some(candidate) = self.lookup_active_by_hash(&hash, now).await? else {
            return Ok(ApiKeyAuthOutcome::Invalid);
        };

        if let Some(retry_after_secs) = self.check_rate_limit(&candidate).await? {
            return Ok(ApiKeyAuthOutcome::RateLimited {
                key: candidate,
                retry_after_secs,
            });
        }

        let Some(updated) = self.touch_active_by_hash(&hash, now).await? else {
            return Ok(ApiKeyAuthOutcome::Invalid);
        };

        Ok(ApiKeyAuthOutcome::Valid(updated))
    }

    /// Convenience helper returning `Ok(Some(ApiKey))` for valid, non-throttled requests.
    pub async fn verify_request(&self, request: &Request) -> laravel::Result<Option<ApiKey>> {
        match self.authenticate_request(request).await? {
            ApiKeyAuthOutcome::Valid(key) => Ok(Some(key)),
            ApiKeyAuthOutcome::RateLimited { .. } => Err(ApiKeyError::RateLimited.into()),
            ApiKeyAuthOutcome::Missing | ApiKeyAuthOutcome::Invalid => Ok(None),
        }
    }

    pub async fn list_for_owner(&self, owner_id: &str) -> laravel::Result<Vec<ApiKey>> {
        ApiKey::query()
            .filter(ApiKey::owner_id.eq(owner_id))
            .order_by(ApiKey::created_at.desc())
            .order_by(ApiKey::id.desc())
            .get()
            .await
    }

    pub async fn set_enabled(
        &self,
        owner_id: &str,
        key_id: i64,
        enabled: bool,
    ) -> laravel::Result<ApiKey> {
        let now = laravel::now().timestamp();
        let affected = db::query!(
            "UPDATE api_keys
             SET enabled = {enabled}, updated_at = {now}
             WHERE id = {key_id} AND owner_id = {owner_id}"
        )
        .update()
        .await?;

        if affected == 0 {
            return Err(ApiKeyError::NotFound.into());
        }

        ApiKey::first_where(ApiKey::id.eq(key_id) & ApiKey::owner_id.eq(owner_id))
            .await?
            .ok_or_else(|| ApiKeyError::NotFound.into())
    }

    pub async fn revoke(&self, owner_id: &str, key_id: i64) -> laravel::Result<()> {
        let deleted =
            db::query!("DELETE FROM api_keys WHERE id = {key_id} AND owner_id = {owner_id}")
                .delete()
                .await?;
        if deleted == 0 {
            return Err(ApiKeyError::NotFound.into());
        }
        tracing::info!(key_id, owner_id, "Revoked API key");
        Ok(())
    }

    /// Records daily UTC usage bound directly to a verified [`ApiKey`], preventing
    /// owner/key mismatches.
    pub async fn record_usage_for_key(
        &self,
        key: &ApiKey,
        transport: &str,
        operation: &str,
    ) -> laravel::Result<()> {
        self.record_usage(&key.owner_id, Some(key.id), transport, operation)
            .await
    }

    /// Records daily UTC usage into `(owner_id, api_key_id, day, transport, operation)`.
    /// Pass a static operation name (never a raw request URL) to avoid unbounded cardinality.
    pub async fn record_usage(
        &self,
        owner_id: &str,
        api_key_id: Option<i64>,
        transport: &str,
        operation: &str,
    ) -> laravel::Result<()> {
        let owner_id = owner_id.trim();
        let transport = transport.trim();
        let operation = operation.trim();
        if owner_id.is_empty()
            || owner_id.len() > 128
            || transport.is_empty()
            || transport.len() > 32
            || operation.is_empty()
            || operation.len() > 128
        {
            return Err(ApiKeyError::InvalidInput("invalid usage metering dimensions".into()).into());
        }

        // Always bucket in UTC so server timezone changes never split daily totals.
        let day = laravel::now().timestamp().strftime("%Y-%m-%d").to_string();
        let bucket_key_id = api_key_id.unwrap_or(0);

        db::query!(
            "INSERT INTO api_key_usage_daily (owner_id, api_key_id, day, transport, operation, requests)
             VALUES ({owner_id}, {bucket_key_id}, {day}, {transport}, {operation}, 1)
             ON CONFLICT (owner_id, api_key_id, day, transport, operation)
             DO UPDATE SET requests = api_key_usage_daily.requests + 1"
        )
        .insert()
        .await?;

        Ok(())
    }

    pub async fn usage_for_owner(&self, owner_id: &str) -> laravel::Result<Vec<ApiKeyUsageDaily>> {
        ApiKeyUsageDaily::query()
            .filter(ApiKeyUsageDaily::owner_id.eq(owner_id))
            .order_by(ApiKeyUsageDaily::day.desc())
            .order_by(ApiKeyUsageDaily::id.desc())
            .get()
            .await
    }

    /// Deletes keys whose `expires_at` is in the past. Suitable for a scheduled maintenance job.
    pub async fn prune_expired(&self) -> laravel::Result<u64> {
        let now = laravel::now().timestamp();
        db::query!("DELETE FROM api_keys WHERE expires_at IS NOT NULL AND expires_at <= {now}")
            .delete()
            .await
    }

    /// Deletes daily usage buckets strictly older than `before_day` (`YYYY-MM-DD`).
    pub async fn prune_usage_before(&self, before_day: &str) -> laravel::Result<u64> {
        db::query!("DELETE FROM api_key_usage_daily WHERE day < {before_day}")
            .delete()
            .await
    }
}

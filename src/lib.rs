#![forbid(unsafe_code)]
//! Hashed API keys, atomic verification, rate limiting, and UTC usage metering for Laravel for Rust.

pub mod config;
pub mod models;
pub mod service;

use laravel::config::{Config, Env};
use laravel::container::Registrar;
use laravel::foundation::ServiceProvider;

pub use crate::config::ApiKeysConfig;
pub use crate::models::{ApiKey, ApiKeyUsageDaily};
pub use crate::service::{
    ApiKeyAuthOutcome, ApiKeyError, ApiKeyService, DEFAULT_USAGE_PAGE_SIZE, IssueApiKey,
    IssuedApiKey, MAX_USAGE_PAGE_SIZE, UsageCursor, UsagePage, UsageQuery,
};

laravel::db::migrations!(fn migrations = "database/migrations");

pub struct ApiKeysServiceProvider;

impl ServiceProvider for ApiKeysServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    fn register(&self, app: &mut Registrar) {
        app.migrations()
            .add(migrations());

        app.singleton(async |app| {
            let config = app.config().section::<ApiKeysConfig>().clone();
            if let Err(err) = ApiKeysConfig::validate_prefix(&config.prefix) {
                tracing::error!(error = %err, "Invalid API_KEYS_PREFIX configuration");
            }
            for item in config
                .accepted_prefixes_raw
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if let Err(err) = ApiKeysConfig::validate_prefix(item) {
                    tracing::error!(
                        prefix = item,
                        error = %err,
                        "Invalid entry in API_KEYS_ACCEPTED_PREFIXES configuration"
                    );
                }
            }
            Ok(ApiKeyService::new(config))
        });
    }
}

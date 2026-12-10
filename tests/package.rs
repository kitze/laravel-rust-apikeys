use laravel::foundation::ApplicationBuilder;
use laravel::prelude::*;
use laravel::testing::prelude::*;
use laravel::time::Timestamp;
use laravel_rust_apikeys::{
    ApiKeyAuthOutcome, ApiKeyService, ApiKeysConfig, ApiKeysServiceProvider, IssueApiKey,
};

fn configure(allow_query: bool) -> ApplicationBuilder {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([
            ("CACHE_STORE", "memory"),
            ("DB_CONNECTION", "sqlite"),
            ("DATABASE_URL", "sqlite::memory:"),
            ("API_KEYS_PREFIX", "ak_"),
            ("API_KEYS_ACCEPTED_PREFIXES", "legacy_"),
            (
                "API_KEYS_ALLOW_QUERY_PARAM",
                if allow_query { "true" } else { "false" },
            ),
        ])
        .with_providers(|providers| {
            providers.add(ApiKeysServiceProvider);
        })
        .with_routing(|routing, _| {
            routing.api(|route| {
                route.get(
                    "/probe",
                    |keys: Inject<ApiKeyService>, request: Request| async move {
                        let res: laravel::Result<Response> =
                            match keys.authenticate_request(&request).await? {
                                ApiKeyAuthOutcome::Valid(k) => {
                                    Ok(Json(serde_json::json!({ "ok": true, "id": k.id }))
                                        .into_response())
                                }
                                ApiKeyAuthOutcome::RateLimited { retry_after_secs, .. } => Ok((
                                    StatusCode::TOO_MANY_REQUESTS,
                                    Json(serde_json::json!({ "retry_after": retry_after_secs })),
                                )
                                    .into_response()),
                                ApiKeyAuthOutcome::Missing => Ok((
                                    StatusCode::UNAUTHORIZED,
                                    Json(serde_json::json!({ "outcome": "missing" })),
                                )
                                    .into_response()),
                                ApiKeyAuthOutcome::Invalid => Ok((
                                    StatusCode::UNAUTHORIZED,
                                    Json(serde_json::json!({ "outcome": "invalid" })),
                                )
                                    .into_response()),
                            };
                        res
                    },
                );
            });
        })
        .refresh_database()
}

fn create() -> Application {
    configure(false).create()
}

fn create_with_query() -> Application {
    configure(true).create()
}

#[test]
fn validates_prefix_against_multibyte_and_whitespace() {
    assert!(ApiKeysConfig::validate_prefix("ak_").is_ok());
    assert!(ApiKeysConfig::validate_prefix("").is_err());
    assert!(ApiKeysConfig::validate_prefix("bad prefix").is_err());
    assert!(ApiKeysConfig::validate_prefix("🚀_").is_err());
    assert!(ApiKeysConfig::validate_prefix(&"a".repeat(27)).is_err());
}

#[laravel::test(app = create)]
async fn issues_verifies_redacts_scopes_rate_limits_and_isolates_usage(
    app: Application,
) -> laravel::Result<()> {
    let keys = app.resolve::<ApiKeyService>().await;

    let mut req1 = IssueApiKey::new("42", "Primary key");
    req1.scopes = vec!["items:read".into()];
    req1.rate_limit_max = Some(2);
    req1.rate_limit_window_secs = Some(60);
    let key1 = keys.issue(req1).await?;

    let mut req2 = IssueApiKey::new("42", "Secondary key");
    req2.scopes = vec![];
    let key2 = keys.issue(req2).await?;

    // Preview is strictly prefix + 6 chars; Debug redacts secret; JSON hides key_hash on both structs.
    assert_eq!(key1.record.start.len(), "ak_".len() + 6);
    assert!(!format!("{key1:?}").contains(&key1.key));
    let json_record = serde_json::to_string(&key1.record)?;
    assert!(!json_record.contains("key_hash"));
    assert!(!json_record.contains(&key1.record.key_hash));
    let json_issued = serde_json::to_string(&key1)?;
    assert!(!json_issued.contains("key_hash"));
    assert!(!json_issued.contains(&key1.record.key_hash));

    // Scope helper fails closed on empty scopes.
    assert!(key1.record.can("items:read"));
    assert!(!key1.record.can("items:write"));
    assert!(!key2.record.can("items:read"));

    // Query parameter transport is OFF by default.
    app.get(format!("/api/probe?api_key={}", key1.key))
        .await
        .assert_unauthorized();

    // Case-insensitive Bearer and custom x-api-key succeed and enforce rate limit (max=2).
    app.get("/api/probe")
        .header("authorization", format!("bearer {}", key1.key))
        .await
        .assert_ok();
    app.get("/api/probe")
        .header("x-api-key", &key1.key)
        .await
        .assert_ok();
    // 3rd..6th requests within window are throttled with 429 and MUST NOT increment DB request_count!
    for _ in 0..4 {
        app.get("/api/probe")
            .header("x-api-key", &key1.key)
            .await
            .assert_status(429);
    }
    let stored_keys = keys.list_for_owner("42").await?;
    let stored_key1 = stored_keys
        .iter()
        .find(|k| k.id == key1.record.id)
        .expect("key1 persisted");
    assert_eq!(
        stored_key1.request_count, 2,
        "throttled requests must not trigger DB UPDATE amplification"
    );

    // Two keys for the same owner produce two distinct usage buckets (no misattribution).
    keys.record_usage_for_key(&key1.record, "rest", "items.list")
        .await?;
    keys.record_usage_for_key(&key1.record, "rest", "items.list")
        .await?;
    keys.record_usage_for_key(&key2.record, "rest", "items.list")
        .await?;

    let usage = keys.usage_for_owner("42").await?;
    assert_eq!(usage.len(), 2);
    let k1_bucket = usage.iter().find(|u| u.api_key_id == key1.record.id).unwrap();
    let k2_bucket = usage.iter().find(|u| u.api_key_id == key2.record.id).unwrap();
    assert_eq!(k1_bucket.requests, 2);
    assert_eq!(k2_bucket.requests, 1);

    // Cross-owner disable & revoke return NotFound.
    assert!(keys.set_enabled("999", key1.record.id, false).await.is_err());
    assert!(keys.revoke("999", key1.record.id).await.is_err());

    // Owner disable & revoke succeed.
    keys.set_enabled("42", key1.record.id, false).await?;
    assert!(keys.verify(&key1.key).await?.is_none());
    keys.revoke("42", key1.record.id).await?;
    assert!(keys.list_for_owner("42").await?.len() == 1);

    Ok(())
}

#[laravel::test(app = create_with_query)]
async fn supports_opt_in_query_param_and_prunes_expired(app: Application) -> laravel::Result<()> {
    let keys = app.resolve::<ApiKeyService>().await;

    let live = keys.issue(IssueApiKey::new("7", "Live")).await?;
    app.get(format!("/api/probe?api_key={}", live.key))
        .await
        .assert_ok();

    let mut expired_req = IssueApiKey::new("7", "Expired");
    expired_req.expires_at = Some(Timestamp::from_second(1_000_000).unwrap());
    let expired = keys.issue(expired_req).await?;
    assert!(keys.verify(&expired.key).await?.is_none());

    let pruned = keys.prune_expired().await?;
    assert_eq!(pruned, 1);
    Ok(())
}

#[laravel::test(app = create)]
async fn distinguishes_missing_from_malformed_credentials_and_returns_atomic_snapshot(
    app: Application,
) -> laravel::Result<()> {
    let keys = app.resolve::<ApiKeyService>().await;
    let issued = keys.issue(IssueApiKey::new("11", "Atomic")).await?;

    // Atomic verify returns the updated snapshot with incremented request_count and enabled=true.
    let verified = keys
        .verify(&issued.key)
        .await?
        .expect("valid key should verify");
    assert!(verified.enabled);
    assert_eq!(verified.request_count, 1);
    assert!(verified.last_request_at.is_some());

    // Absent credentials -> Missing.
    app.get("/api/probe")
        .await
        .assert_unauthorized()
        .assert_json_path("outcome", "missing");

    // Non-matching Bearer tokens (e.g. JWT / session tokens) return Missing when accepted_prefixes
    // is configured so dual-auth stacks don't treat them as failed API keys.
    app.get("/api/probe")
        .header("authorization", "Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig")
        .await
        .assert_unauthorized()
        .assert_json_path("outcome", "missing");

    app.get("/api/probe")
        .header("authorization", "Bearer wrong_prefix_secret")
        .await
        .assert_unauthorized()
        .assert_json_path("outcome", "missing");

    // Bearer tokens matching an accepted prefix that are malformed or unknown still return Invalid.
    app.get("/api/probe")
        .header("authorization", "Bearer ak_bad token with spaces")
        .await
        .assert_unauthorized()
        .assert_json_path("outcome", "invalid");

    app.get("/api/probe")
        .header("authorization", "Bearer ak_unknown_valid_format_key_123456")
        .await
        .assert_unauthorized()
        .assert_json_path("outcome", "invalid");

    // Dedicated API key custom header with invalid value still returns Invalid.
    app.get("/api/probe")
        .header("x-api-key", "not_a_key")
        .await
        .assert_unauthorized()
        .assert_json_path("outcome", "invalid");

    Ok(())
}

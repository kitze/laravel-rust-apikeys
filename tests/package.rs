use laravel::foundation::ApplicationBuilder;
use laravel::prelude::*;
use laravel::testing::prelude::*;
use laravel::time::Timestamp;
use laravel_rust_apikeys::{
    ApiKeyAuthOutcome, ApiKeyService, ApiKeysConfig, ApiKeysServiceProvider, IssueApiKey,
    UsageQuery,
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
fn validates_prefix_against_multibyte_whitespace_and_commas() {
    assert!(ApiKeysConfig::validate_prefix("ak_").is_ok());
    assert!(ApiKeysConfig::validate_prefix("").is_err());
    assert!(ApiKeysConfig::validate_prefix("bad prefix").is_err());
    assert!(ApiKeysConfig::validate_prefix("🚀_").is_err());
    assert!(ApiKeysConfig::validate_prefix("ak,legacy_").is_err());
    assert!(ApiKeysConfig::validate_prefix(",legacy_").is_err());
    assert!(ApiKeysConfig::validate_prefix(&"a".repeat(27)).is_err());
}

#[laravel::test(app = create)]
async fn valid_active_prefixes_round_trip_as_legacy_prefixes(
    app: Application,
) -> laravel::Result<()> {
    let base = app.resolve::<ApiKeyService>().await.config().clone();
    for prefix in ["ak_", "v2-prod.", "key:1+2/3_"] {
        assert!(ApiKeysConfig::validate_prefix(prefix).is_ok());
        let mut cfg = base.clone();
        cfg.prefix = "new_".into();
        cfg.accepted_prefixes_raw = format!(" {prefix} ");
        assert_eq!(cfg.accepted_prefixes(), vec!["new_", prefix]);
    }
    Ok(())
}

#[laravel::test(app = create)]
async fn issues_verifies_redacts_scopes_rate_limits_and_isolates_usage(
    app: Application,
) -> laravel::Result<()> {
    // Freeze clock at a deterministic mid-window, mid-day UTC instant (2026-06-15T12:00:10Z).
    app.travel_to("2026-06-15T12:00:10Z".parse::<Timestamp>().unwrap());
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

#[laravel::test(app = create)]
async fn rate_limit_resets_deterministically_at_window_boundary(
    app: Application,
) -> laravel::Result<()> {
    app.travel_to("2026-06-15T12:00:10Z".parse::<Timestamp>().unwrap());
    let keys = app.resolve::<ApiKeyService>().await;

    let mut req = IssueApiKey::new("50", "Windowed");
    req.rate_limit_max = Some(1);
    req.rate_limit_window_secs = Some(60);
    let issued = keys.issue(req).await?;

    app.get("/api/probe")
        .header("x-api-key", &issued.key)
        .await
        .assert_ok();
    app.get("/api/probe")
        .header("x-api-key", &issued.key)
        .await
        .assert_status(429);

    // Advance into the next fixed 60-second window; counter resets.
    app.travel_to("2026-06-15T12:01:00Z".parse::<Timestamp>().unwrap());
    app.get("/api/probe")
        .header("x-api-key", &issued.key)
        .await
        .assert_ok();

    Ok(())
}

#[laravel::test(app = create)]
async fn usage_rolls_over_at_utc_midnight_and_prunes_only_canonical_dates(
    app: Application,
) -> laravel::Result<()> {
    let keys = app.resolve::<ApiKeyService>().await;
    let issued = keys.issue(IssueApiKey::new("60", "Rollover")).await?;

    app.travel_to("2026-02-01T23:59:59Z".parse::<Timestamp>().unwrap());
    keys.record_usage_for_key(&issued.record, "rest", "op.a")
        .await?;

    app.travel_to("2026-02-02T00:00:00Z".parse::<Timestamp>().unwrap());
    keys.record_usage_for_key(&issued.record, "rest", "op.a")
        .await?;

    app.travel_to("2026-12-01T12:00:00Z".parse::<Timestamp>().unwrap());
    keys.record_usage_for_key(&issued.record, "rest", "op.a")
        .await?;

    let all = keys.usage_for_owner("60").await?;
    assert_eq!(all.len(), 3);
    assert_eq!(all[0].day, "2026-12-01");
    assert_eq!(all[1].day, "2026-02-02");
    assert_eq!(all[2].day, "2026-02-01");

    // Malformed / non-canonical / impossible dates must fail without deleting any rows.
    for bad in [
        "",
        "2026-2-01",
        "2026-02-1",
        "2026-02-30",
        "2026-02-29",
        " 2026-02-02 ",
        "not-a-date",
        "2026/02/02",
    ] {
        assert!(
            keys.prune_usage_before(bad).await.is_err(),
            "expected error for malformed cutoff {bad:?}"
        );
    }
    assert_eq!(keys.usage_for_owner("60").await?.len(), 3);

    // Valid cutoff deletes strictly older days and preserves records on the cutoff day itself.
    let deleted = keys.prune_usage_before("2026-02-02").await?;
    assert_eq!(deleted, 1);
    let remaining = keys.usage_for_owner("60").await?;
    assert_eq!(remaining.len(), 2);
    assert_eq!(remaining[0].day, "2026-12-01");
    assert_eq!(remaining[1].day, "2026-02-02");

    Ok(())
}

#[laravel::test(app = create)]
async fn last_request_at_never_moves_backwards_on_out_of_order_updates(
    app: Application,
) -> laravel::Result<()> {
    let t_older = "2026-06-15T12:00:00Z".parse::<Timestamp>().unwrap();
    let t_newer = "2026-06-15T12:00:05Z".parse::<Timestamp>().unwrap();

    app.travel_to(t_older);
    let keys = app.resolve::<ApiKeyService>().await;
    let issued = keys.issue(IssueApiKey::new("70", "Monotonic")).await?;

    // First write at newer timestamp.
    app.travel_to(t_newer);
    let first = keys.verify(&issued.key).await?.expect("valid key");
    assert_eq!(first.request_count, 1);
    assert_eq!(first.last_request_at, Some(t_newer));

    // Delayed out-of-order write at older timestamp.
    app.travel_to(t_older);
    let second = keys.verify(&issued.key).await?.expect("valid key");
    assert_eq!(second.request_count, 2);
    assert_eq!(second.last_request_at, Some(t_newer));

    Ok(())
}

#[laravel::test(app = create)]
async fn owner_id_normalization_and_explicit_key_id_validation_and_atomic_set_enabled(
    app: Application,
) -> laravel::Result<()> {
    app.travel_to("2026-06-15T12:00:00Z".parse::<Timestamp>().unwrap());
    let keys = app.resolve::<ApiKeyService>().await;

    // Issue with surrounding whitespace; all subsequent operations with whitespace must match.
    let issued = keys.issue(IssueApiKey::new("  88  ", "Trimmed")).await?;
    assert_eq!(issued.record.owner_id, "88");

    let listed = keys.list_for_owner(" 88 ").await?;
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id, issued.record.id);

    // Explicit None records owner-level bucket (0); positive ID keeps own bucket; 0 and -1 fail.
    keys.record_usage(" 88 ", None, "rest", "owner.op").await?;
    keys.record_usage(" 88 ", Some(issued.record.id), "rest", "key.op")
        .await?;
    assert!(keys.record_usage("88", Some(0), "rest", "owner.op").await.is_err());
    assert!(keys.record_usage("88", Some(-1), "rest", "owner.op").await.is_err());

    let usage = keys.usage_for_owner(" 88 ").await?;
    assert_eq!(usage.len(), 2);
    let owner_bucket = usage.iter().find(|u| u.api_key_id == 0).unwrap();
    let key_bucket = usage.iter().find(|u| u.api_key_id == issued.record.id).unwrap();
    assert_eq!(owner_bucket.requests, 1);
    assert_eq!(key_bucket.requests, 1);

    // Concurrent set_enabled calls each return a snapshot reflecting their own requested state.
    let (res_a, res_b) = tokio::join!(
        keys.set_enabled(" 88 ", issued.record.id, false),
        keys.set_enabled(" 88 ", issued.record.id, true),
    );
    assert!(!res_a?.enabled);
    assert!(res_b?.enabled);

    // Revoke with surrounding whitespace succeeds.
    keys.revoke(" 88 ", issued.record.id).await?;
    assert!(keys.list_for_owner("88").await?.is_empty());

    Ok(())
}

#[laravel::test(app = create)]
async fn paginates_usage_deterministically_across_multiple_days(
    app: Application,
) -> laravel::Result<()> {
    let keys = app.resolve::<ApiKeyService>().await;
    let k1 = keys.issue(IssueApiKey::new("99", "K1")).await?;
    let k2 = keys.issue(IssueApiKey::new("99", "K2")).await?;

    app.travel_to("2026-05-01T10:00:00Z".parse::<Timestamp>().unwrap());
    keys.record_usage_for_key(&k1.record, "rest", "op.1").await?;
    keys.record_usage_for_key(&k2.record, "rest", "op.2").await?;

    app.travel_to("2026-05-02T10:00:00Z".parse::<Timestamp>().unwrap());
    keys.record_usage_for_key(&k1.record, "rest", "op.3").await?;
    keys.record_usage_for_key(&k2.record, "rest", "op.4").await?;

    app.travel_to("2026-05-03T10:00:00Z".parse::<Timestamp>().unwrap());
    keys.record_usage_for_key(&k1.record, "rest", "op.5").await?;

    // Validation checks on UsageQuery.
    assert!(
        keys.usage_for_owner_page("99", UsageQuery::new().limit(0))
            .await
            .is_err()
    );
    assert!(
        keys.usage_for_owner_page("99", UsageQuery::new().from_day("2026-5-01"))
            .await
            .is_err()
    );
    assert!(
        keys.usage_for_owner_page(
            "99",
            UsageQuery::new()
                .from_day("2026-05-03")
                .to_day("2026-05-01")
        )
        .await
        .is_err()
    );

    // Paginate with page size 2 across all 5 rows without duplicates or skips.
    let mut collected = Vec::new();
    let mut cursor = None;
    loop {
        let mut q = UsageQuery::new().limit(2);
        if let Some(c) = cursor.take() {
            q = q.cursor(c);
        }
        let page = keys.usage_for_owner_page(" 99 ", q).await?;
        assert!(page.items.len() <= 2);
        collected.extend(page.items);
        if !page.has_more {
            assert!(page.next_cursor.is_none());
            break;
        }
        cursor = page.next_cursor;
        assert!(cursor.is_some());
    }

    let expected = keys.usage_for_owner("99").await?;
    assert_eq!(collected.len(), 5);
    let collected_ids: Vec<i64> = collected.iter().map(|r| r.id).collect();
    let expected_ids: Vec<i64> = expected.iter().map(|r| r.id).collect();
    assert_eq!(collected_ids, expected_ids);

    // Date-range filtering returns only matching days.
    let filtered = keys
        .usage_for_owner_page(
            "99",
            UsageQuery::new()
                .from_day("2026-05-02")
                .to_day("2026-05-02"),
        )
        .await?;
    assert_eq!(filtered.items.len(), 2);
    assert!(filtered.items.iter().all(|r| r.day == "2026-05-02"));
    assert!(!filtered.has_more);

    Ok(())
}

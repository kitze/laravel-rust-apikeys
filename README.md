# laravel-rust-apikeys

Hashed API keys, atomic single-query verification, cache-backed rate limiting, scope checks, and per-key UTC daily usage metering for **Laravel for Rust** (`laravel-rust >= 0.1.6`).

## Features

- SHA-256 hashed keys stored in PostgreSQL or SQLite via embedded migrations (`api_keys`, `api_key_usage_daily`).
- Plaintext key returned once in `IssuedApiKey` (with redacted `Debug`); `ApiKey.key_hash` is `#[serde(skip)]`.
- Atomic `UPDATE` verification increments `request_count` and `last_request_at` in SQL without read-modify-write races.
- Real fixed-window rate limiting via `laravel::cache::increment_or_add` (`ApiKeyAuthOutcome::{Missing, Invalid, RateLimited, Valid}`).
- Fail-closed scope helpers (`ApiKey::can`, `ApiKey::can_all`).
- Per-key UTC daily usage buckets keyed on `(owner_id, api_key_id, day, transport, operation)` plus `prune_expired()` and `prune_usage_before(day)`.
- Query parameter credentials disabled by default (`API_KEYS_ALLOW_QUERY_PARAM=false`).
- `#![forbid(unsafe_code)]`.

## Install

```toml
[dependencies]
laravel-rust-apikeys = { git = "https://github.com/kitze/laravel-rust-apikeys" }
```

Register `ApiKeysServiceProvider` in `src/app.rs`:

```rust
Application::configure()
    .with_providers(|providers| {
        providers.add(laravel_rust_apikeys::ApiKeysServiceProvider);
    })
```

## Configuration

| Variable | Default | Notes |
| --- | --- | --- |
| `API_KEYS_PREFIX` | `ak_` | Printable ASCII prefix (1..=26 bytes, no whitespace). |
| `API_KEYS_ACCEPTED_PREFIXES` | `""` | Optional comma-separated legacy prefixes accepted during rotation. |
| `API_KEYS_HEADER` | `x-api-key` | Custom header checked alongside `Authorization: Bearer`. |
| `API_KEYS_ALLOW_QUERY_PARAM` | `false` | Keep `false` in production unless URL-redacted at ingress. |
| `API_KEYS_QUERY_PARAM` | `api_key` | Query parameter name when explicitly enabled. |
| `API_KEYS_DEFAULT_RATE_LIMIT_MAX` | `120` | Default max requests per window (`0` disables default throttling). |
| `API_KEYS_DEFAULT_RATE_LIMIT_WINDOW_SECS` | `60` | Default rate-limit window in seconds. |

## License

MIT — see [LICENSE](LICENSE).

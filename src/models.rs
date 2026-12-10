use laravel::db::Json;
use laravel::model::model;
use laravel::time::Timestamp;

#[model(table = "api_keys")]
pub struct ApiKey {
    pub id: i64,
    pub owner_id: String,
    pub name: String,
    pub prefix: String,
    pub start: String,
    #[serde(skip_serializing)]
    pub key_hash: String,
    #[default]
    pub enabled: bool,
    pub rate_limit_max: Option<i32>,
    pub rate_limit_window_secs: Option<i32>,
    #[default]
    pub request_count: i64,
    pub last_request_at: Option<Timestamp>,
    pub expires_at: Option<Timestamp>,
    #[default]
    pub scopes: Json<Vec<String>>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

impl ApiKey {
    /// Returns `true` if this key explicitly holds `scope` (or wildcard `*`).
    /// Empty scopes fail closed (`false`).
    pub fn can(&self, scope: &str) -> bool {
        if scope.trim().is_empty() {
            return false;
        }
        self.scopes
            .0
            .iter()
            .any(|granted| granted == "*" || granted == scope)
    }

    /// Returns `true` if this key satisfies every required scope.
    pub fn can_all(&self, required: &[&str]) -> bool {
        required.iter().all(|scope| self.can(scope))
    }
}

#[model(table = "api_key_usage_daily")]
pub struct ApiKeyUsageDaily {
    pub id: i64,
    pub owner_id: String,
    /// `0` represents owner-level usage recorded without a specific key ID.
    #[default]
    pub api_key_id: i64,
    /// UTC date formatted as `YYYY-MM-DD`.
    pub day: String,
    pub transport: String,
    pub operation: String,
    #[default]
    pub requests: i64,
}

use laravel::config::Section;

pub const MAX_PREFIX_BYTES: usize = 26;

#[derive(Debug, Clone, Section)]
#[non_exhaustive]
pub struct ApiKeysConfig {
    /// Active prefix prepended to newly issued keys (ASCII, 1..=26 chars, no whitespace).
    #[env("API_KEYS_PREFIX", default = "ak_")]
    pub prefix: String,

    /// Optional comma-separated list of legacy prefixes still accepted during prefix rotation.
    #[env("API_KEYS_ACCEPTED_PREFIXES", default = "")]
    pub accepted_prefixes_raw: String,

    /// Custom header checked in addition to `Authorization: Bearer`.
    #[env("API_KEYS_HEADER", default = "x-api-key")]
    pub header: String,

    /// Disabled by default because query credentials leak into proxy/access logs and history.
    #[env("API_KEYS_ALLOW_QUERY_PARAM", default = false)]
    pub allow_query_param: bool,

    /// Query parameter name used when `allow_query_param` is explicitly enabled.
    #[env("API_KEYS_QUERY_PARAM", default = "api_key")]
    pub query_param: String,

    /// Default per-key rate limit max requests per window (`0` disables default throttling).
    #[env("API_KEYS_DEFAULT_RATE_LIMIT_MAX", default = 120)]
    pub default_rate_limit_max: u32,

    /// Default rate limit window in seconds.
    #[env("API_KEYS_DEFAULT_RATE_LIMIT_WINDOW_SECS", default = 60)]
    pub default_rate_limit_window_secs: u64,
}

impl ApiKeysConfig {
    pub fn validate_prefix(prefix: &str) -> Result<(), String> {
        if prefix.is_empty() || prefix.len() > MAX_PREFIX_BYTES {
            return Err(format!(
                "API key prefix must be 1..={MAX_PREFIX_BYTES} ASCII bytes"
            ));
        }
        if !prefix.is_ascii()
            || prefix
                .bytes()
                .any(|b| b.is_ascii_whitespace() || b.is_ascii_control() || b == b',')
        {
            return Err(
                "API key prefix must be printable non-whitespace ASCII without commas".into(),
            );
        }
        Ok(())
    }

    pub fn accepted_prefixes(&self) -> Vec<String> {
        let mut prefixes = Vec::new();
        if !self.prefix.is_empty() {
            prefixes.push(self.prefix.clone());
        }
        for item in self
            .accepted_prefixes_raw
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty() && Self::validate_prefix(s).is_ok())
        {
            if !prefixes.iter().any(|p| p == item) {
                prefixes.push(item.to_owned());
            }
        }
        prefixes
    }
}

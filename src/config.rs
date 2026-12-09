use base64::{Engine, engine::general_purpose::STANDARD};
use serde::Deserialize;
use std::{
    net::{IpAddr, SocketAddr},
    sync::LazyLock,
};
use url::Url;

#[derive(Clone, Debug)]
pub struct Config {
    pub public_origin: Url,
    pub webauthn_rp_id: String,
    pub allow_multiple_passkeys_per_authenticator: bool,
    pub database_url: String,
    pub bind_address: SocketAddr,
    pub master_key: Option<[u8; 32]>,
    pub bootstrap_token: Option<String>,
    pub trusted_proxy_addresses: Vec<IpAddr>,
    pub required_user_claims: Vec<String>,
    pub oidc_consent_lifetime_seconds: Option<i64>,
    pub revoke_consents_on_identity_change: bool,
    pub revoke_sessions_on_identity_change: bool,
}

impl Config {
    pub fn from_env() -> Result<Self, ConfigError> {
        let public_origin =
            std::env::var("PUBLIC_ORIGIN").map_err(|_| ConfigError::Missing("PUBLIC_ORIGIN"))?;
        let database_url = std::env::var("DATABASE_URL")
            .unwrap_or_else(|_| "sqlite://./hanko.sqlite?mode=rwc".to_owned());
        let bind_address =
            std::env::var("BIND_ADDRESS").unwrap_or_else(|_| "127.0.0.1:3000".to_owned());

        let mut config = Self::new(&public_origin, database_url, bind_address)?;
        if let Some(rp_id) = std::env::var("WEBAUTHN_RP_ID")
            .ok()
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
        {
            config.webauthn_rp_id = rp_id;
        }
        config.allow_multiple_passkeys_per_authenticator = parse_bool_setting(
            "WEBAUTHN_ALLOW_MULTIPLE_PASSKEYS_PER_AUTHENTICATOR",
            &std::env::var("WEBAUTHN_ALLOW_MULTIPLE_PASSKEYS_PER_AUTHENTICATOR")
                .unwrap_or_else(|_| "true".to_owned()),
        )?;
        let encoded_key = std::env::var("IDENTITY_MASTER_KEY")
            .map_err(|_| ConfigError::Missing("IDENTITY_MASTER_KEY"))?;
        config.master_key = Some(parse_master_key(&encoded_key)?);
        config.bootstrap_token = std::env::var("BOOTSTRAP_TOKEN")
            .ok()
            .filter(|value| !value.is_empty());
        config.trusted_proxy_addresses = std::env::var("TRUSTED_PROXY_ADDRESSES")
            .ok()
            .filter(|value| !value.trim().is_empty())
            .map(|value| {
                value
                    .split(',')
                    .map(str::trim)
                    .map(|address| {
                        address
                            .parse::<IpAddr>()
                            .map_err(|_| ConfigError::InvalidTrustedProxyAddresses)
                    })
                    .collect::<Result<Vec<_>, _>>()
            })
            .transpose()?
            .unwrap_or_default();
        config.required_user_claims =
            parse_required_user_claims(&std::env::var("REQUIRED_USER_CLAIMS").unwrap_or_default())?;
        config.oidc_consent_lifetime_seconds = parse_consent_lifetime(
            &std::env::var("OIDC_CONSENT_LIFETIME_SECONDS").unwrap_or_default(),
        )?;
        config.revoke_consents_on_identity_change = parse_bool_setting(
            "OIDC_REVOKE_CONSENTS_ON_IDENTITY_CHANGE",
            &std::env::var("OIDC_REVOKE_CONSENTS_ON_IDENTITY_CHANGE").unwrap_or_default(),
        )?;
        config.revoke_sessions_on_identity_change = parse_bool_setting(
            "OIDC_REVOKE_SESSIONS_ON_IDENTITY_CHANGE",
            &std::env::var("OIDC_REVOKE_SESSIONS_ON_IDENTITY_CHANGE").unwrap_or_default(),
        )?;
        Ok(config)
    }

    pub fn new(
        public_origin: &str,
        database_url: String,
        bind_address: String,
    ) -> Result<Self, ConfigError> {
        let mut public_origin =
            Url::parse(public_origin).map_err(|_| ConfigError::InvalidOrigin)?;
        let local_http = matches!(
            public_origin.host_str(),
            Some("localhost" | "127.0.0.1" | "::1")
        );
        let path = public_origin.path();
        let valid_base_path = path == "/"
            || path.is_empty()
            || (!path.ends_with('/')
                && !path.contains("//")
                && path
                    .split('/')
                    .skip(1)
                    .all(|segment| !segment.is_empty() && segment != "." && segment != ".."));
        if !matches!(public_origin.scheme(), "http" | "https")
            || (public_origin.scheme() != "https" && !local_http)
            || public_origin.host_str().is_none()
            || !public_origin.username().is_empty()
            || public_origin.password().is_some()
            || public_origin.query().is_some()
            || public_origin.fragment().is_some()
            || !valid_base_path
        {
            return Err(ConfigError::InvalidOrigin);
        }

        if public_origin.path() == "/" {
            public_origin.set_path("");
        }
        let webauthn_rp_id = public_origin
            .host_str()
            .ok_or(ConfigError::InvalidOrigin)?
            .to_owned();
        Ok(Self {
            public_origin,
            webauthn_rp_id,
            allow_multiple_passkeys_per_authenticator: true,
            database_url,
            bind_address: bind_address
                .parse()
                .map_err(|_| ConfigError::InvalidBindAddress)?,
            master_key: None,
            bootstrap_token: None,
            trusted_proxy_addresses: Vec::new(),
            required_user_claims: Vec::new(),
            oidc_consent_lifetime_seconds: None,
            revoke_consents_on_identity_change: false,
            revoke_sessions_on_identity_change: false,
        })
    }

    pub fn issuer(&self) -> String {
        self.public_origin.as_str().trim_end_matches('/').to_owned()
    }

    pub fn base_path(&self) -> &str {
        if self.public_origin.path() == "/" {
            ""
        } else {
            self.public_origin.path()
        }
    }

    pub fn webauthn_origin(&self) -> Url {
        let mut origin = self.public_origin.clone();
        origin.set_path("/");
        origin
    }
}

#[derive(Deserialize)]
struct UserClaimDefinitions {
    supported_user_claims: Vec<String>,
    address_user_claims: Vec<String>,
}

static USER_CLAIM_DEFINITIONS: LazyLock<UserClaimDefinitions> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../shared/user_claims.json"))
        .expect("shared user claim definitions must be valid")
});

pub(crate) fn is_supported_user_claim(claim: &str) -> bool {
    USER_CLAIM_DEFINITIONS
        .supported_user_claims
        .iter()
        .any(|supported| supported == claim)
}

pub(crate) fn is_address_user_claim(claim: &str) -> bool {
    USER_CLAIM_DEFINITIONS
        .address_user_claims
        .iter()
        .any(|address_claim| address_claim == claim)
}

fn parse_required_user_claims(value: &str) -> Result<Vec<String>, ConfigError> {
    let mut claims = Vec::new();
    for claim in value
        .split(',')
        .map(str::trim)
        .filter(|claim| !claim.is_empty())
    {
        if !is_supported_user_claim(claim)
            || claims
                .iter()
                .any(|existing: &String| existing.as_str() == claim)
        {
            return Err(ConfigError::InvalidRequiredUserClaims);
        }
        claims.push(claim.to_owned());
    }
    Ok(claims)
}

fn parse_consent_lifetime(value: &str) -> Result<Option<i64>, ConfigError> {
    let value = value.trim();
    if value.is_empty() || value == "0" {
        return Ok(None);
    }
    let seconds = value
        .parse::<i64>()
        .map_err(|_| ConfigError::InvalidConsentLifetime)?;
    if seconds < 0 {
        return Err(ConfigError::InvalidConsentLifetime);
    }
    Ok(Some(seconds))
}

fn parse_bool_setting(name: &'static str, value: &str) -> Result<bool, ConfigError> {
    match value.trim().to_ascii_lowercase().as_str() {
        "" | "false" | "0" | "no" | "off" => Ok(false),
        "true" | "1" | "yes" | "on" => Ok(true),
        _ => Err(ConfigError::InvalidBooleanSetting(name)),
    }
}

fn parse_master_key(value: &str) -> Result<[u8; 32], ConfigError> {
    let key = STANDARD
        .decode(value)
        .map_err(|_| ConfigError::InvalidMasterKey)?;
    key.try_into().map_err(|_| ConfigError::InvalidMasterKey)
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ConfigError {
    #[error("missing required environment variable {0}")]
    Missing(&'static str),
    #[error(
        "PUBLIC_ORIGIN must use HTTPS (except on localhost) and may have only a clean path prefix"
    )]
    InvalidOrigin,
    #[error("BIND_ADDRESS must be an IP address with a port, for example 127.0.0.1:3000")]
    InvalidBindAddress,
    #[error("IDENTITY_MASTER_KEY must be base64 encoding of exactly 32 random bytes")]
    InvalidMasterKey,
    #[error("TRUSTED_PROXY_ADDRESSES must be a comma-separated list of IP addresses")]
    InvalidTrustedProxyAddresses,
    #[error("REQUIRED_USER_CLAIMS must contain unique supported OIDC user field names")]
    InvalidRequiredUserClaims,
    #[error("OIDC_CONSENT_LIFETIME_SECONDS must be 0 or a positive integer")]
    InvalidConsentLifetime,
    #[error("{0} must be a boolean value")]
    InvalidBooleanSetting(&'static str),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_a_bind_address_without_a_port_during_configuration() {
        let config = Config::new(
            "http://localhost",
            "sqlite::memory:".into(),
            "127.0.0.1".into(),
        );
        assert!(config.is_err_and(|error| error.to_string().contains("BIND_ADDRESS")));
    }

    #[test]
    fn accepts_https_origin_and_normalizes_trailing_slash() {
        let config = Config::new(
            "https://id.example/",
            "sqlite::memory:".into(),
            "127.0.0.1:0".into(),
        )
        .unwrap();
        assert_eq!(config.issuer(), "https://id.example");
    }

    #[test]
    fn allows_http_only_for_local_development() {
        assert!(
            Config::new(
                "http://localhost:3000",
                "sqlite::memory:".into(),
                "127.0.0.1:0".into()
            )
            .is_ok()
        );
        assert_eq!(
            Config::new(
                "http://id.example",
                "sqlite::memory:".into(),
                "127.0.0.1:0".into()
            )
            .unwrap_err(),
            ConfigError::InvalidOrigin
        );
    }

    #[test]
    fn allows_a_clean_path_prefix_and_uses_it_as_the_issuer() {
        let config = Config::new(
            "https://id.example/hanko",
            "sqlite::memory:".into(),
            "127.0.0.1:0".into(),
        )
        .unwrap();
        assert_eq!(config.issuer(), "https://id.example/hanko");
        assert_eq!(config.base_path(), "/hanko");
        assert_eq!(config.webauthn_origin().as_str(), "https://id.example/");
    }

    #[test]
    fn rejects_invalid_base_paths_and_origin_extras() {
        for origin in [
            "https://id.example/app/",
            "https://id.example//app",
            "https://id.example?x=1",
            "https://user@id.example",
        ] {
            assert_eq!(
                Config::new(origin, "sqlite::memory:".into(), "127.0.0.1:0".into()).unwrap_err(),
                ConfigError::InvalidOrigin
            );
        }
    }

    #[test]
    fn master_key_must_decode_to_exactly_32_bytes() {
        use base64::Engine;
        let key = STANDARD.encode([9_u8; 32]);
        assert_eq!(parse_master_key(&key).unwrap(), [9_u8; 32]);
        assert_eq!(
            parse_master_key(&STANDARD.encode([9_u8; 31])),
            Err(ConfigError::InvalidMasterKey)
        );
    }
}

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::Row;
use url::Url;
use uuid::Uuid;
use webauthn_rs::prelude::{
    AuthenticationResult, Credential, DiscoverableAuthentication, Passkey, PasskeyAuthentication,
    PasskeyRegistration, PublicKeyCredential, RegisterPublicKeyCredential, Webauthn,
    WebauthnBuilder,
};

use crate::{
    db::Database,
    security::{digest, random_secret, unix_now},
};

const CEREMONY_SECONDS: i64 = 5 * 60;
const APPROVAL_SECONDS: i64 = 5 * 60;
const MAX_ACTIVE_REGISTRATION_CEREMONIES: i64 = 500;
const MAX_ACTIVE_REGISTRATIONS_PER_USER: i64 = 5;
const MAX_ACTIVE_REGISTRATIONS_PER_SESSION: i64 = 2;
const MAX_ACTIVE_AUTHENTICATION_CEREMONIES: i64 = 5000;
const MAX_ACTIVE_ACCOUNT_AUTH_CEREMONIES_PER_SESSION: i64 = 5;

fn credential_options(value: Value) -> Result<Value, WebauthnError> {
    value
        .get("publicKey")
        .cloned()
        .ok_or(WebauthnError::Protocol)
}

fn has_user_assigned_account_identifier(username: &str, email: Option<&str>) -> bool {
    email.is_some_and(|email| !email.trim().is_empty()) || !is_generated_username(username)
}

fn is_generated_username(username: &str) -> bool {
    let Some(suffix) = username.strip_prefix("user-") else {
        return false;
    };
    suffix.len() == 32
        && suffix
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

#[derive(Clone)]
pub struct WebauthnService {
    webauthn: Webauthn,
    database: Database,
    allow_multiple_passkeys_per_authenticator: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", content = "state")]
enum CeremonyState {
    Registration {
        state: PasskeyRegistration,
        approval_hash: Option<Vec<u8>>,
        bootstrap_session: bool,
        #[serde(default)]
        allow_non_discoverable: bool,
    },
    Authentication(DiscoverableAuthentication),
    AccountAuthentication(PasskeyAuthentication),
    CredentialChange {
        state: PasskeyAuthentication,
        action: String,
        target_passkey_id: Option<String>,
    },
}

#[derive(Debug, thiserror::Error)]
pub enum WebauthnError {
    #[error(transparent)]
    Sqlx(#[from] sqlx::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error("invalid WebAuthn ceremony")]
    Ceremony,
    #[error("unknown or disabled user")]
    User,
    #[error("passkey authentication failed")]
    Authentication,
    #[error("non-discoverable passkey requires an assigned username or email")]
    AccountIdentifierRequired { cred_props_present: bool },
    #[error("WebAuthn protocol validation failed")]
    Protocol,
    #[error("invalid WebAuthn configuration")]
    Configuration,
    #[error("too many active WebAuthn ceremonies")]
    Capacity,
}

struct StoredPasskey {
    id: String,
    original_json: String,
    passkey: Passkey,
}

impl StoredPasskey {
    fn apply_authentication(&mut self, result: &AuthenticationResult) -> Result<(), WebauthnError> {
        let stored: Credential = self.passkey.clone().into();
        if !result.user_verified() || (result.counter() > 0 && result.counter() <= stored.counter) {
            return Err(WebauthnError::Authentication);
        }
        self.passkey
            .update_credential(result)
            .ok_or(WebauthnError::Authentication)?;
        Ok(())
    }

    async fn save(
        self,
        connection: &mut sqlx::SqliteConnection,
        user_id: &str,
        now: i64,
    ) -> Result<(), WebauthnError> {
        // Only replace the credential we verified. A concurrent change to its
        // counter or a revocation must cancel this authentication.
        let updated = sqlx::query(
            "UPDATE passkeys SET passkey_json = ?, last_used_at = ?
             WHERE id = ? AND user_id = ? AND passkey_json = ?
               AND EXISTS (SELECT 1 FROM users WHERE id = passkeys.user_id AND disabled_at IS NULL)",
        )
        .bind(serde_json::to_string(&self.passkey)?)
        .bind(now)
        .bind(self.id)
        .bind(user_id)
        .bind(self.original_json)
        .execute(connection)
        .await?;
        if updated.rows_affected() != 1 {
            return Err(WebauthnError::Authentication);
        }
        Ok(())
    }
}

impl WebauthnService {
    pub fn new(
        rp_id: &str,
        origin: &Url,
        database: Database,
        allow_multiple_passkeys_per_authenticator: bool,
    ) -> Result<Self, WebauthnError> {
        let webauthn = WebauthnBuilder::new(rp_id, origin)
            .map_err(|_| WebauthnError::Configuration)?
            .rp_name("Hanko")
            .build()
            .map_err(|_| WebauthnError::Configuration)?;
        Ok(Self {
            webauthn,
            database,
            allow_multiple_passkeys_per_authenticator,
        })
    }

    pub async fn start_registration(
        &self,
        user_id: &str,
        username: &str,
        display_name: &str,
        session_hash: &[u8],
        approval_token: Option<&str>,
    ) -> Result<(String, Value), WebauthnError> {
        let passkeys = self.load_passkeys(user_id).await?;
        let user = sqlx::query("SELECT email FROM users WHERE id = ? AND disabled_at IS NULL")
            .bind(user_id)
            .fetch_optional(&self.database.pool)
            .await?
            .ok_or(WebauthnError::User)?;
        let email: Option<String> = user.try_get("email")?;
        let allow_non_discoverable =
            has_user_assigned_account_identifier(username, email.as_deref());
        let now = unix_now();
        let session_setup_only: Option<bool> = sqlx::query_scalar(
            "SELECT setup_only FROM sessions WHERE session_hash = ? AND user_id = ? AND expires_at > ? AND EXISTS (SELECT 1 FROM users WHERE id = ? AND disabled_at IS NULL)",
        )
        .bind(session_hash)
        .bind(user_id)
        .bind(now)
        .bind(user_id)
        .fetch_optional(&self.database.pool)
        .await?;
        let session_setup_only = session_setup_only.ok_or(WebauthnError::User)?;
        let (approval_hash, bootstrap_session) = if session_setup_only {
            if !passkeys.is_empty() || approval_token.is_some() {
                return Err(WebauthnError::Ceremony);
            }
            (None, true)
        } else {
            if passkeys.is_empty() {
                return Err(WebauthnError::Ceremony);
            }
            let approval_token = approval_token.ok_or(WebauthnError::Authentication)?;
            let approval_hash = digest(approval_token);
            let valid: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM credential_change_approvals WHERE approval_hash = ? AND user_id = ? AND session_hash = ? AND action = 'add' AND target_passkey_id IS NULL AND consumed_at IS NULL AND expires_at > ?)",
            )
            .bind(&approval_hash)
            .bind(user_id)
            .bind(session_hash)
            .bind(now)
            .fetch_one(&self.database.pool)
            .await?;
            if !valid {
                return Err(WebauthnError::Authentication);
            }
            (Some(approval_hash), false)
        };
        let excluded = if self.allow_multiple_passkeys_per_authenticator {
            None
        } else {
            Some(
                passkeys
                    .iter()
                    .map(|passkey| passkey.cred_id().clone())
                    .collect(),
            )
        };
        let user_uuid = Uuid::parse_str(user_id).map_err(|_| WebauthnError::User)?;
        let (options, state) = self
            .webauthn
            .start_passkey_registration(user_uuid, username, display_name, excluded)
            .map_err(|_| WebauthnError::Protocol)?;
        let state = CeremonyState::Registration {
            state,
            approval_hash,
            bootstrap_session,
            allow_non_discoverable,
        };
        let mut options = credential_options(serde_json::to_value(options)?)?;
        // Prefer discoverable credentials. When the user has a sign-in identifier,
        // allow providers to create a non-discoverable credential as a fallback.
        let selection = options
            .get_mut("authenticatorSelection")
            .and_then(Value::as_object_mut)
            .ok_or(WebauthnError::Protocol)?;
        selection.insert(
            "residentKey".to_owned(),
            Value::String(if allow_non_discoverable {
                "preferred".to_owned()
            } else {
                "required".to_owned()
            }),
        );
        selection.insert(
            "requireResidentKey".to_owned(),
            Value::Bool(!allow_non_discoverable),
        );
        let ceremony_id = self
            .store_ceremony("registration", Some(user_id), Some(session_hash), &state)
            .await?;
        Ok((ceremony_id, options))
    }

    pub async fn registration_retry_after_seconds(
        &self,
        user_id: &str,
        session_hash: &[u8],
    ) -> Result<u64, WebauthnError> {
        let now = unix_now();
        let retry_at: Option<i64> = sqlx::query_scalar(
            "SELECT MAX(next_free_at) FROM (
                SELECT CASE WHEN COUNT(*) >= ? THEN MIN(expires_at) END AS next_free_at
                FROM webauthn_ceremonies
                WHERE kind = 'registration' AND consumed_at IS NULL AND expires_at > ?
                UNION ALL
                SELECT CASE WHEN COUNT(*) >= ? THEN MIN(expires_at) END AS next_free_at
                FROM webauthn_ceremonies
                WHERE kind = 'registration' AND user_id = ? AND consumed_at IS NULL AND expires_at > ?
                UNION ALL
                SELECT CASE WHEN COUNT(*) >= ? THEN MIN(expires_at) END AS next_free_at
                FROM webauthn_ceremonies
                WHERE kind = 'registration' AND user_id = ? AND browser_hash = ? AND consumed_at IS NULL AND expires_at > ?
            )",
        )
        .bind(MAX_ACTIVE_REGISTRATION_CEREMONIES)
        .bind(now)
        .bind(MAX_ACTIVE_REGISTRATIONS_PER_USER)
        .bind(user_id)
        .bind(now)
        .bind(MAX_ACTIVE_REGISTRATIONS_PER_SESSION)
        .bind(user_id)
        .bind(session_hash)
        .bind(now)
        .fetch_one(&self.database.pool)
        .await?;
        Ok(retry_at
            .unwrap_or(now + CEREMONY_SECONDS)
            .saturating_sub(now)
            .max(1) as u64)
    }

    pub async fn finish_registration(
        &self,
        ceremony_id: &str,
        user_id: &str,
        session_hash: &[u8],
        credential: RegisterPublicKeyCredential,
        label: &str,
    ) -> Result<Option<bool>, WebauthnError> {
        let state = self
            .consume_ceremony(ceremony_id, "registration", Some(user_id), session_hash)
            .await?;
        let CeremonyState::Registration {
            state,
            approval_hash,
            bootstrap_session,
            allow_non_discoverable,
        } = state
        else {
            return Err(WebauthnError::Ceremony);
        };
        let passkey = self
            .webauthn
            .finish_passkey_registration(&credential, &state)
            .map_err(|_| WebauthnError::Protocol)?;
        // credProps is optional. Missing rk means unknown; only an explicit false
        // needs the account-identifier fallback path.
        let cred_props_present = credential.extensions.cred_props.is_some();
        let cred_props_rk = credential
            .extensions
            .cred_props
            .as_ref()
            .and_then(|props| props.rk);
        let now = unix_now();
        let mut transaction = self.database.pool.begin().await?;
        if cred_props_rk == Some(false) {
            let user = sqlx::query(
                "SELECT username, email FROM users WHERE id = ? AND disabled_at IS NULL",
            )
            .bind(user_id)
            .fetch_optional(&mut *transaction)
            .await?
            .ok_or(WebauthnError::User)?;
            let username: String = user.try_get("username")?;
            let email: Option<String> = user.try_get("email")?;
            if !allow_non_discoverable
                || !has_user_assigned_account_identifier(&username, email.as_deref())
            {
                return Err(WebauthnError::AccountIdentifierRequired { cred_props_present });
            }
        }
        let mut invitation_link_id: Option<String> = None;
        if let Some(approval_hash) = approval_hash {
            let consumed = sqlx::query("UPDATE credential_change_approvals SET consumed_at = ? WHERE approval_hash = ? AND user_id = ? AND session_hash = ? AND action = 'add' AND target_passkey_id IS NULL AND consumed_at IS NULL AND expires_at > ? AND EXISTS (SELECT 1 FROM sessions WHERE session_hash = ? AND user_id = ? AND setup_only = 0 AND expires_at > ?) AND EXISTS (SELECT 1 FROM users WHERE id = ? AND disabled_at IS NULL) RETURNING approval_hash")
                .bind(now)
                .bind(approval_hash)
                .bind(user_id)
                .bind(session_hash)
                .bind(now)
                .bind(session_hash)
                .bind(user_id)
                .bind(now)
                .bind(user_id)
                .fetch_optional(&mut *transaction)
                .await?;
            if consumed.is_none() {
                return Err(WebauthnError::Authentication);
            }
        } else {
            let bootstrap_still_valid: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM sessions WHERE session_hash = ? AND user_id = ? AND setup_only = 1 AND expires_at > ?) AND NOT EXISTS(SELECT 1 FROM passkeys WHERE user_id = ?) AND EXISTS(SELECT 1 FROM users u WHERE u.id = ? AND u.disabled_at IS NULL AND (u.invitation_link_id IS NULL OR (u.invitation_reserved_until > ? AND EXISTS (SELECT 1 FROM invitation_links i WHERE i.id = u.invitation_link_id AND i.revoked_at IS NULL AND i.expires_at > ?))))")
                .bind(session_hash)
                .bind(user_id)
                .bind(now)
                .bind(user_id)
                .bind(user_id)
                .bind(now)
                .bind(now)
                .fetch_one(&mut *transaction)
                .await?;
            if !bootstrap_session || !bootstrap_still_valid {
                return Err(WebauthnError::Ceremony);
            }
            let user = sqlx::query("SELECT invitation_link_id FROM users u WHERE u.id = ? AND u.disabled_at IS NULL AND (u.invitation_link_id IS NULL OR (u.invitation_reserved_until > ? AND EXISTS (SELECT 1 FROM invitation_links i WHERE i.id = u.invitation_link_id AND i.revoked_at IS NULL AND i.expires_at > ?)))")
                .bind(user_id)
                .bind(now)
                .bind(now)
                .fetch_optional(&mut *transaction)
                .await?
                .ok_or(WebauthnError::Ceremony)?;
            invitation_link_id = user.try_get("invitation_link_id")?;
        }
        sqlx::query("INSERT INTO passkeys (id, user_id, credential_id, passkey_json, label, created_at) VALUES (?, ?, ?, ?, ?, ?)")
            .bind(Uuid::new_v4().to_string())
            .bind(user_id)
            .bind(passkey.cred_id().as_slice())
            .bind(serde_json::to_string(&passkey)?)
            .bind(normalize_label(label))
            .bind(now)
            .execute(&mut *transaction)
            .await?;
        if bootstrap_session {
            if let Some(invitation_link_id) = invitation_link_id {
                let finalized = sqlx::query("UPDATE invitation_links SET use_count = use_count + 1, pending_count = pending_count - 1 WHERE id = ? AND pending_count > 0 AND use_count < max_uses AND use_count + pending_count <= max_uses RETURNING id")
                    .bind(&invitation_link_id)
                    .fetch_optional(&mut *transaction)
                    .await?;
                if finalized.is_none() {
                    return Err(WebauthnError::Ceremony);
                }
                let released = sqlx::query("UPDATE users SET invitation_link_id = NULL, invitation_reserved_until = NULL WHERE id = ? AND invitation_link_id = ? AND invitation_reserved_until > ?")
                    .bind(user_id)
                    .bind(invitation_link_id)
                    .bind(now)
                    .execute(&mut *transaction)
                    .await?;
                if released.rows_affected() != 1 {
                    return Err(WebauthnError::Ceremony);
                }
            }
            let promoted = sqlx::query("UPDATE sessions SET setup_only = 0 WHERE session_hash = ? AND user_id = ? AND setup_only = 1 AND expires_at > ? AND EXISTS (SELECT 1 FROM users WHERE id = ? AND disabled_at IS NULL)")
                .bind(session_hash)
                .bind(user_id)
                .bind(now)
                .bind(user_id)
                .execute(&mut *transaction)
                .await?;
            if promoted.rows_affected() != 1 {
                return Err(WebauthnError::Ceremony);
            }
        }
        transaction.commit().await?;
        Ok(cred_props_rk)
    }

    pub async fn start_credential_change(
        &self,
        user_id: &str,
        session_hash: &[u8],
        action: &str,
        target_passkey_id: Option<&str>,
    ) -> Result<(String, Value), WebauthnError> {
        let now = unix_now();
        let active_session: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM sessions WHERE session_hash = ? AND user_id = ? AND setup_only = 0 AND expires_at > ?) AND EXISTS(SELECT 1 FROM users WHERE id = ? AND disabled_at IS NULL)")
            .bind(session_hash)
            .bind(user_id)
            .bind(now)
            .bind(user_id)
            .fetch_one(&self.database.pool)
            .await?;
        if !active_session {
            return Err(WebauthnError::User);
        }
        match (action, target_passkey_id) {
            ("add", None) => {}
            ("remove", Some(passkey_id)) => {
                let exists: bool = sqlx::query_scalar(
                    "SELECT EXISTS(SELECT 1 FROM passkeys WHERE id = ? AND user_id = ?)",
                )
                .bind(passkey_id)
                .bind(user_id)
                .fetch_one(&self.database.pool)
                .await?;
                if !exists {
                    return Err(WebauthnError::User);
                }
            }
            _ => return Err(WebauthnError::Protocol),
        }
        let passkeys = self.load_passkeys(user_id).await?;
        if passkeys.is_empty() {
            return Err(WebauthnError::Authentication);
        }
        let (options, state) = self
            .webauthn
            .start_passkey_authentication(&passkeys)
            .map_err(|_| WebauthnError::Protocol)?;
        let options = credential_options(serde_json::to_value(options)?)?;
        let ceremony_id = self
            .store_ceremony(
                "authentication",
                Some(user_id),
                Some(session_hash),
                &CeremonyState::CredentialChange {
                    state,
                    action: action.to_owned(),
                    target_passkey_id: target_passkey_id.map(str::to_owned),
                },
            )
            .await?;
        Ok((ceremony_id, options))
    }

    pub async fn finish_credential_change(
        &self,
        ceremony_id: &str,
        user_id: &str,
        session_hash: &[u8],
        credential: PublicKeyCredential,
    ) -> Result<String, WebauthnError> {
        let state = self
            .consume_ceremony(ceremony_id, "authentication", Some(user_id), session_hash)
            .await?;
        let CeremonyState::CredentialChange {
            state,
            action,
            target_passkey_id,
        } = state
        else {
            return Err(WebauthnError::Ceremony);
        };
        let result = self
            .webauthn
            .finish_passkey_authentication(&credential, &state)
            .map_err(|_| WebauthnError::Authentication)?;
        let mut stored = self.load_passkey(user_id, result.cred_id()).await?;
        stored.apply_authentication(&result)?;

        let approval_token = random_secret();
        let now = unix_now();
        let mut transaction = self.database.pool.begin_with("BEGIN IMMEDIATE").await?;
        let active_session: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM sessions WHERE session_hash = ? AND user_id = ? AND setup_only = 0 AND expires_at > ?) AND EXISTS(SELECT 1 FROM users WHERE id = ? AND disabled_at IS NULL)")
            .bind(session_hash)
            .bind(user_id)
            .bind(now)
            .bind(user_id)
            .fetch_one(&mut *transaction)
            .await?;
        if !active_session {
            return Err(WebauthnError::User);
        }
        if action == "remove" {
            let target_exists: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM passkeys WHERE id = ? AND user_id = ?)",
            )
            .bind(&target_passkey_id)
            .bind(user_id)
            .fetch_one(&mut *transaction)
            .await?;
            if !target_exists {
                return Err(WebauthnError::Authentication);
            }
        }
        stored.save(&mut transaction, user_id, now).await?;
        sqlx::query("DELETE FROM credential_change_approvals WHERE expires_at <= ? OR consumed_at IS NOT NULL OR (user_id = ? AND session_hash = ? AND action = ? AND target_passkey_id IS ?)")
            .bind(now)
            .bind(user_id)
            .bind(session_hash)
            .bind(&action)
            .bind(&target_passkey_id)
            .execute(&mut *transaction)
            .await?;
        sqlx::query("INSERT INTO credential_change_approvals (approval_hash, user_id, session_hash, action, target_passkey_id, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)")
            .bind(digest(&approval_token))
            .bind(user_id)
            .bind(session_hash)
            .bind(action)
            .bind(target_passkey_id)
            .bind(now)
            .bind(now + APPROVAL_SECONDS)
            .execute(&mut *transaction)
            .await?;
        transaction.commit().await?;
        Ok(approval_token)
    }

    pub async fn start_authentication(
        &self,
        browser_hash: &[u8],
    ) -> Result<(String, Value), WebauthnError> {
        let (options, state) = self
            .webauthn
            .start_discoverable_authentication()
            .map_err(|_| WebauthnError::Protocol)?;
        let ceremony_id = self
            .store_ceremony(
                "authentication",
                None,
                Some(browser_hash),
                &CeremonyState::Authentication(state),
            )
            .await?;
        let options = credential_options(serde_json::to_value(options)?)?;
        Ok((ceremony_id, options))
    }

    pub async fn start_account_authentication(
        &self,
        account: &str,
        browser_hash: &[u8],
    ) -> Result<(String, Value), WebauthnError> {
        let user_id: String = sqlx::query_scalar(
            "SELECT id FROM users WHERE disabled_at IS NULL AND (username = ? OR lower(email) = ?) LIMIT 1",
        )
        .bind(account)
        .bind(account)
        .fetch_optional(&self.database.pool)
        .await?
        .ok_or(WebauthnError::Authentication)?;
        let passkeys = self.load_passkeys(&user_id).await?;
        if passkeys.is_empty() {
            return Err(WebauthnError::Authentication);
        }
        let (options, state) = self
            .webauthn
            .start_passkey_authentication(&passkeys)
            .map_err(|_| WebauthnError::Protocol)?;
        let options = credential_options(serde_json::to_value(options)?)?;
        let ceremony_id = self
            .store_ceremony(
                "authentication",
                Some(&user_id),
                Some(browser_hash),
                &CeremonyState::AccountAuthentication(state),
            )
            .await?;
        Ok((ceremony_id, options))
    }

    pub async fn finish_authentication(
        &self,
        ceremony_id: &str,
        browser_hash: &[u8],
        credential: PublicKeyCredential,
    ) -> Result<String, WebauthnError> {
        let (account_user_id, state) = self
            .consume_login_ceremony(ceremony_id, browser_hash)
            .await?;
        let (user_id, credential_id) = match &state {
            CeremonyState::Authentication(_) if account_user_id.is_none() => {
                let (user, id) = self
                    .webauthn
                    .identify_discoverable_authentication(&credential)
                    .map_err(|_| WebauthnError::Authentication)?;
                (user.to_string(), id)
            }
            CeremonyState::AccountAuthentication(_) => (
                account_user_id.ok_or(WebauthnError::Ceremony)?,
                credential.get_credential_id(),
            ),
            _ => return Err(WebauthnError::Ceremony),
        };
        let mut stored = self.load_passkey(&user_id, credential_id).await?;
        let result = match state {
            CeremonyState::Authentication(state) => self
                .webauthn
                .finish_discoverable_authentication_v2(&credential, state, &stored.passkey),
            CeremonyState::AccountAuthentication(state) => self
                .webauthn
                .finish_passkey_authentication(&credential, &state),
            _ => return Err(WebauthnError::Ceremony),
        }
        .map_err(|_| WebauthnError::Authentication)?;
        stored.apply_authentication(&result)?;

        let mut transaction = self.database.pool.begin().await?;
        stored.save(&mut transaction, &user_id, unix_now()).await?;
        sqlx::query("DELETE FROM login_rate_limits WHERE username_hash = ?")
            .bind(browser_hash)
            .execute(&mut *transaction)
            .await?;
        transaction.commit().await?;
        Ok(user_id)
    }

    async fn load_passkey(
        &self,
        user_id: &str,
        credential_id: &[u8],
    ) -> Result<StoredPasskey, WebauthnError> {
        let (id, original_json): (String, String) = sqlx::query_as(
            "SELECT p.id, p.passkey_json FROM passkeys p JOIN users u ON u.id = p.user_id
             WHERE p.user_id = ? AND p.credential_id = ? AND u.disabled_at IS NULL",
        )
        .bind(user_id)
        .bind(credential_id)
        .fetch_optional(&self.database.pool)
        .await?
        .ok_or(WebauthnError::Authentication)?;
        let passkey: Passkey = serde_json::from_str(&original_json)?;
        if passkey.cred_id() != credential_id {
            return Err(WebauthnError::Authentication);
        }
        Ok(StoredPasskey {
            id,
            original_json,
            passkey,
        })
    }

    async fn load_passkeys(&self, user_id: &str) -> Result<Vec<Passkey>, WebauthnError> {
        let rows = sqlx::query("SELECT passkey_json FROM passkeys WHERE user_id = ?")
            .bind(user_id)
            .fetch_all(&self.database.pool)
            .await?;
        rows.into_iter()
            .map(|row| {
                let value: String = row.try_get("passkey_json")?;
                serde_json::from_str(&value).map_err(WebauthnError::Json)
            })
            .collect()
    }

    async fn store_ceremony<T: Serialize>(
        &self,
        kind: &str,
        user_id: Option<&str>,
        browser_hash: Option<&[u8]>,
        state: &T,
    ) -> Result<String, WebauthnError> {
        let raw_id = random_secret();
        let now = unix_now();
        sqlx::query("DELETE FROM webauthn_ceremonies WHERE expires_at <= ?")
            .bind(now)
            .execute(&self.database.pool)
            .await?;
        let state_json = serde_json::to_string(state)?;
        let inserted = if kind == "registration" {
            sqlx::query("INSERT INTO webauthn_ceremonies (ceremony_hash, kind, user_id, browser_hash, state_json, created_at, expires_at) SELECT ?, ?, ?, ?, ?, ?, ? WHERE (SELECT COUNT(*) FROM webauthn_ceremonies WHERE kind = 'registration' AND consumed_at IS NULL AND expires_at > ?) < ? AND (SELECT COUNT(*) FROM webauthn_ceremonies WHERE kind = 'registration' AND user_id = ? AND consumed_at IS NULL AND expires_at > ?) < ? AND (SELECT COUNT(*) FROM webauthn_ceremonies WHERE kind = 'registration' AND user_id = ? AND browser_hash = ? AND consumed_at IS NULL AND expires_at > ?) < ?")
                .bind(digest(&raw_id))
                .bind(kind)
                .bind(user_id)
                .bind(browser_hash)
                .bind(state_json)
                .bind(now)
                .bind(now + CEREMONY_SECONDS)
                .bind(now)
                .bind(MAX_ACTIVE_REGISTRATION_CEREMONIES)
                .bind(user_id)
                .bind(now)
                .bind(MAX_ACTIVE_REGISTRATIONS_PER_USER)
                .bind(user_id)
                .bind(browser_hash)
                .bind(now)
                .bind(MAX_ACTIVE_REGISTRATIONS_PER_SESSION)
                .execute(&self.database.pool)
                .await?
        } else if let Some(user_id) = user_id {
            sqlx::query("INSERT INTO webauthn_ceremonies (ceremony_hash, kind, user_id, browser_hash, state_json, created_at, expires_at) SELECT ?, ?, ?, ?, ?, ?, ? WHERE (SELECT COUNT(*) FROM webauthn_ceremonies WHERE kind = 'authentication' AND consumed_at IS NULL AND expires_at > ?) < ? AND (SELECT COUNT(*) FROM webauthn_ceremonies WHERE kind = 'authentication' AND user_id = ? AND browser_hash = ? AND consumed_at IS NULL AND expires_at > ?) < ?")
                .bind(digest(&raw_id))
                .bind(kind)
                .bind(Some(user_id))
                .bind(browser_hash)
                .bind(state_json)
                .bind(now)
                .bind(now + CEREMONY_SECONDS)
                .bind(now)
                .bind(MAX_ACTIVE_AUTHENTICATION_CEREMONIES)
                .bind(user_id)
                .bind(browser_hash)
                .bind(now)
                .bind(MAX_ACTIVE_ACCOUNT_AUTH_CEREMONIES_PER_SESSION)
                .execute(&self.database.pool)
                .await?
        } else {
            sqlx::query("INSERT INTO webauthn_ceremonies (ceremony_hash, kind, user_id, browser_hash, state_json, created_at, expires_at) SELECT ?, ?, ?, ?, ?, ?, ? WHERE (SELECT COUNT(*) FROM webauthn_ceremonies WHERE kind = 'authentication' AND consumed_at IS NULL AND expires_at > ?) < ?")
                .bind(digest(&raw_id))
                .bind(kind)
                .bind(user_id)
                .bind(browser_hash)
                .bind(state_json)
                .bind(now)
                .bind(now + CEREMONY_SECONDS)
                .bind(now)
                .bind(MAX_ACTIVE_AUTHENTICATION_CEREMONIES)
                .execute(&self.database.pool)
                .await?
        };
        if inserted.rows_affected() != 1 {
            return Err(WebauthnError::Capacity);
        }
        Ok(raw_id)
    }

    async fn consume_ceremony(
        &self,
        raw_id: &str,
        kind: &str,
        user_id: Option<&str>,
        browser_hash: &[u8],
    ) -> Result<CeremonyState, WebauthnError> {
        let now = unix_now();
        let row = sqlx::query("UPDATE webauthn_ceremonies SET consumed_at = ? WHERE ceremony_hash = ? AND kind = ? AND user_id IS ? AND browser_hash = ? AND consumed_at IS NULL AND expires_at > ? RETURNING state_json")
            .bind(now)
            .bind(digest(raw_id))
            .bind(kind)
            .bind(user_id)
            .bind(browser_hash)
            .bind(now)
            .fetch_optional(&self.database.pool)
            .await?
            .ok_or(WebauthnError::Ceremony)?;
        let state_json: String = row.try_get("state_json")?;
        serde_json::from_str(&state_json).map_err(WebauthnError::Json)
    }

    async fn consume_login_ceremony(
        &self,
        raw_id: &str,
        browser_hash: &[u8],
    ) -> Result<(Option<String>, CeremonyState), WebauthnError> {
        let row = sqlx::query("UPDATE webauthn_ceremonies SET consumed_at = ? WHERE ceremony_hash = ? AND kind = 'authentication' AND browser_hash = ? AND consumed_at IS NULL AND expires_at > ? RETURNING user_id, state_json")
            .bind(unix_now())
            .bind(digest(raw_id))
            .bind(browser_hash)
            .bind(unix_now())
            .fetch_optional(&self.database.pool)
            .await?
            .ok_or(WebauthnError::Ceremony)?;
        let user_id: Option<String> = row.try_get("user_id")?;
        let state_json: String = row.try_get("state_json")?;
        Ok((user_id, serde_json::from_str(&state_json)?))
    }
}

fn normalize_label(label: &str) -> String {
    let label = label.trim();
    if label.is_empty() || label.len() > 100 {
        "Passkey".to_owned()
    } else {
        label.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::{create_session, digest, unix_now};

    #[test]
    fn webauthn_public_key_options_are_flattened_for_browser_api() {
        let options = serde_json::json!({
            "publicKey": {
                "challenge": "challenge-value",
                "rp": { "name": "Hanko", "id": "localhost" }
            }
        });
        let flattened = credential_options(options).unwrap();
        assert_eq!(flattened["challenge"], "challenge-value");
        assert_eq!(flattened["rp"]["id"], "localhost");
        assert!(flattened.get("publicKey").is_none());
    }

    #[tokio::test]
    async fn ceremony_state_is_stored_as_server_side_state_and_consumed_once() {
        let database = Database::connect("sqlite::memory:").await.unwrap();
        let service = WebauthnService::new(
            "localhost",
            &Url::parse("http://localhost:3000").unwrap(),
            database.clone(),
            true,
        )
        .unwrap();
        let browser_hash = digest("browser");
        let (ceremony_id, options) = service.start_authentication(&browser_hash).await.unwrap();
        assert!(options["allowCredentials"].as_array().unwrap().is_empty());

        let row = sqlx::query(
            "SELECT user_id, state_json FROM webauthn_ceremonies WHERE ceremony_hash = ?",
        )
        .bind(digest(&ceremony_id))
        .fetch_one(&database.pool)
        .await
        .unwrap();
        assert!(
            row.try_get::<Option<String>, _>("user_id")
                .unwrap()
                .is_none()
        );
        assert!(
            row.try_get::<String, _>("state_json")
                .unwrap()
                .contains("Authentication")
        );

        assert!(matches!(
            service
                .consume_ceremony(&ceremony_id, "authentication", None, &browser_hash)
                .await
                .unwrap(),
            CeremonyState::Authentication(_)
        ));
        let replay = service
            .consume_ceremony(&ceremony_id, "authentication", None, &browser_hash)
            .await;
        assert!(matches!(replay, Err(WebauthnError::Ceremony)));
    }

    async fn service_with_legacy_passkey() -> (WebauthnService, &'static str) {
        let database = Database::connect("sqlite::memory:").await.unwrap();
        let service = WebauthnService::new(
            "localhost",
            &Url::parse("http://localhost:3000").unwrap(),
            database.clone(),
            true,
        )
        .unwrap();
        let user_id = "00000000-0000-4000-8000-000000000004";
        sqlx::query("INSERT INTO users (id, username, email, display_name, created_at, updated_at) VALUES (?, 'legacy-user', 'legacy@example.com', 'Legacy', 1, 1)")
            .bind(user_id)
            .execute(&database.pool)
            .await
            .unwrap();
        let passkey = serde_json::json!({"cred": {
            "cred_id": "AQIDBA",
            "cred": {"type_": "ES256", "key": {"EC_EC2": {
                "curve": "SECP256R1",
                "x": [194,126,127,109,252,23,131,21,252,6,223,99,44,254,140,27,230,17,94,5,133,28,104,41,144,69,171,149,161,26,200,243],
                "y": [143,123,183,156,24,178,21,248,117,159,162,69,171,52,188,252,26,59,6,47,103,92,19,58,117,103,249,0,219,8,95,196]
            }}},
            "counter": 0,
            "transports": null,
            "user_verified": true,
            "backup_eligible": false,
            "backup_state": false,
            "registration_policy": "required",
            "extensions": {"cred_protect": "NotRequested", "hmac_create_secret": "NotRequested", "appid": "NotRequested", "cred_props": "NotRequested"},
            "attestation": {"data": "None", "metadata": "None"},
            "attestation_format": "none"
        }});
        sqlx::query("INSERT INTO passkeys (id, user_id, credential_id, passkey_json, label, created_at) VALUES ('key-1', ?, ?, ?, 'legacy', 1)")
            .bind(user_id)
            .bind(vec![1_u8, 2, 3, 4])
            .bind(passkey.to_string())
            .execute(&database.pool)
            .await
            .unwrap();

        (service, user_id)
    }

    #[tokio::test]
    async fn account_login_lists_only_that_accounts_legacy_credential() {
        let (service, user_id) = service_with_legacy_passkey().await;
        let browser_hash = digest("legacy-browser");
        let (ceremony_id, options) = service
            .start_account_authentication("legacy@example.com", &browser_hash)
            .await
            .unwrap();
        let allowed = options["allowCredentials"].as_array().unwrap();
        assert_eq!(allowed.len(), 1);
        assert_eq!(allowed[0]["id"], "AQIDBA");
        assert!(matches!(
            service
                .consume_login_ceremony(&ceremony_id, &digest("another-browser"))
                .await,
            Err(WebauthnError::Ceremony)
        ));
        let (account_user_id, state) = service
            .consume_login_ceremony(&ceremony_id, &browser_hash)
            .await
            .unwrap();
        assert_eq!(account_user_id.as_deref(), Some(user_id));
        assert!(matches!(state, CeremonyState::AccountAuthentication(_)));
        assert!(matches!(
            service
                .consume_login_ceremony(&ceremony_id, &browser_hash)
                .await,
            Err(WebauthnError::Ceremony)
        ));
    }

    #[tokio::test]
    async fn passkey_use_cannot_overwrite_a_newer_counter() {
        let (service, user_id) = service_with_legacy_passkey().await;
        let pool = &service.database.pool;
        let credential_id = &[1, 2, 3, 4];
        let stale = service.load_passkey(user_id, credential_id).await.unwrap();
        sqlx::query("UPDATE passkeys SET passkey_json = json_set(passkey_json, '$.cred.counter', 5), last_used_at = 10 WHERE id = 'key-1'")
            .execute(pool)
            .await
            .unwrap();
        let mut connection = pool.acquire().await.unwrap();
        assert!(matches!(
            stale.save(&mut connection, user_id, 11).await,
            Err(WebauthnError::Authentication)
        ));
        let stored: (i64, i64) = sqlx::query_as(
            "SELECT json_extract(passkey_json, '$.cred.counter'), last_used_at FROM passkeys WHERE id = 'key-1'",
        )
        .fetch_one(&mut *connection)
        .await
        .unwrap();
        assert_eq!(stored, (5, 10));
    }

    #[tokio::test]
    async fn passkey_use_requires_the_same_active_owner_and_credential() {
        let (service, user_id) = service_with_legacy_passkey().await;
        let pool = &service.database.pool;
        let credential_id = &[1, 2, 3, 4];
        assert!(matches!(
            service.load_passkey("another-user", credential_id).await,
            Err(WebauthnError::Authentication)
        ));
        assert!(matches!(
            service.load_passkey(user_id, &[5, 6]).await,
            Err(WebauthnError::Authentication)
        ));
        let before_disable = service.load_passkey(user_id, credential_id).await.unwrap();
        let before_delete = service.load_passkey(user_id, credential_id).await.unwrap();
        let mut connection = pool.acquire().await.unwrap();
        sqlx::query("UPDATE users SET disabled_at = 1 WHERE id = ?")
            .bind(user_id)
            .execute(&mut *connection)
            .await
            .unwrap();
        assert!(matches!(
            before_disable.save(&mut connection, user_id, 2).await,
            Err(WebauthnError::Authentication)
        ));
        sqlx::query("UPDATE users SET disabled_at = NULL WHERE id = ?")
            .bind(user_id)
            .execute(&mut *connection)
            .await
            .unwrap();
        sqlx::query("DELETE FROM passkeys WHERE id = 'key-1'")
            .execute(&mut *connection)
            .await
            .unwrap();
        assert!(matches!(
            before_delete.save(&mut connection, user_id, 3).await,
            Err(WebauthnError::Authentication)
        ));
    }

    #[tokio::test]
    async fn registration_quota_is_per_user_and_separate_from_authentication_capacity() {
        let database = Database::connect("sqlite::memory:").await.unwrap();
        let service = WebauthnService::new(
            "localhost",
            &Url::parse("http://localhost:3000").unwrap(),
            database.clone(),
            true,
        )
        .unwrap();
        let user_id = "00000000-0000-4000-8000-000000000003";
        sqlx::query("INSERT INTO users (id, username, display_name, created_at, updated_at) VALUES (?, 'registration-user', 'Registration User', 1, 1)")
            .bind(user_id)
            .execute(&database.pool)
            .await
            .unwrap();
        let sessions = [
            create_session(&database, user_id, true, unix_now())
                .await
                .unwrap(),
            create_session(&database, user_id, true, unix_now())
                .await
                .unwrap(),
            create_session(&database, user_id, true, unix_now())
                .await
                .unwrap(),
            create_session(&database, user_id, true, unix_now())
                .await
                .unwrap(),
        ];
        for session in &sessions[..2] {
            for _ in 0..2 {
                let (_, options) = service
                    .start_registration(
                        user_id,
                        "registration-user",
                        "Registration User",
                        &session.session_hash,
                        None,
                    )
                    .await
                    .unwrap();
                assert_eq!(
                    options["authenticatorSelection"]["residentKey"],
                    "preferred"
                );
                assert_eq!(
                    options["authenticatorSelection"]["requireResidentKey"],
                    false
                );
                assert_eq!(options["extensions"]["credProps"], true);
            }
        }
        service
            .start_registration(
                user_id,
                "registration-user",
                "Registration User",
                &sessions[2].session_hash,
                None,
            )
            .await
            .unwrap();
        let over_user_quota = service
            .start_registration(
                user_id,
                "registration-user",
                "Registration User",
                &sessions[3].session_hash,
                None,
            )
            .await;
        assert!(matches!(over_user_quota, Err(WebauthnError::Capacity)));

        let registration_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM webauthn_ceremonies WHERE kind = 'registration' AND user_id = ? AND consumed_at IS NULL",
        )
        .bind(user_id)
        .fetch_one(&database.pool)
        .await
        .unwrap();
        assert_eq!(registration_count, 5);

        let now = unix_now();
        sqlx::query("WITH RECURSIVE seq(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM seq WHERE n < 495) INSERT INTO webauthn_ceremonies (ceremony_hash, kind, state_json, created_at, expires_at) SELECT randomblob(32), 'registration', '{}', ?, ? FROM seq")
            .bind(now)
            .bind(now + CEREMONY_SECONDS)
            .execute(&database.pool)
            .await
            .unwrap();
        let login = service.start_authentication(&digest("login-browser")).await;
        assert!(login.is_ok());
    }
}

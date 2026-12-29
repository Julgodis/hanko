use axum::{
    Json, Router,
    extract::{ConnectInfo, Extension, Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post, put},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use sqlx::Row;
use std::net::SocketAddr;
use uuid::Uuid;

use crate::{
    http::AppState,
    security::{
        BrowserSession, SESSION_SECONDS, create_session, csrf_header_matches, digest, load_session,
        origin_is_valid, random_secret, set_session_cookies, source_ip, try_anonymous_state_slot,
        unix_now,
    },
};

const MAX_INVITATION_SECONDS: i64 = 10 * 365 * 24 * 60 * 60;

#[derive(Deserialize)]
struct CreateInvitation {
    label: String,
    email: Option<String>,
    max_uses: i64,
    expires_in: i64,
    expires_unit: String,
    #[serde(default)]
    groups: Vec<String>,
}

#[derive(Serialize)]
struct CreatedInvitation {
    id: String,
    enrollment_url: String,
    expires_at: i64,
}

#[derive(Deserialize)]
struct CreateGroup {
    name: String,
    display_name: String,
    #[serde(default)]
    claims: Vec<GroupClaimInput>,
}

#[derive(Deserialize)]
struct UpdateGroup {
    display_name: String,
    #[serde(default)]
    claims: Vec<GroupClaimInput>,
}

#[derive(Deserialize)]
struct GroupClaimInput {
    claim_name: String,
    claim_value: Value,
    required_scope: String,
}

#[derive(Deserialize)]
struct UpdateUserGroups {
    #[serde(default)]
    groups: Vec<String>,
    expected_groups: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct UserClaimInput {
    claim_name: String,
    claim_value: Value,
    required_scope: Option<String>,
    #[serde(default)]
    included_groups: Vec<String>,
}

#[derive(Deserialize)]
struct UpdateUserClaims {
    #[serde(default)]
    claims: Vec<UserClaimInput>,
}

#[derive(Deserialize)]
struct UpdateGroupMembers {
    #[serde(default)]
    users: Vec<String>,
    expected_users: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct CreateClient {
    name: String,
    client_type: String,
    #[serde(default)]
    token_endpoint_auth_method: Option<String>,
    #[serde(default)]
    pkce_policy: Option<String>,
    redirect_uris: Vec<String>,
    #[serde(default)]
    post_logout_redirect_uris: Vec<String>,
    #[serde(default)]
    scopes: Vec<String>,
    #[serde(default)]
    allowed_groups: Vec<String>,
    #[serde(default)]
    claims: Vec<ClaimMappingInput>,
}

#[derive(Deserialize)]
struct UpdateClient {
    name: String,
    enabled: bool,
    #[serde(default)]
    token_endpoint_auth_method: Option<String>,
    #[serde(default)]
    pkce_policy: Option<String>,
    redirect_uris: Vec<String>,
    #[serde(default)]
    post_logout_redirect_uris: Vec<String>,
    #[serde(default)]
    scopes: Vec<String>,
    #[serde(default)]
    allowed_groups: Vec<String>,
    #[serde(default)]
    claims: Vec<ClaimMappingInput>,
}

#[derive(Deserialize)]
struct ClaimMappingInput {
    claim_name: String,
    user_attribute_path: String,
    required_scope: Option<String>,
}

#[derive(Deserialize)]
struct ConsumeInvitation {
    token: String,
}

#[derive(Serialize)]
struct InvitationValidation {
    valid: bool,
    in_progress: bool,
    resumable: bool,
}

#[derive(Serialize)]
struct ErrorBody {
    error: &'static str,
}

struct AdminError(StatusCode, &'static str);

impl AdminError {
    fn bad_request(message: &'static str) -> Self {
        Self(StatusCode::BAD_REQUEST, message)
    }
    fn unauthorized() -> Self {
        Self(StatusCode::UNAUTHORIZED, "authentication required")
    }
    fn forbidden() -> Self {
        Self(StatusCode::FORBIDDEN, "request rejected")
    }
    fn conflict(message: &'static str) -> Self {
        Self(StatusCode::CONFLICT, message)
    }
    fn not_found() -> Self {
        Self(StatusCode::NOT_FOUND, "client not found")
    }
    fn user_not_found() -> Self {
        Self(StatusCode::NOT_FOUND, "user not found")
    }
    fn group_not_found() -> Self {
        Self(StatusCode::NOT_FOUND, "group not found")
    }
    fn invitation_not_found() -> Self {
        Self(StatusCode::NOT_FOUND, "invitation not found")
    }
    fn internal() -> Self {
        Self(StatusCode::INTERNAL_SERVER_ERROR, "internal server error")
    }
    fn rate_limited() -> Self {
        Self(
            StatusCode::TOO_MANY_REQUESTS,
            "too many requests; try again shortly",
        )
    }
}

impl IntoResponse for AdminError {
    fn into_response(self) -> Response {
        if self.0.is_server_error() {
            tracing::error!(
                status = %self.0,
                error = self.1,
                "admin API request failed"
            );
        } else {
            tracing::warn!(
                status = %self.0,
                error = self.1,
                "admin API request returned an error"
            );
        }
        (self.0, Json(ErrorBody { error: self.1 })).into_response()
    }
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/admin/users", get(list_users))
        .route(
            "/api/admin/users/{user_id}",
            axum::routing::delete(delete_user),
        )
        .route("/api/admin/users/{user_id}/groups", put(update_user_groups))
        .route(
            "/api/admin/users/{user_id}/claims",
            get(list_user_claims).put(update_user_claims),
        )
        .route(
            "/api/admin/invitations",
            get(list_invitations).post(create_invitation),
        )
        .route(
            "/api/admin/invitations/{id}",
            axum::routing::delete(delete_invitation),
        )
        .route(
            "/api/admin/invitations/{id}/revoke",
            post(revoke_invitation),
        )
        .route("/api/admin/groups", get(list_groups).post(create_group))
        .route(
            "/api/admin/groups/{group_id}",
            put(update_group).delete(delete_group),
        )
        .route(
            "/api/admin/groups/{group_id}/members",
            put(update_group_members),
        )
        .route("/api/admin/clients", get(list_clients).post(create_client))
        .route(
            "/api/admin/clients/{client_id}",
            put(update_client).delete(delete_client),
        )
        .route(
            "/api/admin/signing-keys",
            get(list_signing_keys).post(rotate_signing_key),
        )
        .route("/api/invitations/validate", post(validate_invitation))
        .route("/api/invitations/consume", post(consume_invitation))
}

async fn list_users(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, AdminError> {
    let _admin = require_admin(&state, &headers, false).await?;
    let rows = sqlx::query(
        "SELECT id, username, display_name, email, invitation_label, is_admin, disabled_at, created_at,
            (SELECT json_group_array(name) FROM (
                SELECT g.name FROM user_groups ug JOIN groups g ON g.id = ug.group_id
                WHERE ug.user_id = u.id ORDER BY g.name
            )) AS group_names
         FROM users u WHERE invitation_link_id IS NULL ORDER BY username",
    )
    .fetch_all(&state.database.pool)
    .await
    .map_err(|_| AdminError::internal())?;
    let mut users = Vec::with_capacity(rows.len());
    for row in rows {
        users.push(serde_json::json!({
            "id": row.try_get::<String, _>("id").map_err(|_| AdminError::internal())?,
            "username": row.try_get::<String, _>("username").map_err(|_| AdminError::internal())?,
            "display_name": row.try_get::<String, _>("display_name").map_err(|_| AdminError::internal())?,
            "email": row.try_get::<Option<String>, _>("email").map_err(|_| AdminError::internal())?,
            "invitation_label": row.try_get::<Option<String>, _>("invitation_label").map_err(|_| AdminError::internal())?,
            "is_admin": row.try_get::<bool, _>("is_admin").map_err(|_| AdminError::internal())?,
            "disabled": row.try_get::<Option<i64>, _>("disabled_at").map_err(|_| AdminError::internal())?.is_some(),
            "created_at": row.try_get::<i64, _>("created_at").map_err(|_| AdminError::internal())?,
            "groups": row.try_get::<sqlx::types::Json<Vec<String>>, _>("group_names").map_err(|_| AdminError::internal())?,
        }));
    }
    Ok(Json(Value::Array(users)))
}

async fn delete_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
) -> Result<StatusCode, AdminError> {
    let admin = require_admin(&state, &headers, true).await?;
    if admin.user_id == user_id {
        return Err(AdminError::conflict("cannot remove your own account"));
    }

    let mut transaction = state
        .database
        .pool
        .begin()
        .await
        .map_err(|_| AdminError::internal())?;
    let user = sqlx::query("SELECT is_admin, disabled_at FROM users WHERE id = ?")
        .bind(&user_id)
        .fetch_optional(&mut *transaction)
        .await
        .map_err(|_| AdminError::internal())?
        .ok_or_else(AdminError::user_not_found)?;
    let is_active_admin: bool = user
        .try_get::<bool, _>("is_admin")
        .map_err(|_| AdminError::internal())?
        && user
            .try_get::<Option<i64>, _>("disabled_at")
            .map_err(|_| AdminError::internal())?
            .is_none();

    if is_active_admin {
        let active_admin_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM users WHERE is_admin = 1 AND disabled_at IS NULL",
        )
        .fetch_one(&mut *transaction)
        .await
        .map_err(|_| AdminError::internal())?;
        if active_admin_count <= 1 {
            return Err(AdminError::conflict(
                "cannot remove the last active administrator",
            ));
        }
    }

    // Authorization requests are associated with a browser session rather than a
    // user directly, so remove those tied to this account before its sessions cascade.
    sqlx::query("DELETE FROM authorization_requests WHERE browser_hash IN (SELECT session_hash FROM sessions WHERE user_id = ?) OR prior_session_hash IN (SELECT session_hash FROM sessions WHERE user_id = ?)")
        .bind(&user_id)
        .bind(&user_id)
        .execute(&mut *transaction)
        .await
        .map_err(|_| AdminError::internal())?;

    let deleted = sqlx::query("DELETE FROM users WHERE id = ?")
        .bind(&user_id)
        .execute(&mut *transaction)
        .await
        .map_err(|_| AdminError::internal())?;
    if deleted.rows_affected() == 0 {
        return Err(AdminError::user_not_found());
    }

    transaction
        .commit()
        .await
        .map_err(|_| AdminError::internal())?;
    Ok(StatusCode::NO_CONTENT)
}

async fn list_user_claims(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
) -> Result<Json<Value>, AdminError> {
    let _admin = require_admin(&state, &headers, false).await?;
    let user_exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM users WHERE id = ?)")
        .bind(&user_id)
        .fetch_one(&state.database.pool)
        .await
        .map_err(|_| AdminError::internal())?;
    if !user_exists {
        return Err(AdminError::user_not_found());
    }
    let rows = sqlx::query("SELECT claim_name, claim_value, required_scope FROM user_claim_mappings WHERE user_id = ? ORDER BY claim_name")
        .bind(&user_id)
        .fetch_all(&state.database.pool)
        .await
        .map_err(|_| AdminError::internal())?;
    let mut claims = Vec::with_capacity(rows.len());
    for row in rows {
        let encoded_value: String = row
            .try_get("claim_value")
            .map_err(|_| AdminError::internal())?;
        let claim_name: String = row
            .try_get("claim_name")
            .map_err(|_| AdminError::internal())?;
        let included_groups: Vec<String> = sqlx::query_scalar("SELECT group_id FROM user_claim_included_groups WHERE user_id = ? AND claim_name = ? ORDER BY group_id")
            .bind(&user_id)
            .bind(&claim_name)
            .fetch_all(&state.database.pool)
            .await
            .map_err(|_| AdminError::internal())?;
        claims.push(serde_json::json!({
            "claim_name": claim_name,
            "claim_value": serde_json::from_str::<Value>(&encoded_value).map_err(|_| AdminError::internal())?,
            "required_scope": row.try_get::<Option<String>, _>("required_scope").map_err(|_| AdminError::internal())?,
            "included_groups": included_groups,
        }));
    }
    Ok(Json(Value::Array(claims)))
}

async fn update_user_claims(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
    Json(input): Json<UpdateUserClaims>,
) -> Result<StatusCode, AdminError> {
    let _admin = require_admin(&state, &headers, true).await?;
    validate_user_claims(&input.claims)?;

    let mut transaction = state
        .database
        .pool
        .begin()
        .await
        .map_err(|_| AdminError::internal())?;
    let user_exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM users WHERE id = ?)")
        .bind(&user_id)
        .fetch_one(&mut *transaction)
        .await
        .map_err(|_| AdminError::internal())?;
    if !user_exists {
        return Err(AdminError::user_not_found());
    }

    for claim in &input.claims {
        for group_id in &claim.included_groups {
            let group_exists: bool =
                sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM groups WHERE id = ?)")
                    .bind(group_id)
                    .fetch_one(&mut *transaction)
                    .await
                    .map_err(|_| AdminError::internal())?;
            if !group_exists {
                return Err(AdminError::bad_request("unknown user claim group"));
            }
        }
    }

    sqlx::query("DELETE FROM user_claim_mappings WHERE user_id = ?")
        .bind(&user_id)
        .execute(&mut *transaction)
        .await
        .map_err(|_| AdminError::internal())?;
    for claim in input.claims {
        let value =
            serde_json::to_string(&claim.claim_value).map_err(|_| AdminError::internal())?;
        let claim_name = claim.claim_name.trim().to_owned();
        sqlx::query("INSERT INTO user_claim_mappings (user_id, claim_name, claim_value, required_scope) VALUES (?, ?, ?, ?)")
            .bind(&user_id)
            .bind(&claim_name)
            .bind(value)
            .bind(claim.required_scope)
            .execute(&mut *transaction)
            .await
            .map_err(|_| AdminError::internal())?;
        for group_id in claim.included_groups {
            sqlx::query("INSERT INTO user_claim_included_groups (user_id, claim_name, group_id) VALUES (?, ?, ?)")
                .bind(&user_id)
                .bind(&claim_name)
                .bind(group_id)
                .execute(&mut *transaction)
                .await
                .map_err(|_| AdminError::internal())?;
        }
    }
    transaction
        .commit()
        .await
        .map_err(|_| AdminError::internal())?;
    Ok(StatusCode::NO_CONTENT)
}

// Both invitation and account editors submit a deduplicated list of group names.
async fn resolve_group_ids(
    db: &mut sqlx::SqliteConnection,
    names: &[String],
) -> Result<Vec<String>, AdminError> {
    let ids = sqlx::query_scalar(
        "SELECT id FROM groups WHERE name IN (SELECT value FROM json_each(?)) ORDER BY id",
    )
    .bind(sqlx::types::Json(names))
    .fetch_all(db)
    .await
    .map_err(|_| AdminError::internal())?;
    if ids.len() != names.len() {
        return Err(AdminError::bad_request("unknown group"));
    }
    Ok(ids)
}

// Inputs are sorted, unique IDs. Only write the differences so unchanged
// memberships keep their original timestamps, even on large roster edits.
fn membership_difference<'a>(ids: &'a [String], other: &[String]) -> Vec<&'a str> {
    ids.iter()
        .filter(|id| other.binary_search(id).is_err())
        .map(String::as_str)
        .collect()
}

async fn update_user_groups(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
    Json(mut input): Json<UpdateUserGroups>,
) -> Result<StatusCode, AdminError> {
    let _admin = require_admin(&state, &headers, true).await?;
    input.groups.sort();
    input.groups.dedup();

    // Take the write lock before reading the membership snapshot. A concurrent
    // editor will then see the committed set and can return a useful conflict.
    let mut transaction = state
        .database
        .pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(|_| AdminError::internal())?;
    let user_exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM users WHERE id = ? AND invitation_link_id IS NULL)",
    )
    .bind(&user_id)
    .fetch_one(&mut *transaction)
    .await
    .map_err(|_| AdminError::internal())?;
    if !user_exists {
        return Err(AdminError::user_not_found());
    }

    // The dashboard replaces a whole set. Reject an outdated edit instead of
    // silently undoing changes made from the group editor in another session.
    let current: Vec<(String, String)> = sqlx::query_as(
        "SELECT g.id, g.name FROM groups g JOIN user_groups ug ON ug.group_id = g.id
         WHERE ug.user_id = ? ORDER BY g.name",
    )
    .bind(&user_id)
    .fetch_all(&mut *transaction)
    .await
    .map_err(|_| AdminError::internal())?;
    if let Some(mut expected) = input.expected_groups {
        expected.sort();
        expected.dedup();
        if !current.iter().map(|(_, name)| name).eq(&expected) {
            return Err(AdminError::conflict(
                "Group memberships have changed. Reload the groups and review your changes.",
            ));
        }
    }

    let desired_group_ids = resolve_group_ids(&mut transaction, &input.groups).await?;
    let mut current_group_ids: Vec<_> = current.into_iter().map(|(id, _)| id).collect();
    current_group_ids.sort();
    let removed = membership_difference(&current_group_ids, &desired_group_ids);
    let added = membership_difference(&desired_group_ids, &current_group_ids);
    if !removed.is_empty() {
        sqlx::query("DELETE FROM user_groups WHERE user_id = ? AND group_id IN (SELECT value FROM json_each(?))")
            .bind(&user_id)
            .bind(sqlx::types::Json(removed))
            .execute(&mut *transaction)
            .await
            .map_err(|_| AdminError::internal())?;
    }
    if !added.is_empty() {
        sqlx::query("INSERT INTO user_groups (user_id, group_id, created_at) SELECT ?, value, ? FROM json_each(?)")
            .bind(&user_id)
            .bind(unix_now())
            .bind(sqlx::types::Json(added))
            .execute(&mut *transaction)
            .await
            .map_err(|_| AdminError::internal())?;
    }
    transaction
        .commit()
        .await
        .map_err(|_| AdminError::internal())?;
    Ok(StatusCode::NO_CONTENT)
}

async fn list_invitations(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, AdminError> {
    let _admin = require_admin(&state, &headers, false).await?;
    // Count live reservations just as invitation validation does. The cached
    // pending_count may still include abandoned setups until the next cleanup.
    let rows = sqlx::query(
        "SELECT id, label, email, group_names, max_uses, use_count, created_at, expires_at, revoked_at,
            (SELECT COUNT(*) FROM users u WHERE u.invitation_link_id = i.id
              AND u.invitation_reserved_until > ?1 AND i.expires_at > ?1 AND i.revoked_at IS NULL) AS pending_count
         FROM invitation_links i ORDER BY created_at DESC, id",
    )
    .bind(unix_now())
    .fetch_all(&state.database.pool)
    .await
    .map_err(|_| AdminError::internal())?;
    let invitations = rows
        .into_iter()
        .map(|row| {
            Ok(serde_json::json!({
                "id": row.try_get::<String, _>("id").map_err(|_| AdminError::internal())?,
                "label": row.try_get::<String, _>("label").map_err(|_| AdminError::internal())?,
                "email": row.try_get::<Option<String>, _>("email").map_err(|_| AdminError::internal())?,
                "groups": row.try_get::<sqlx::types::Json<Vec<String>>, _>("group_names").map_err(|_| AdminError::internal())?,
                "max_uses": row.try_get::<i64, _>("max_uses").map_err(|_| AdminError::internal())?,
                "use_count": row.try_get::<i64, _>("use_count").map_err(|_| AdminError::internal())?,
                "pending_count": row.try_get::<i64, _>("pending_count").map_err(|_| AdminError::internal())?,
                "created_at": row.try_get::<i64, _>("created_at").map_err(|_| AdminError::internal())?,
                "expires_at": row.try_get::<i64, _>("expires_at").map_err(|_| AdminError::internal())?,
                "revoked": row.try_get::<Option<i64>, _>("revoked_at").map_err(|_| AdminError::internal())?.is_some(),
            }))
        })
        .collect::<Result<Vec<_>, AdminError>>()?;
    Ok(Json(Value::Array(invitations)))
}

async fn create_invitation(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<CreateInvitation>,
) -> Result<Json<CreatedInvitation>, AdminError> {
    let _admin = require_admin(&state, &headers, true).await?;
    let label = input.label.trim();
    if label.is_empty() || label.len() > 80 {
        return Err(AdminError::bad_request("invalid invitation label"));
    }
    if !(1..=500).contains(&input.max_uses) {
        return Err(AdminError::bad_request(
            "user limit must be between 1 and 500",
        ));
    }
    let unit_seconds = match input.expires_unit.as_str() {
        "seconds" => 1,
        "minutes" => 60,
        "hours" => 60 * 60,
        "days" => 24 * 60 * 60,
        "years" => 365 * 24 * 60 * 60,
        _ => return Err(AdminError::bad_request("invalid expiry unit")),
    };
    let expires_in_seconds = input
        .expires_in
        .checked_mul(unit_seconds)
        .filter(|duration| *duration > 0 && *duration <= MAX_INVITATION_SECONDS)
        .ok_or_else(|| AdminError::bad_request("expiry must be between 1 second and 10 years"))?;
    let email = input
        .email
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    if email.is_some_and(|value| value.len() > 320 || !value.contains('@')) {
        return Err(AdminError::bad_request("invalid email"));
    }
    if email.is_some() && input.max_uses != 1 {
        return Err(AdminError::bad_request(
            "email invitations can only be used once",
        ));
    }

    let mut groups = input.groups;
    groups.sort();
    groups.dedup();
    let mut transaction = state
        .database
        .pool
        .begin()
        .await
        .map_err(|_| AdminError::internal())?;
    if let Some(email) = email {
        let already_used: bool =
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM users WHERE email = ?)")
                .bind(email)
                .fetch_one(&mut *transaction)
                .await
                .map_err(|_| AdminError::internal())?;
        if already_used {
            return Err(AdminError::conflict("email already belongs to an account"));
        }
    }
    resolve_group_ids(&mut transaction, &groups).await?;

    let id = Uuid::new_v4().to_string();
    let token = random_secret();
    let now = unix_now();
    let expires_at = now + expires_in_seconds;
    sqlx::query("INSERT INTO invitation_links (id, token_hash, label, email, group_names, max_uses, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
        .bind(&id)
        .bind(digest(&token))
        .bind(label)
        .bind(email)
        .bind(serde_json::to_string(&groups).map_err(|_| AdminError::internal())?)
        .bind(input.max_uses)
        .bind(now)
        .bind(expires_at)
        .execute(&mut *transaction)
        .await
        .map_err(|_| AdminError::internal())?;
    transaction
        .commit()
        .await
        .map_err(|_| AdminError::internal())?;

    Ok(Json(CreatedInvitation {
        id,
        enrollment_url: format!("{}/?enroll={token}", state.config.issuer()),
        expires_at,
    }))
}

async fn revoke_invitation(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<StatusCode, AdminError> {
    let _admin = require_admin(&state, &headers, true).await?;
    let result = sqlx::query(
        "UPDATE invitation_links SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
    )
    .bind(unix_now())
    .bind(id)
    .execute(&state.database.pool)
    .await
    .map_err(|_| AdminError::internal())?;
    if result.rows_affected() == 0 {
        return Err(AdminError::conflict(
            "invitation is already revoked or unavailable",
        ));
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn delete_invitation(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<StatusCode, AdminError> {
    let _admin = require_admin(&state, &headers, true).await?;
    let mut transaction = state
        .database
        .pool
        .begin()
        .await
        .map_err(|_| AdminError::internal())?;
    // Remove incomplete accounts before the invitation FK is set to NULL.
    // Otherwise they become indistinguishable from bootstrap accounts and can
    // finish enrollment after their invitation has been deleted.
    sqlx::query("DELETE FROM users WHERE invitation_link_id = ? AND NOT EXISTS (SELECT 1 FROM passkeys WHERE passkeys.user_id = users.id)")
        .bind(&id)
        .execute(&mut *transaction)
        .await
        .map_err(|_| AdminError::internal())?;
    let result = sqlx::query("DELETE FROM invitation_links WHERE id = ?")
        .bind(id)
        .execute(&mut *transaction)
        .await
        .map_err(|_| AdminError::internal())?;
    if result.rows_affected() == 0 {
        return Err(AdminError::invitation_not_found());
    }
    transaction
        .commit()
        .await
        .map_err(|_| AdminError::internal())?;
    Ok(StatusCode::NO_CONTENT)
}

async fn list_groups(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, AdminError> {
    let _admin = require_admin(&state, &headers, false).await?;
    // Aggregate counts before joining claims so each member is counted once.
    let rows = sqlx::query(
        "SELECT g.id, g.name, g.display_name, COALESCE(m.member_count, 0) AS member_count,
            (SELECT json_group_array(json_object(
                'claim_name', claim_name, 'claim_value', json(claim_value), 'required_scope', required_scope
            )) FROM (
                SELECT claim_name, claim_value, required_scope FROM group_claim_mappings
                WHERE group_id = g.id ORDER BY claim_name
            )) AS claims
         FROM groups g LEFT JOIN (
             SELECT ug.group_id, COUNT(*) AS member_count FROM user_groups ug
             JOIN users u ON u.id = ug.user_id WHERE u.invitation_link_id IS NULL GROUP BY ug.group_id
         ) m ON m.group_id = g.id ORDER BY g.name",
    )
    .fetch_all(&state.database.pool)
    .await
    .map_err(|_| AdminError::internal())?;
    let mut groups = Vec::with_capacity(rows.len());
    for row in rows {
        groups.push(serde_json::json!({
            "id": row.try_get::<String, _>("id").map_err(|_| AdminError::internal())?,
            "name": row.try_get::<String, _>("name").map_err(|_| AdminError::internal())?,
            "display_name": row.try_get::<String, _>("display_name").map_err(|_| AdminError::internal())?,
            "member_count": row.try_get::<i64, _>("member_count").map_err(|_| AdminError::internal())?,
            "claims": row.try_get::<sqlx::types::Json<Vec<Value>>, _>("claims").map_err(|_| AdminError::internal())?,
        }));
    }
    Ok(Json(Value::Array(groups)))
}

async fn update_group_members(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(group_id): Path<String>,
    Json(mut input): Json<UpdateGroupMembers>,
) -> Result<StatusCode, AdminError> {
    let _admin = require_admin(&state, &headers, true).await?;
    input.users.sort();
    input.users.dedup();

    let mut transaction = state
        .database
        .pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(|_| AdminError::internal())?;
    let group_exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM groups WHERE id = ?)")
        .bind(&group_id)
        .fetch_one(&mut *transaction)
        .await
        .map_err(|_| AdminError::internal())?;
    if !group_exists {
        return Err(AdminError::group_not_found());
    }

    // The directory excludes pending accounts. Replacing the visible members
    // must preserve the group assignments reserved by unfinished invitations.
    let current_user_ids: Vec<String> = sqlx::query_scalar(
        "SELECT ug.user_id FROM user_groups ug JOIN users u ON u.id = ug.user_id
         WHERE ug.group_id = ? AND u.invitation_link_id IS NULL ORDER BY ug.user_id",
    )
    .bind(&group_id)
    .fetch_all(&mut *transaction)
    .await
    .map_err(|_| AdminError::internal())?;
    if let Some(mut expected) = input.expected_users {
        expected.sort();
        expected.dedup();
        if expected != current_user_ids {
            return Err(AdminError::conflict(
                "The members of this group have changed. Reload members and review your changes.",
            ));
        }
    }

    let valid_users: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM users WHERE invitation_link_id IS NULL
         AND id IN (SELECT value FROM json_each(?))",
    )
    .bind(sqlx::types::Json(&input.users))
    .fetch_one(&mut *transaction)
    .await
    .map_err(|_| AdminError::internal())?;
    if valid_users != input.users.len() as i64 {
        return Err(AdminError::bad_request("unknown user"));
    }
    let removed = membership_difference(&current_user_ids, &input.users);
    let added = membership_difference(&input.users, &current_user_ids);
    if !removed.is_empty() {
        sqlx::query("DELETE FROM user_groups WHERE group_id = ? AND user_id IN (SELECT value FROM json_each(?))")
            .bind(&group_id)
            .bind(sqlx::types::Json(removed))
            .execute(&mut *transaction)
            .await
            .map_err(|_| AdminError::internal())?;
    }
    if !added.is_empty() {
        sqlx::query("INSERT INTO user_groups (user_id, group_id, created_at) SELECT value, ?, ? FROM json_each(?)")
            .bind(&group_id)
            .bind(unix_now())
            .bind(sqlx::types::Json(added))
            .execute(&mut *transaction)
            .await
            .map_err(|_| AdminError::internal())?;
    }
    transaction
        .commit()
        .await
        .map_err(|_| AdminError::internal())?;
    Ok(StatusCode::NO_CONTENT)
}

async fn create_group(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<CreateGroup>,
) -> Result<Json<Value>, AdminError> {
    let _admin = require_admin(&state, &headers, true).await?;
    let name =
        normalize_name(&input.name).ok_or_else(|| AdminError::bad_request("invalid group name"))?;
    let display_name = input.display_name.trim();
    if display_name.is_empty() || display_name.len() > 120 {
        return Err(AdminError::bad_request("invalid group display name"));
    }
    validate_group_claims(&input.claims)?;
    let id = Uuid::new_v4().to_string();
    let mut transaction = state
        .database
        .pool
        .begin()
        .await
        .map_err(|_| AdminError::internal())?;
    sqlx::query("INSERT INTO groups (id, name, display_name, created_at) VALUES (?, ?, ?, ?)")
        .bind(&id)
        .bind(&name)
        .bind(display_name)
        .bind(unix_now())
        .execute(&mut *transaction)
        .await
        .map_err(|_| AdminError::conflict("group already exists"))?;
    for claim in input.claims {
        let value =
            serde_json::to_string(&claim.claim_value).map_err(|_| AdminError::internal())?;
        sqlx::query("INSERT INTO group_claim_mappings (group_id, claim_name, claim_value, required_scope) VALUES (?, ?, ?, ?)")
            .bind(&id)
            .bind(claim.claim_name)
            .bind(value)
            .bind(claim.required_scope)
            .execute(&mut *transaction)
            .await
            .map_err(|_| AdminError::internal())?;
    }
    transaction
        .commit()
        .await
        .map_err(|_| AdminError::internal())?;
    Ok(Json(
        serde_json::json!({ "id": id, "name": name, "display_name": display_name }),
    ))
}

async fn update_group(
    State(state): State<AppState>,
    Path(group_id): Path<String>,
    headers: HeaderMap,
    Json(input): Json<UpdateGroup>,
) -> Result<StatusCode, AdminError> {
    let _admin = require_admin(&state, &headers, true).await?;
    let display_name = input.display_name.trim();
    if display_name.is_empty() || display_name.len() > 120 {
        return Err(AdminError::bad_request("invalid group display name"));
    }
    validate_group_claims(&input.claims)?;

    let mut transaction = state
        .database
        .pool
        .begin()
        .await
        .map_err(|_| AdminError::internal())?;
    let exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM groups WHERE id = ?)")
        .bind(&group_id)
        .fetch_one(&mut *transaction)
        .await
        .map_err(|_| AdminError::internal())?;
    if !exists {
        return Err(AdminError(StatusCode::NOT_FOUND, "group not found"));
    }
    sqlx::query("UPDATE groups SET display_name = ? WHERE id = ?")
        .bind(display_name)
        .bind(&group_id)
        .execute(&mut *transaction)
        .await
        .map_err(|_| AdminError::internal())?;
    sqlx::query("DELETE FROM group_claim_mappings WHERE group_id = ?")
        .bind(&group_id)
        .execute(&mut *transaction)
        .await
        .map_err(|_| AdminError::internal())?;
    for claim in input.claims {
        let value =
            serde_json::to_string(&claim.claim_value).map_err(|_| AdminError::internal())?;
        sqlx::query("INSERT INTO group_claim_mappings (group_id, claim_name, claim_value, required_scope) VALUES (?, ?, ?, ?)")
            .bind(&group_id)
            .bind(claim.claim_name)
            .bind(value)
            .bind(claim.required_scope)
            .execute(&mut *transaction)
            .await
            .map_err(|_| AdminError::internal())?;
    }
    transaction
        .commit()
        .await
        .map_err(|_| AdminError::internal())?;
    Ok(StatusCode::NO_CONTENT)
}

async fn delete_group(
    State(state): State<AppState>,
    Path(group_id): Path<String>,
    headers: HeaderMap,
) -> Result<StatusCode, AdminError> {
    let _admin = require_admin(&state, &headers, true).await?;
    let mut transaction = state
        .database
        .pool
        .begin()
        .await
        .map_err(|_| AdminError::internal())?;

    let group_name: Option<String> = sqlx::query_scalar("SELECT name FROM groups WHERE id = ?")
        .bind(&group_id)
        .fetch_optional(&mut *transaction)
        .await
        .map_err(|_| AdminError::internal())?;
    let group_name = group_name.ok_or_else(AdminError::group_not_found)?;

    let used_by_client: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM client_allowed_groups WHERE group_id = ?)")
            .bind(&group_id)
            .fetch_one(&mut *transaction)
            .await
            .map_err(|_| AdminError::internal())?;
    if used_by_client {
        return Err(AdminError::conflict(
            "group is assigned to a client; remove it from client access policies first",
        ));
    }

    let used_by_user_claim: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM user_claim_included_groups WHERE group_id = ?)",
    )
    .bind(&group_id)
    .fetch_one(&mut *transaction)
    .await
    .map_err(|_| AdminError::internal())?;
    if used_by_user_claim {
        return Err(AdminError::conflict(
            "group is used by user claim filters; remove it from those claims first",
        ));
    }

    // Invitation links store group names rather than foreign keys. Remove the
    // deleted name so an old invitation cannot assign a newly-created group
    // with the same name in the future.
    let invitations = sqlx::query("SELECT id, group_names FROM invitation_links")
        .fetch_all(&mut *transaction)
        .await
        .map_err(|_| AdminError::internal())?;
    for invitation in invitations {
        let invitation_id: String = invitation
            .try_get("id")
            .map_err(|_| AdminError::internal())?;
        let group_names_json: String = invitation
            .try_get("group_names")
            .map_err(|_| AdminError::internal())?;
        let mut group_names: Vec<String> =
            serde_json::from_str(&group_names_json).map_err(|_| AdminError::internal())?;
        let original_len = group_names.len();
        group_names.retain(|name| name != &group_name);
        if group_names.len() != original_len {
            let group_names_json =
                serde_json::to_string(&group_names).map_err(|_| AdminError::internal())?;
            sqlx::query("UPDATE invitation_links SET group_names = ? WHERE id = ?")
                .bind(group_names_json)
                .bind(invitation_id)
                .execute(&mut *transaction)
                .await
                .map_err(|_| AdminError::internal())?;
        }
    }

    let result = sqlx::query("DELETE FROM groups WHERE id = ?")
        .bind(&group_id)
        .execute(&mut *transaction)
        .await
        .map_err(|_| AdminError::internal())?;
    if result.rows_affected() == 0 {
        return Err(AdminError::group_not_found());
    }
    transaction
        .commit()
        .await
        .map_err(|_| AdminError::internal())?;
    Ok(StatusCode::NO_CONTENT)
}

async fn list_clients(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, AdminError> {
    let _admin = require_admin(&state, &headers, false).await?;
    // Read a consistent snapshot with a fixed number of queries, rather than
    // fetching each client's collections separately.
    let mut transaction = state
        .database
        .pool
        .begin()
        .await
        .map_err(|_| AdminError::internal())?;
    let rows = sqlx::query("SELECT c.client_id, c.name, c.client_type, c.token_endpoint_auth_method, c.pkce_policy, c.enabled, COALESCE(u.user_count, 0) AS user_count FROM oidc_clients c LEFT JOIN (SELECT client_id, COUNT(*) AS user_count FROM client_users GROUP BY client_id) u ON u.client_id = c.client_id ORDER BY c.name, c.client_id")
        .fetch_all(&mut *transaction).await.map_err(|_| AdminError::internal())?;
    let related = sqlx::query("SELECT client_id, 'redirect_uris' AS kind, uri AS value FROM client_redirect_uris UNION ALL SELECT client_id, 'post_logout_redirect_uris', uri FROM client_post_logout_uris UNION ALL SELECT client_id, 'scopes', scope FROM client_scopes UNION ALL SELECT cg.client_id, 'allowed_groups', g.name FROM client_allowed_groups cg JOIN groups g ON g.id = cg.group_id ORDER BY client_id, kind, value")
        .fetch_all(&mut *transaction).await.map_err(|_| AdminError::internal())?;
    let claim_rows = sqlx::query("SELECT client_id, claim_name, user_attribute_path, required_scope FROM client_claim_mappings ORDER BY client_id, claim_name")
        .fetch_all(&mut *transaction).await.map_err(|_| AdminError::internal())?;
    transaction
        .commit()
        .await
        .map_err(|_| AdminError::internal())?;

    let mut collections: std::collections::HashMap<
        String,
        std::collections::HashMap<String, Vec<Value>>,
    > = std::collections::HashMap::new();
    for row in related {
        let client_id: String = row
            .try_get("client_id")
            .map_err(|_| AdminError::internal())?;
        let kind: String = row.try_get("kind").map_err(|_| AdminError::internal())?;
        let value: String = row.try_get("value").map_err(|_| AdminError::internal())?;
        collections
            .entry(client_id)
            .or_default()
            .entry(kind)
            .or_default()
            .push(Value::String(value));
    }
    for row in claim_rows {
        let client_id: String = row
            .try_get("client_id")
            .map_err(|_| AdminError::internal())?;
        collections.entry(client_id).or_default().entry("claims".into()).or_default().push(serde_json::json!({
            "claim_name": row.try_get::<String, _>("claim_name").map_err(|_| AdminError::internal())?,
            "user_attribute_path": row.try_get::<String, _>("user_attribute_path").map_err(|_| AdminError::internal())?,
            "required_scope": row.try_get::<Option<String>, _>("required_scope").map_err(|_| AdminError::internal())?,
        }));
    }
    let mut clients = Vec::with_capacity(rows.len());
    for row in rows {
        let client_id: String = row
            .try_get("client_id")
            .map_err(|_| AdminError::internal())?;
        let mut related = collections.remove(&client_id).unwrap_or_default();
        clients.push(serde_json::json!({
            "client_id": client_id,
            "name": row.try_get::<String, _>("name").map_err(|_| AdminError::internal())?,
            "client_type": row.try_get::<String, _>("client_type").map_err(|_| AdminError::internal())?,
            "token_endpoint_auth_method": row.try_get::<String, _>("token_endpoint_auth_method").map_err(|_| AdminError::internal())?,
            "pkce_policy": row.try_get::<String, _>("pkce_policy").map_err(|_| AdminError::internal())?,
            "enabled": row.try_get::<bool, _>("enabled").map_err(|_| AdminError::internal())?,
            "redirect_uris": related.remove("redirect_uris").unwrap_or_default(),
            "post_logout_redirect_uris": related.remove("post_logout_redirect_uris").unwrap_or_default(),
            "scopes": related.remove("scopes").unwrap_or_default(),
            "allowed_groups": related.remove("allowed_groups").unwrap_or_default(),
            "claims": related.remove("claims").unwrap_or_default(),
            "user_count": row.try_get::<i64, _>("user_count").map_err(|_| AdminError::internal())?,
        }));
    }
    Ok(Json(Value::Array(clients)))
}

async fn create_client(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<CreateClient>,
) -> Result<Json<Value>, AdminError> {
    let _admin = require_admin(&state, &headers, true).await?;
    let name = input.name.trim();
    if name.is_empty() || name.len() > 120 {
        return Err(AdminError::bad_request("invalid client name"));
    }
    if !matches!(input.client_type.as_str(), "public" | "confidential") {
        return Err(AdminError::bad_request("invalid client type"));
    }
    let default_auth_method = match input.client_type.as_str() {
        "public" => "none",
        "confidential" => "client_secret_post",
        _ => unreachable!(),
    };
    let auth_method = input
        .token_endpoint_auth_method
        .as_deref()
        .unwrap_or(default_auth_method);
    let expected_client_type = match auth_method {
        "none" => "public",
        "client_secret_basic" | "client_secret_post" => "confidential",
        _ => {
            return Err(AdminError::bad_request(
                "invalid token endpoint authentication method",
            ));
        }
    };
    if input.client_type != expected_client_type {
        return Err(AdminError::bad_request(
            "client authentication method does not match client type",
        ));
    }
    let default_pkce_policy = if input.client_type == "public" {
        "required"
    } else {
        "optional"
    };
    let pkce_policy = input.pkce_policy.as_deref().unwrap_or(default_pkce_policy);
    if !matches!(pkce_policy, "required" | "optional")
        || (input.client_type == "public" && pkce_policy != "required")
    {
        return Err(AdminError::bad_request(
            "public clients require PKCE; confidential clients support required or optional PKCE",
        ));
    }
    if input.redirect_uris.is_empty() || input.redirect_uris.len() > 50 {
        return Err(AdminError::bad_request(
            "at least one redirect URI is required",
        ));
    }
    if input
        .redirect_uris
        .iter()
        .any(|uri| !valid_registered_uri(uri))
        || input
            .post_logout_redirect_uris
            .iter()
            .any(|uri| !valid_registered_uri(uri))
    {
        return Err(AdminError::bad_request(
            "redirect URIs must be absolute, fragment-free and use HTTPS (HTTP is allowed for loopback development)",
        ));
    }
    let mut scopes = input.scopes;
    if scopes.is_empty() {
        scopes.push("openid".to_owned());
    }
    if !scopes.iter().any(|scope| scope == "openid")
        || scopes.iter().any(|scope| !crate::scopes::supported(scope))
    {
        return Err(AdminError::bad_request(
            "client scopes must include openid and use supported scopes",
        ));
    }
    scopes.sort();
    scopes.dedup();
    let mut transaction = state
        .database
        .pool
        .begin()
        .await
        .map_err(|_| AdminError::internal())?;
    let client_id = Uuid::new_v4().to_string();
    let secret = (input.client_type == "confidential").then(random_secret);
    let secret_hash = secret
        .as_deref()
        .map(|value| URL_SAFE_NO_PAD.encode(Sha256::digest(value.as_bytes())));
    sqlx::query("INSERT INTO oidc_clients (client_id, client_secret_hash, client_type, token_endpoint_auth_method, pkce_policy, name, enabled, created_at) VALUES (?, ?, ?, ?, ?, ?, 1, ?)")
        .bind(&client_id)
        .bind(secret_hash)
        .bind(&input.client_type)
        .bind(auth_method)
        .bind(pkce_policy)
        .bind(name)
        .bind(unix_now())
        .execute(&mut *transaction)
        .await
        .map_err(|_| AdminError::internal())?;
    for uri in input.redirect_uris {
        sqlx::query("INSERT INTO client_redirect_uris (client_id, uri) VALUES (?, ?)")
            .bind(&client_id)
            .bind(uri)
            .execute(&mut *transaction)
            .await
            .map_err(|_| AdminError::internal())?;
    }
    for uri in input.post_logout_redirect_uris {
        sqlx::query("INSERT INTO client_post_logout_uris (client_id, uri) VALUES (?, ?)")
            .bind(&client_id)
            .bind(uri)
            .execute(&mut *transaction)
            .await
            .map_err(|_| AdminError::internal())?;
    }
    for scope in &scopes {
        sqlx::query("INSERT INTO client_scopes (client_id, scope) VALUES (?, ?)")
            .bind(&client_id)
            .bind(scope)
            .execute(&mut *transaction)
            .await
            .map_err(|_| AdminError::internal())?;
    }
    for group_name in &input.allowed_groups {
        let group_id: Option<String> = sqlx::query_scalar("SELECT id FROM groups WHERE name = ?")
            .bind(group_name)
            .fetch_optional(&mut *transaction)
            .await
            .map_err(|_| AdminError::internal())?;
        let Some(group_id) = group_id else {
            return Err(AdminError::bad_request("unknown allowed group"));
        };
        sqlx::query("INSERT INTO client_allowed_groups (client_id, group_id) VALUES (?, ?)")
            .bind(&client_id)
            .bind(group_id)
            .execute(&mut *transaction)
            .await
            .map_err(|_| AdminError::internal())?;
    }
    let mut seen_claims = std::collections::HashSet::new();
    for claim in input.claims {
        if !valid_claim_name(&claim.claim_name)
            || !seen_claims.insert(claim.claim_name.clone())
            || !valid_json_pointer(&claim.user_attribute_path)
        {
            return Err(AdminError::bad_request(
                "invalid or duplicate custom claim mapping",
            ));
        }
        if claim
            .required_scope
            .as_ref()
            .is_some_and(|scope| !scopes.contains(scope))
        {
            return Err(AdminError::bad_request(
                "claim scope is not enabled for this client",
            ));
        }
        sqlx::query("INSERT INTO client_claim_mappings (client_id, claim_name, user_attribute_path, required_scope) VALUES (?, ?, ?, ?)")
            .bind(&client_id).bind(claim.claim_name).bind(claim.user_attribute_path).bind(claim.required_scope)
            .execute(&mut *transaction).await.map_err(|_| AdminError::internal())?;
    }
    transaction
        .commit()
        .await
        .map_err(|_| AdminError::internal())?;
    Ok(Json(serde_json::json!({
        "client_id": client_id,
        "client_secret": secret,
        "name": name,
        "client_type": input.client_type,
        "token_endpoint_auth_method": auth_method,
        "pkce_policy": pkce_policy,
        "scopes": scopes,
    })))
}

async fn update_client(
    State(state): State<AppState>,
    Path(client_id): Path<String>,
    headers: HeaderMap,
    Json(input): Json<UpdateClient>,
) -> Result<Json<Value>, AdminError> {
    let _admin = require_admin(&state, &headers, true).await?;
    let name = input.name.trim();
    if name.is_empty() || name.len() > 120 {
        return Err(AdminError::bad_request("invalid client name"));
    }
    if input.redirect_uris.is_empty() || input.redirect_uris.len() > 50 {
        return Err(AdminError::bad_request(
            "at least one redirect URI is required",
        ));
    }
    if input
        .redirect_uris
        .iter()
        .chain(input.post_logout_redirect_uris.iter())
        .any(|uri| !valid_registered_uri(uri))
    {
        return Err(AdminError::bad_request(
            "redirect URIs must be absolute, fragment-free and use HTTPS (HTTP is allowed for loopback development)",
        ));
    }
    let mut scopes = input.scopes;
    if scopes.is_empty() {
        scopes.push("openid".to_owned());
    }
    if !scopes.iter().any(|scope| scope == "openid")
        || scopes.iter().any(|scope| !crate::scopes::supported(scope))
    {
        return Err(AdminError::bad_request(
            "client scopes must include openid and use supported scopes",
        ));
    }
    scopes.sort();
    scopes.dedup();
    let mut seen_claims = std::collections::HashSet::new();
    for claim in &input.claims {
        if !valid_claim_name(&claim.claim_name)
            || !seen_claims.insert(claim.claim_name.clone())
            || !valid_json_pointer(&claim.user_attribute_path)
        {
            return Err(AdminError::bad_request(
                "invalid or duplicate custom claim mapping",
            ));
        }
        if claim
            .required_scope
            .as_ref()
            .is_some_and(|scope| !scopes.contains(scope))
        {
            return Err(AdminError::bad_request(
                "claim scope is not enabled for this client",
            ));
        }
    }

    let mut transaction = state
        .database
        .pool
        .begin()
        .await
        .map_err(|_| AdminError::internal())?;
    let existing_client = sqlx::query(
        "SELECT client_type, token_endpoint_auth_method, pkce_policy, client_secret_hash FROM oidc_clients WHERE client_id = ?",
    )
    .bind(&client_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|_| AdminError::internal())?
    .ok_or_else(AdminError::not_found)?;
    let client_type: String = existing_client
        .try_get("client_type")
        .map_err(|_| AdminError::internal())?;
    let current_auth_method: String = existing_client
        .try_get("token_endpoint_auth_method")
        .map_err(|_| AdminError::internal())?;
    let current_pkce_policy: String = existing_client
        .try_get("pkce_policy")
        .map_err(|_| AdminError::internal())?;
    let current_secret_hash: Option<String> = existing_client
        .try_get("client_secret_hash")
        .map_err(|_| AdminError::internal())?;
    let auth_method = input
        .token_endpoint_auth_method
        .as_deref()
        .unwrap_or(&current_auth_method);
    let expected_client_type = match auth_method {
        "none" => "public",
        "client_secret_basic" | "client_secret_post" => "confidential",
        _ => {
            return Err(AdminError::bad_request(
                "invalid token endpoint authentication method",
            ));
        }
    };
    let pkce_policy = input.pkce_policy.as_deref().unwrap_or(&current_pkce_policy);
    if !matches!(pkce_policy, "required" | "optional")
        || (expected_client_type == "public" && pkce_policy != "required")
    {
        return Err(AdminError::bad_request(
            "public clients require PKCE; confidential clients support required or optional PKCE",
        ));
    }
    let new_secret = if client_type == "public" && expected_client_type == "confidential" {
        Some(random_secret())
    } else {
        None
    };
    let new_secret_hash = if expected_client_type == "public" {
        None
    } else if let Some(secret) = new_secret.as_deref() {
        Some(URL_SAFE_NO_PAD.encode(Sha256::digest(secret.as_bytes())))
    } else {
        current_secret_hash
    };
    sqlx::query("UPDATE oidc_clients SET name = ?, enabled = ?, client_type = ?, client_secret_hash = ?, token_endpoint_auth_method = ?, pkce_policy = ? WHERE client_id = ?")
        .bind(name)
        .bind(input.enabled)
        .bind(expected_client_type)
        .bind(new_secret_hash)
        .bind(auth_method)
        .bind(pkce_policy)
        .bind(&client_id)
        .execute(&mut *transaction)
        .await
        .map_err(|_| AdminError::internal())?;

    for query in [
        "DELETE FROM client_redirect_uris WHERE client_id = ?",
        "DELETE FROM client_post_logout_uris WHERE client_id = ?",
        "DELETE FROM client_scopes WHERE client_id = ?",
        "DELETE FROM client_allowed_groups WHERE client_id = ?",
        "DELETE FROM client_claim_mappings WHERE client_id = ?",
    ] {
        sqlx::query(query)
            .bind(&client_id)
            .execute(&mut *transaction)
            .await
            .map_err(|_| AdminError::internal())?;
    }
    for uri in input.redirect_uris {
        sqlx::query("INSERT INTO client_redirect_uris (client_id, uri) VALUES (?, ?)")
            .bind(&client_id)
            .bind(uri)
            .execute(&mut *transaction)
            .await
            .map_err(|_| AdminError::bad_request("duplicate redirect URI"))?;
    }
    for uri in input.post_logout_redirect_uris {
        sqlx::query("INSERT INTO client_post_logout_uris (client_id, uri) VALUES (?, ?)")
            .bind(&client_id)
            .bind(uri)
            .execute(&mut *transaction)
            .await
            .map_err(|_| AdminError::bad_request("duplicate post-logout redirect URI"))?;
    }
    for scope in &scopes {
        sqlx::query("INSERT INTO client_scopes (client_id, scope) VALUES (?, ?)")
            .bind(&client_id)
            .bind(scope)
            .execute(&mut *transaction)
            .await
            .map_err(|_| AdminError::internal())?;
    }
    for group_name in &input.allowed_groups {
        let group_id: Option<String> = sqlx::query_scalar("SELECT id FROM groups WHERE name = ?")
            .bind(group_name)
            .fetch_optional(&mut *transaction)
            .await
            .map_err(|_| AdminError::internal())?;
        let Some(group_id) = group_id else {
            return Err(AdminError::bad_request("unknown allowed group"));
        };
        sqlx::query("INSERT INTO client_allowed_groups (client_id, group_id) VALUES (?, ?)")
            .bind(&client_id)
            .bind(group_id)
            .execute(&mut *transaction)
            .await
            .map_err(|_| AdminError::internal())?;
    }
    for claim in input.claims {
        sqlx::query("INSERT INTO client_claim_mappings (client_id, claim_name, user_attribute_path, required_scope) VALUES (?, ?, ?, ?)")
            .bind(&client_id)
            .bind(claim.claim_name)
            .bind(claim.user_attribute_path)
            .bind(claim.required_scope)
            .execute(&mut *transaction)
            .await
            .map_err(|_| AdminError::internal())?;
    }
    transaction
        .commit()
        .await
        .map_err(|_| AdminError::internal())?;
    Ok(Json(serde_json::json!({
        "client_id": client_id,
        "client_secret": new_secret,
        "name": name,
        "client_type": expected_client_type,
        "token_endpoint_auth_method": auth_method,
        "pkce_policy": pkce_policy,
        "scopes": scopes,
    })))
}

async fn delete_client(
    State(state): State<AppState>,
    Path(client_id): Path<String>,
    headers: HeaderMap,
) -> Result<StatusCode, AdminError> {
    let _admin = require_admin(&state, &headers, true).await?;
    let result = sqlx::query("DELETE FROM oidc_clients WHERE client_id = ?")
        .bind(client_id)
        .execute(&state.database.pool)
        .await
        .map_err(|_| AdminError::internal())?;
    if result.rows_affected() == 0 {
        return Err(AdminError::not_found());
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn list_signing_keys(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, AdminError> {
    let _admin = require_admin(&state, &headers, false).await?;
    let rows = sqlx::query("SELECT kid, algorithm, status, created_at, retire_after FROM signing_keys ORDER BY created_at DESC")
        .fetch_all(&state.database.pool)
        .await
        .map_err(|_| AdminError::internal())?;
    let keys = rows.into_iter().map(|row| {
        Ok(serde_json::json!({
            "kid": row.try_get::<String, _>("kid").map_err(|_| AdminError::internal())?,
            "algorithm": row.try_get::<String, _>("algorithm").map_err(|_| AdminError::internal())?,
            "status": row.try_get::<String, _>("status").map_err(|_| AdminError::internal())?,
            "created_at": row.try_get::<i64, _>("created_at").map_err(|_| AdminError::internal())?,
            "retire_after": row.try_get::<Option<i64>, _>("retire_after").map_err(|_| AdminError::internal())?,
        }))
    }).collect::<Result<Vec<_>, AdminError>>()?;
    Ok(Json(Value::Array(keys)))
}

async fn rotate_signing_key(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, AdminError> {
    let _admin = require_admin(&state, &headers, true).await?;
    let kid = state
        .signing_keys
        .rotate(unix_now())
        .await
        .map_err(|error| {
            tracing::error!(%error, "signing key rotation failed");
            AdminError::internal()
        })?;
    Ok(Json(serde_json::json!({ "kid": kid, "status": "active" })))
}

async fn validate_invitation(
    State(state): State<AppState>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    Json(input): Json<ConsumeInvitation>,
) -> Result<Response, AdminError> {
    if !origin_is_valid(&headers, &state.config) {
        return Err(AdminError::forbidden());
    }
    let source = source_ip(
        peer.map(|Extension(ConnectInfo(address))| address),
        &headers,
        &state.config,
    );
    if !crate::http::allow_anonymous_state_creation(&state, "validate_invitation", source, 10, 300)
        .await
        .map_err(|_| AdminError::internal())?
    {
        return Err(AdminError::rate_limited());
    }
    let (valid, in_progress, resumable) = if (32..=128).contains(&input.token.len()) {
        let now = unix_now();
        // A full invitation can have reservations in several browsers. Only
        // resume the setup session that belongs to this particular link.
        let setup_user = load_session(&headers, &state.database)
            .await
            .map_err(|_| AdminError::internal())?
            .filter(|session| session.setup_only)
            .map(|session| session.user_id);
        sqlx::query_as::<_, (bool, bool, bool)>(
            "SELECT EXISTS(
                SELECT 1 FROM invitation_links
                WHERE token_hash = ?1 AND revoked_at IS NULL AND expires_at > ?2
                    AND use_count + (SELECT COUNT(*) FROM users WHERE users.invitation_link_id = invitation_links.id AND users.invitation_reserved_until > ?2) < max_uses
            ) OR EXISTS(
                SELECT 1 FROM enrollment_invitations
                WHERE token_hash = ?1 AND consumed_at IS NULL AND expires_at > ?2
                    AND EXISTS (SELECT 1 FROM users WHERE users.id = enrollment_invitations.user_id AND users.disabled_at IS NULL)
                    AND NOT EXISTS (SELECT 1 FROM passkeys WHERE passkeys.user_id = enrollment_invitations.user_id)
            ), EXISTS(
                SELECT 1 FROM invitation_links
                WHERE token_hash = ?1 AND revoked_at IS NULL AND expires_at > ?2
                    AND use_count < max_uses
                    AND use_count + (SELECT COUNT(*) FROM users WHERE users.invitation_link_id = invitation_links.id AND users.invitation_reserved_until > ?2) >= max_uses
            ), EXISTS(
                SELECT 1 FROM users u JOIN invitation_links i ON i.id = u.invitation_link_id
                WHERE u.id = ?3 AND i.token_hash = ?1 AND i.revoked_at IS NULL
                    AND i.expires_at > ?2 AND u.invitation_reserved_until > ?2
            ) OR EXISTS(
                SELECT 1 FROM enrollment_invitations
                WHERE user_id = ?3 AND token_hash = ?1 AND consumed_at IS NOT NULL AND expires_at > ?2
            )",
        )
        .bind(digest(&input.token))
        .bind(now)
        .bind(setup_user)
        .fetch_one(&state.database.pool)
        .await
        .map_err(|_| AdminError::internal())?
    } else {
        (false, false, false)
    };
    if !valid && !in_progress && !resumable {
        tracing::warn!(
            endpoint = "/api/invitations/validate",
            token_length = input.token.len(),
            token_length_valid = (32..=128).contains(&input.token.len()),
            "invitation is invalid, expired, revoked, or unavailable"
        );
    }
    Ok(Json(InvitationValidation {
        valid,
        in_progress,
        resumable,
    })
    .into_response())
}

async fn consume_invitation(
    State(state): State<AppState>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    Json(input): Json<ConsumeInvitation>,
) -> Result<Response, AdminError> {
    if !origin_is_valid(&headers, &state.config) {
        return Err(AdminError::forbidden());
    }
    let _slot = try_anonymous_state_slot().ok_or_else(AdminError::rate_limited)?;
    let source = source_ip(
        peer.map(|Extension(ConnectInfo(address))| address),
        &headers,
        &state.config,
    );
    if !crate::http::allow_anonymous_state_creation(&state, "consume_invitation", source, 10, 300)
        .await
        .map_err(|_| AdminError::internal())?
    {
        return Err(AdminError::rate_limited());
    }
    if input.token.len() < 32 || input.token.len() > 128 {
        return Err(AdminError::unauthorized());
    }
    let now = unix_now();
    let token_hash = digest(&input.token);
    let mut transaction = state
        .database
        .pool
        .begin()
        .await
        .map_err(|_| AdminError::internal())?;
    sqlx::query("UPDATE invitation_links SET pending_count = (SELECT COUNT(*) FROM users WHERE users.invitation_link_id = invitation_links.id AND users.invitation_reserved_until > ?) WHERE token_hash = ?")
        .bind(now)
        .bind(&token_hash)
        .execute(&mut *transaction)
        .await
        .map_err(|_| AdminError::internal())?;
    sqlx::query("DELETE FROM users WHERE invitation_link_id = (SELECT id FROM invitation_links WHERE token_hash = ?) AND invitation_reserved_until <= ? AND NOT EXISTS (SELECT 1 FROM passkeys WHERE passkeys.user_id = users.id)")
        .bind(&token_hash)
        .bind(now)
        .execute(&mut *transaction)
        .await
        .map_err(|_| AdminError::internal())?;
    let invitation = sqlx::query("UPDATE invitation_links SET pending_count = pending_count + 1 WHERE token_hash = ? AND revoked_at IS NULL AND expires_at > ? AND use_count + pending_count < max_uses RETURNING id, label, email, group_names")
        .bind(&token_hash)
        .bind(now)
        .fetch_optional(&mut *transaction)
        .await
        .map_err(|_| AdminError::internal())?;

    let user_id = if let Some(invitation) = invitation {
        let invitation_link_id: String = invitation
            .try_get("id")
            .map_err(|_| AdminError::internal())?;
        let label: String = invitation
            .try_get("label")
            .map_err(|_| AdminError::internal())?;
        let email: Option<String> = invitation
            .try_get("email")
            .map_err(|_| AdminError::internal())?;
        let group_json: String = invitation
            .try_get("group_names")
            .map_err(|_| AdminError::internal())?;
        let groups: Vec<String> =
            serde_json::from_str(&group_json).map_err(|_| AdminError::internal())?;

        let user_id = Uuid::new_v4().to_string();
        let username = format!("user-{}", Uuid::new_v4().simple());
        sqlx::query("INSERT INTO users (id, username, email, display_name, attributes, hanko_seed, invitation_label, invitation_link_id, invitation_reserved_until, expose_preferred_username, expose_name, created_at, updated_at) VALUES (?, ?, ?, ?, '{}', ?, ?, ?, ?, 0, 0, ?, ?)")
            .bind(&user_id)
            .bind(&username)
            .bind(email)
            .bind(&username)
            .bind(random_secret())
            .bind(label)
            .bind(&invitation_link_id)
            .bind(now + SESSION_SECONDS)
            .bind(now)
            .bind(now)
            .execute(&mut *transaction)
            .await
            .map_err(|error| {
                tracing::warn!(
                    %error,
                    invitation_id = %invitation_link_id,
                    user_id = %user_id,
                    "invited user creation failed"
                );
                AdminError::conflict("this invitation could not create an account")
            })?;

        for group in groups {
            let group_id: Option<String> =
                sqlx::query_scalar("SELECT id FROM groups WHERE name = ?")
                    .bind(group)
                    .fetch_optional(&mut *transaction)
                    .await
                    .map_err(|_| AdminError::internal())?;
            if let Some(group_id) = group_id {
                sqlx::query(
                    "INSERT INTO user_groups (user_id, group_id, created_at) VALUES (?, ?, ?)",
                )
                .bind(&user_id)
                .bind(group_id)
                .bind(now)
                .execute(&mut *transaction)
                .await
                .map_err(|_| AdminError::internal())?;
            }
        }
        transaction
            .commit()
            .await
            .map_err(|_| AdminError::internal())?;
        user_id
    } else {
        transaction
            .rollback()
            .await
            .map_err(|_| AdminError::internal())?;
        let row = sqlx::query("UPDATE enrollment_invitations SET consumed_at = ? WHERE token_hash = ? AND consumed_at IS NULL AND expires_at > ? AND EXISTS (SELECT 1 FROM users WHERE users.id = enrollment_invitations.user_id AND users.disabled_at IS NULL) AND NOT EXISTS (SELECT 1 FROM passkeys WHERE passkeys.user_id = enrollment_invitations.user_id) RETURNING user_id")
            .bind(now)
            .bind(token_hash)
            .bind(now)
            .fetch_optional(&state.database.pool)
            .await
            .map_err(|_| AdminError::internal())?;
        let Some(row) = row else {
            return Err(AdminError::unauthorized());
        };
        row.try_get("user_id").map_err(|_| AdminError::internal())?
    };
    let session = create_session(&state.database, &user_id, true, now)
        .await
        .map_err(|_| AdminError::internal())?;
    let mut response = Json(serde_json::json!({ "ok": true, "setup_only": true })).into_response();
    set_session_cookies(&mut response, &session, &state.config);
    Ok(response)
}

async fn require_admin(
    state: &AppState,
    headers: &HeaderMap,
    mutating: bool,
) -> Result<BrowserSession, AdminError> {
    if mutating && !origin_is_valid(headers, &state.config) {
        return Err(AdminError::forbidden());
    }
    let session = load_session(headers, &state.database)
        .await
        .map_err(|_| AdminError::internal())?
        .ok_or_else(AdminError::unauthorized)?;
    if !session.is_admin || session.setup_only {
        return Err(AdminError::forbidden());
    }
    if mutating && !csrf_header_matches(headers, &session) {
        return Err(AdminError::forbidden());
    }
    Ok(session)
}

fn normalize_name(value: &str) -> Option<String> {
    let value = value.trim().to_ascii_lowercase();
    (!value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')))
    .then_some(value)
}

fn valid_registered_uri(value: &str) -> bool {
    if value.contains('#') {
        return false;
    }
    let Ok(uri) = url::Url::parse(value) else {
        return false;
    };
    match uri.scheme() {
        "https" => uri.host_str().is_some(),
        "http" => matches!(uri.host_str(), Some("localhost" | "127.0.0.1" | "[::1]")),
        "javascript" | "data" | "file" => false,
        _ => true,
    }
}

fn valid_claim_name(value: &str) -> bool {
    const RESERVED: &[&str] = &[
        "iss",
        "sub",
        "aud",
        "exp",
        "nbf",
        "iat",
        "jti",
        "auth_time",
        "nonce",
        "azp",
        "at_hash",
        "client_id",
        "token_use",
        "scope",
        "name",
        "preferred_username",
        "profile",
        "given_name",
        "family_name",
        "nickname",
        "website",
        "locale",
        "zoneinfo",
        "email",
        "email_verified",
        "picture",
        "address",
        "phone_number",
        "phone_number_verified",
        "groups",
    ];
    !value.is_empty()
        && value.len() <= 100
        && !RESERVED.contains(&value)
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn validate_group_claims(claims: &[GroupClaimInput]) -> Result<(), AdminError> {
    if claims.len() > 100 {
        return Err(AdminError::bad_request("too many group claims"));
    }
    let mut seen_claims = std::collections::HashSet::new();
    for claim in claims {
        if !valid_claim_name(&claim.claim_name) || !seen_claims.insert(&claim.claim_name) {
            return Err(AdminError::bad_request(
                "invalid or duplicate group claim name",
            ));
        }
        if !crate::scopes::supported(&claim.required_scope) {
            return Err(AdminError::bad_request("unsupported group claim scope"));
        }
        let value = serde_json::to_vec(&claim.claim_value).map_err(|_| AdminError::internal())?;
        if value.len() > 4096 {
            return Err(AdminError::bad_request("group claim value is too large"));
        }
    }
    Ok(())
}

fn validate_user_claims(claims: &[UserClaimInput]) -> Result<(), AdminError> {
    if claims.len() > 100 {
        return Err(AdminError::bad_request("too many user claims"));
    }
    let mut seen_claims = std::collections::HashSet::new();
    for claim in claims {
        let name = claim.claim_name.trim();
        if !valid_claim_name(name) || !seen_claims.insert(name) {
            return Err(AdminError::bad_request(
                "invalid or duplicate user claim name",
            ));
        }
        if claim
            .required_scope
            .as_deref()
            .is_some_and(|scope| !crate::scopes::supported(scope))
        {
            return Err(AdminError::bad_request("unsupported user claim scope"));
        }
        if claim.included_groups.len() > 100 {
            return Err(AdminError::bad_request("too many user claim groups"));
        }
        let mut included_groups = std::collections::HashSet::new();
        if claim
            .included_groups
            .iter()
            .any(|group_id| group_id.trim().is_empty() || !included_groups.insert(group_id))
        {
            return Err(AdminError::bad_request(
                "invalid or duplicate user claim group",
            ));
        }
        let value = serde_json::to_vec(&claim.claim_value).map_err(|_| AdminError::internal())?;
        if value.len() > 4096 {
            return Err(AdminError::bad_request("user claim value is too large"));
        }
    }
    Ok(())
}

fn valid_json_pointer(value: &str) -> bool {
    value.len() <= 256
        && value.starts_with('/')
        && value.as_bytes().iter().enumerate().all(|(index, byte)| {
            *byte != b'~' || matches!(value.as_bytes().get(index + 1), Some(b'0' | b'1'))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn group_claims_accept_all_advertised_scopes_and_reject_unknown_ones() {
        for scope in crate::scopes::SUPPORTED.iter() {
            let claim = GroupClaimInput {
                claim_name: "department".into(),
                claim_value: serde_json::json!("engineering"),
                required_scope: scope.clone(),
            };
            assert!(validate_group_claims(&[claim]).is_ok(), "{scope}");
        }
        let claim = GroupClaimInput {
            claim_name: "department".into(),
            claim_value: serde_json::json!("engineering"),
            required_scope: "unknown".into(),
        };
        assert!(validate_group_claims(&[claim]).is_err());
    }

    #[test]
    fn custom_claim_mappings_reject_reserved_claims_and_bad_pointers() {
        assert!(valid_claim_name("department"));
        assert!(!valid_claim_name("sub"));
        assert!(!valid_claim_name("groups"));
        assert!(valid_json_pointer("/organization/name"));
        assert!(valid_json_pointer("/a~0b"));
        assert!(!valid_json_pointer("not/a/pointer"));
        assert!(!valid_json_pointer("/bad~2escape"));
    }

    #[test]
    fn redirect_uri_validation_requires_https_except_loopback_http() {
        assert!(valid_registered_uri("https://client.example/cb"));
        assert!(valid_registered_uri("http://localhost:9000/cb"));
        assert!(!valid_registered_uri("http://client.example/cb"));
        assert!(!valid_registered_uri("https://client.example/cb#fragment"));
        assert!(!valid_registered_uri("javascript:alert(1)"));
    }
}

mod admin;
mod config;
mod db;
mod http;
mod keys;
mod oidc;
mod scopes;
mod security;
mod stamp;
mod webauthn;

use std::{net::SocketAddr, sync::Arc, time::Duration};

use config::Config;
use db::Database;
use http::AppState;
use tracing_subscriber::EnvFilter;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Restrict SQLite and its journal files before starting any worker threads.
    // SAFETY: umask accepts permission bits and has no pointer arguments. Start
    // with the most restrictive mask to preserve any stricter inherited bits.
    #[cfg(unix)]
    unsafe {
        let inherited = libc::umask(0o777);
        libc::umask(inherited | 0o077);
    }

    let _env_file = dotenvy::dotenv().ok();
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    #[cfg(unix)]
    if let Some(path) = _env_file {
        warn_if_shared(&path, "environment file");
    }
    let config = Config::from_env().map_err(|error| error.to_string())?;
    serve(config)
}

#[cfg(unix)]
fn warn_if_shared(path: &std::path::Path, file: &str) {
    use std::os::unix::fs::PermissionsExt;

    if let Ok(metadata) = path.metadata()
        && metadata.is_file()
        && metadata.permissions().mode() & 0o066 != 0
    {
        // Avoid logging the database URL, filesystem path or any secret values.
        tracing::warn!(
            file,
            "Group or other users have read or write permissions. Review access and use mode 0600 for owner-only access."
        );
    }
}

#[tokio::main]
async fn serve(config: Config) -> Result<(), Box<dyn std::error::Error>> {
    let database = Database::connect(&config.database_url).await?;
    #[cfg(unix)]
    if let Ok(path) = database
        .pool
        .connect_options()
        .get_filename()
        .canonicalize()
    {
        warn_if_shared(&path, "SQLite database");
        // SQLite can mirror the mode of a pre-existing database on its side files.
        for (suffix, file) in [
            ("-wal", "SQLite write-ahead log"),
            ("-shm", "SQLite shared memory"),
        ] {
            let mut side_file = path.clone();
            side_file.as_mut_os_string().push(suffix);
            warn_if_shared(&side_file, file);
        }
    }
    let webauthn = webauthn::WebauthnService::new(
        &config.webauthn_rp_id,
        &config.webauthn_origin(),
        database.clone(),
        config.allow_multiple_passkeys_per_authenticator,
    )?;
    let master_key = config.master_key.ok_or("missing identity master key")?;
    database.bind_webauthn_rp_id(&config.webauthn_rp_id).await?;
    let signing_keys = keys::SigningKeys::initialize(database.clone(), master_key).await?;
    spawn_cleanup(database.clone(), signing_keys.clone());
    let app = http::router(AppState {
        config: Arc::new(config.clone()),
        database,
        signing_keys,
        webauthn,
        anonymous_request_limiter: security::AnonymousRequestLimiter::default(),
    });

    let address = config.bind_address;
    let listener = tokio::net::TcpListener::bind(address).await?;
    tracing::info!(%address, issuer = %config.public_origin, "identity provider listening");
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;
    Ok(())
}

fn spawn_cleanup(database: Database, signing_keys: keys::SigningKeys) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(60 * 60));
        loop {
            interval.tick().await;
            let now = security::unix_now();
            for (job, query, cutoff) in [
                (
                    "authorization request cleanup",
                    "DELETE FROM authorization_requests WHERE expires_at <= ?",
                    now,
                ),
                (
                    "authorization code cleanup",
                    "DELETE FROM authorization_codes WHERE expires_at <= ?",
                    now,
                ),
                (
                    "WebAuthn ceremony cleanup",
                    "DELETE FROM webauthn_ceremonies WHERE expires_at <= ?",
                    now,
                ),
                (
                    "session cleanup",
                    "DELETE FROM sessions WHERE expires_at <= ?",
                    now,
                ),
                (
                    "invitation pending count refresh",
                    "UPDATE invitation_links SET pending_count = (SELECT COUNT(*) FROM users WHERE users.invitation_link_id = invitation_links.id AND users.invitation_reserved_until > ?)",
                    now,
                ),
                (
                    "invitation reservation cleanup",
                    "DELETE FROM users WHERE invitation_link_id IS NOT NULL AND invitation_reserved_until <= ? AND NOT EXISTS (SELECT 1 FROM passkeys WHERE passkeys.user_id = users.id)",
                    now,
                ),
                (
                    "refresh token family cleanup",
                    "DELETE FROM refresh_token_families WHERE expires_at <= ?",
                    now,
                ),
                (
                    "enrollment invitation cleanup",
                    "DELETE FROM enrollment_invitations WHERE expires_at <= ? OR consumed_at IS NOT NULL",
                    now,
                ),
                (
                    "login rate limit cleanup",
                    "DELETE FROM login_rate_limits WHERE window_started_at <= ?",
                    now - 3600,
                ),
                (
                    "anonymous rate limit cleanup",
                    "DELETE FROM anonymous_rate_limits WHERE window_started_at <= ?",
                    now - 60,
                ),
            ] {
                if let Err(error) = sqlx::query(query)
                    .bind(cutoff)
                    .execute(&database.pool)
                    .await
                {
                    tracing::warn!(%error, job = job, "periodic identity data cleanup failed");
                }
            }
            if let Err(error) = signing_keys.prune_retired(now).await {
                tracing::warn!(%error, "retired signing key cleanup failed");
            }
        }
    });
}

<p align="center">
  <img src="web/public/hanko.svg" alt="Hanko logo" width="128">
</p>

<h1 align="center">Hanko</h1>

<p align="center">A personal, passkey-first OIDC identity provider</p>

Hanko is a self-hosted identity provider written in Rust, with a React admin and sign-in UI. It uses WebAuthn passkeys and supports OpenID Connect Authorization Code flow with PKCE. It is licensed under AGPL-3.0-only; see [LICENSE](LICENSE).

## Project status

> [!WARNING]
> This is an early-stage personal project with no independent security audit. It may contain security bugs or breaking changes; do not assume it is production-ready. Use it at your own risk and review, secure, operate, and back up your deployment. This project is not affiliated with, associated with, or endorsed by [teamhanko's Hanko project](https://github.com/teamhanko/hanko). See [LICENSE](LICENSE) for warranty and liability terms.

## Requirements

- Rust 1.94+
- Node.js 22.22.0 or later and npm
- HTTPS for deployment; HTTP is allowed on localhost

## Configure and run

For a new Unix installation, create a private environment file and generate the two secrets in a private terminal. The commands below print both values once. If you are restoring an existing instance, retrieve its original master key.

```sh
(
  set -e
  umask 077
  if [ ! -e .env ]; then
    install -m 600 .env.example .env
    openssl rand -base64 32 # IDENTITY_MASTER_KEY
    openssl rand -hex 32    # BOOTSTRAP_TOKEN
  fi
)
```

Save the values in `.env` or a secret store that supplies the service environment. Set `PUBLIC_ORIGIN` to the public URL, including any path prefix. Set `VITE_BASE_PATH` in `web/.env.production` to the same prefix with a trailing slash (`/` for a root deployment). Build the UI and start the server.

```sh
cd web && npm ci --ignore-scripts && npm run build && cd ..
cargo run --locked
```

Open `PUBLIC_ORIGIN` and use the bootstrap token to create the first administrator and register a passkey. If interrupted, reopen the page and enter the token again to resume the sole unfinished administrator account and invalidate its earlier setup sessions. Bootstrap closes once a passkey is registered or another account exists. Remove `BOOTSTRAP_TOKEN` from the service configuration after setup.

For development, the default backend address is `http://localhost:3000`. Set `PUBLIC_ORIGIN=http://localhost:5173`, start the backend, then run `npm run dev` in `web`.

## Deployment and recovery

### File permissions

On Unix, Hanko sets a private file-creation mask before opening SQLite. For a new installation, use mode `0600` for `.env` and the database, and `0700` for the data directory. The container creates `/data` for UID and GID `10001`. Existing mounts retain their own ownership and permissions.

**When upgrading**, review the loaded `.env`, database, `-wal` and `-shm` files. Hanko warns about group or other read/write permissions and leaves existing files unchanged. SQLite can copy the permissions of an older database to newly created side files. Check the directory’s default ACL as well. If access needs tightening, stop the service first and preserve any required access for your backup process.

### Backups and passkeys

Keep `IDENTITY_MASTER_KEY` stable. It protects the private signing keys. Store a recovery copy in a secret store with separate access controls. Record the key identifier with the database snapshot.

Use [SQLite’s online backup](https://www.sqlite.org/backup.html) for a live instance so the snapshot includes committed data still in the write-ahead log. Protect each snapshot and test recovery in isolation using the matching key. Verify the issuer, public signing keys and passkey sign-in before switching traffic.

Keep `WEBAUTHN_RP_ID` stable after registering passkeys. It defaults to the public origin hostname. Hanko records the RP ID in SQLite and refuses subsequent changes. Before the first startup of an older database without that binding, verify the original RP ID because Hanko cannot infer it.

### Reverse proxies

Set `TRUSTED_PROXY_ADDRESSES` to the exact proxy peer IPs and restrict direct access to the backend. Omit query strings from access logs. Preserve Hanko’s security headers on UI pages and redirects, including `Cache-Control: no-store` and `Referrer-Policy: no-referrer`. Configure HSTS at the TLS terminator after verifying HTTPS for every service sharing that hostname. [HSTS covers all ports](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Strict-Transport-Security).

## Features

- Local users, groups, invitations, passkeys, and administrator UI
- Public OIDC clients with PKCE and confidential clients with client secrets
- Exact redirect URI allow-lists, group policies, and scoped claims
- ES256 signing-key rotation and optional rotating refresh tokens
- OIDC discovery, JWKS, authorization, token, userinfo, and logout endpoints

Public clients must use PKCE S256. Authorization requests require `openid`, a nonempty `state`, and user review before redirect. Refresh tokens expire after 30 days of inactivity. See [docs/architecture.md](docs/architecture.md) for design details.

## Managing access

The **Clients**, **Users**, **Groups**, and **Invite links** lists show up to 24 rows per page. Search and filters apply across all pages. You can combine terms from different fields, such as part of an email and a group name. Searches stay in the current dashboard and clear on reload.

- Use **Users → Edit user → Manage groups** to review one account’s memberships. Use **Groups → Edit** to change several members at once. **Pending changes** shows additions and removals before you save. If someone else changes the same memberships, reload the list in the editor and review your remaining choices.
- Under **Users → Invite links**, **In progress** means people setting up accounts have reserved all remaining uses. **Refresh** updates the counts. **Revoke** stops new and unfinished signups and keeps the entry. **Remove** also deletes the entry and its history. Both actions leave completed accounts intact.
- Copy a new invite link or client secret while it is displayed. Hanko cannot show it again after you leave the screen.

## Passkey sign-in and access recovery

Hanko prefers discoverable passkeys. If an account has an assigned username or email, registration can also save a non-discoverable passkey; at sign-in, choose **Passkey not listed? Use account name** and enter that username or email. If an account has neither, Hanko requires a discoverable passkey and rejects an explicit `credProps.rk=false` result. The browser may omit `credProps.rk`; because that signal is optional, its absence alone does not stop registration.

For any non-discoverable passkey, including one registered by an older Hanko version, select **Passkey not listed? Use account name** on the sign-in page. Enter the account's assigned username or email. This sends a credential allow-list for that account so the key can be used. Do not share a passkey export or private key to troubleshoot this.

There are currently no independent recovery codes or administrator reset flow. Keep at least two independently stored passkeys and test the [recovery procedure](#deployment-and-recovery). If every passkey becomes unusable and no session remains, restoring a backup alone will not make those passkeys usable.

## Checking dependencies

The builds use the committed lockfiles and skip npm install scripts. To review available updates and security advisories, run these checks from the repository root with [cargo-audit](https://github.com/rustsec/rustsec/tree/main/cargo-audit) installed.

```sh
cargo update --dry-run
cargo audit
(cd web && npm ci --ignore-scripts && npm audit && npm audit signatures)
(cd web && npm outdated)
```

Cargo can include optional packages in the lockfile. Use `cargo tree --locked --target all -i PACKAGE` to see which enabled dependencies pull in a flagged package.

## Build and publish

Before every push or pull request update, run the CI checks locally:

```sh
cargo fmt --all --check
cargo check --locked
(cd web && npm ci --ignore-scripts && npm test && npm run typecheck && npm run build)
cargo test --locked
```

Browser regressions run with `cd web && npx playwright install chromium && npm run test:browser`. The suite starts an isolated in-memory Rust server and Vite on ports 38127 and 5179. It covers editor cancellation, invitation reloads, setup, concurrent sign-in tabs, and cross-origin discovery, PKCE token exchange, and userinfo using a virtual passkey. CI runs these browser checks, Rust regressions on stable and the minimum supported version, and the release web artifact upload/download for non-draft pull requests and releases.

For a local release build, build the UI first, then the server:

```sh
cd web && npm ci --ignore-scripts && npm run build && cd ..
cargo build --release --locked
```

Build a local container from the repository root with `docker build --build-arg HANKO_GIT_COMMIT="$(git rev-parse HEAD)" --build-arg HANKO_BUILD_DATE="$(date -u +%Y-%m-%dT%H:%M:%SZ)" -t hanko:local .`. The image listens on port `38013` and stores SQLite data under `/data`; mount persistent storage there. The default UI path is `/`. For a path prefix, pass `--build-arg VITE_BASE_PATH=/hanko/` to `docker build`.

You can run an older application build against a database that a newer build has migrated when the newer migrations remain backward-compatible with that application. Startup ignores migration records newer than the build's bundled migrations; it still rejects missing migrations within the bundled version range and changed checksums. Migrations are not rolled back, so use a copy of the database when testing an older build and restore the newer build afterward.

To hide fields from user profile forms in a Compose build, set `VITE_HIDDEN_USER_CLAIMS` in `.env` and pass it as a build argument:

```yaml
services:
  hanko:
    build:
      context: .
      args:
        VITE_HIDDEN_USER_CLAIMS: ${VITE_HIDDEN_USER_CLAIMS:-}
    environment:
      REQUIRED_USER_CLAIMS: ${REQUIRED_USER_CLAIMS:-}
```

Use comma-separated claim names such as `given_name,family_name,address,phone_number`. This setting only hides form fields; it does not enforce permissions in the API or revoke values already stored. Application roles cannot be edited through the self-service profile API. Provisioned `app_roles` values remain available in OIDC claims; use admin-managed groups and group claims to manage authorization roles in Hanko.

To require profile fields during account setup and profile updates, set the runtime variable `REQUIRED_USER_CLAIMS`. For example, `REQUIRED_USER_CLAIMS=preferred_username` requires users to choose a username that is shared as the OIDC `preferred_username` claim. Separate multiple fields with commas. Supported fields are defined in [`shared/user_claims.json`](shared/user_claims.json). Requiring `address` means at least one address component must be filled in. Required fields stay visible even when also listed in `VITE_HIDDEN_USER_CLAIMS`.

OIDC consent is stored per user and application. Grants persist until the user revokes them by default. Set `OIDC_CONSENT_LIFETIME_SECONDS` to a positive integer to expire grants after that many seconds; `0` keeps them persistent. Existing grants cover requests for the same or a subset of their scopes. Adding scopes or using `prompt=consent` asks the user again. Users review and revoke grants under **Account → Applications**, including expired consent grants. Consent expiry requires approval on a subsequent sign-in; it does not expire offline access. Revoking a grant disables its refresh tokens, while already issued access tokens remain valid until expiry.

The optional `OIDC_REVOKE_CONSENTS_ON_IDENTITY_CHANGE` and `OIDC_REVOKE_SESSIONS_ON_IDENTITY_CHANGE` settings default to `false`. When enabled, changes to the account's OIDC profile (name, exposed username, picture, phone, address, or profile claims) revoke the user's consent grants and/or sessions. Email is currently set by the invitation and cannot be changed in the self-service account page, so there is no email-change action to trigger these policies.

`WEBAUTHN_ALLOW_MULTIPLE_PASSKEYS_PER_AUTHENTICATOR` defaults to `true` and allows registering more than one passkey for the same Hanko account through one authenticator or passkey provider. Set it to `false` to send existing account credentials in WebAuthn's `excludeCredentials` list and block registration through an authenticator that already stores one of them. The passkeys page displays a warning when this restriction is enabled.

## Scope

Hanko focuses on passkey-first OIDC. It does not implement password sign-in, SAML, LDAP, or workflow automation. Recovery methods and SCIM are not implemented.

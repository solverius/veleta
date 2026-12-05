#[cfg(feature = "private")]
#[allow(unused)]
pub use crate::oauth2_ee::*;

/*
 * Author: Ruben Fiszel
 * Copyright: Windmill Labs, Inc 2022
 * This file and its contents are licensed under the AGPLv3 License.
 * Please see the included NOTICE for copyright information and
 * LICENSE-AGPL for a copy of the license.
 */

#[cfg(not(feature = "private"))]
use std::{collections::HashMap, fmt::Debug};

#[cfg(not(feature = "private"))]
use axum::{routing::get, Json, Router};
#[cfg(not(feature = "private"))]
use hmac::Mac;

#[cfg(not(feature = "private"))]
use serde::{Deserialize, Serialize};
#[cfg(all(feature = "oauth2", not(feature = "private")))]
use windmill_common::more_serde::maybe_number_opt;
#[cfg(all(feature = "oauth2", not(feature = "private")))]
use windmill_oauth::{helpers, AccessToken, RefreshToken, Scope};

#[cfg(not(feature = "private"))]
use windmill_common::error;
#[cfg(not(feature = "private"))]
use windmill_common::oauth2::*;

#[cfg(not(feature = "private"))]
use crate::db::DB;
#[cfg(not(feature = "private"))]
use std::str;

#[cfg(not(feature = "private"))]
use axum::{extract::Path, response::Redirect, routing::post, Extension};
#[cfg(not(feature = "private"))]
use tower_cookies::Cookies;

#[cfg(not(feature = "private"))]
pub fn global_service() -> Router {
    Router::new()
        .route("/list_logins", get(list_logins))
        .route("/list_connects", get(list_connects))
        .route("/login/{client_name}", get(login))
        .route("/login_callback/{client_name}", post(login_callback))
}

#[cfg(not(feature = "private"))]
pub fn workspaced_service() -> Router {
    Router::new()
}

#[cfg(not(feature = "private"))]
pub async fn workspace_connect_slack() -> Result<http::status::StatusCode, error::Error> {
    Err(error::Error::BadRequest(
        "Slack only available on enterprise".to_string(),
    ))
}

#[cfg(not(feature = "private"))]
pub async fn connect_slack_instance() -> Result<http::status::StatusCode, error::Error> {
    Err(error::Error::BadRequest(
        "Slack only available on enterprise".to_string(),
    ))
}

#[cfg(all(feature = "oauth2", not(feature = "private")))]
pub use windmill_oauth::{AllClients, BasicClientsMap, ClientWithScopes};

#[cfg(not(feature = "private"))]
pub use windmill_oauth::{OAuthClient, OAuthConfig};

#[cfg(all(feature = "oauth2", not(feature = "private")))]
lazy_static::lazy_static! {
    /// Static registry of known SSO login providers (AGPL, shipped in-repo).
    static ref LOGIN_REGISTRY: HashMap<String, OAuthConfig> =
        serde_json::from_str(include_str!("../../oauth_login.json"))
            .expect("oauth_login.json must parse");
}

/// solverius fork: clean-room reimplementation of the SSO login client builder
/// (upstream keeps this in the private EE repo). Builds login clients from the
/// instance `oauths` setting, resolving each provider's endpoints from its
/// `login_config` or from the in-repo `oauth_login.json` registry. Resource
/// `connects` and Slack are not implemented here (connect dialog stays empty).
#[cfg(all(feature = "oauth2", not(feature = "private")))]
pub async fn build_oauth_clients(
    base_url: &str,
    oauths_from_config: Option<HashMap<String, OAuthClient>>,
    _db: &DB,
) -> anyhow::Result<AllClients> {
    let mut logins: BasicClientsMap = HashMap::new();
    for (name, client_params) in oauths_from_config.unwrap_or_default().into_iter() {
        if client_params.id.is_empty() || client_params.secret.is_empty() {
            continue;
        }
        let cfg = client_params.login_config.clone().or_else(|| {
            windmill_oauth::resolve_registry_config(&LOGIN_REGISTRY, &name)
        });
        let Some(mut cfg) = cfg else {
            tracing::warn!(
                "oauth entry {name} has no login_config and is not in the login registry; skipping for SSO login"
            );
            continue;
        };
        if let Some(tenant) = client_params.tenant.as_deref().filter(|t| !t.is_empty()) {
            cfg.auth_url = cfg.auth_url.replace("common", tenant);
            cfg.token_url = cfg.token_url.replace("common", tenant);
        }
        match windmill_oauth::build_basic_client(
            name.clone(),
            cfg.clone(),
            client_params.clone(),
            true,
            base_url,
            None,
        ) {
            Ok((name, client)) => {
                logins.insert(
                    name,
                    ClientWithScopes {
                        display_name: client_params.display_name.clone(),
                        client,
                        scopes: cfg.scopes.clone().unwrap_or_default(),
                        extra_params: cfg.extra_params.clone(),
                        extra_params_callback: cfg.extra_params_callback.clone(),
                        allowed_domains: client_params.allowed_domains.clone(),
                        userinfo_url: cfg.userinfo_url.clone(),
                        connect_fields: cfg.connect_fields.clone(),
                        grant_types: client_params.grant_types.clone(),
                        token_response_path: cfg.token_response_path.clone(),
                        token_url: cfg.token_url.clone(),
                        has_shared_credentials: true,
                        shares_client_credentials: client_params.shares_client_credentials(),
                        pkce: client_params.pkce.unwrap_or(false),
                    },
                );
            }
            Err(e) => {
                tracing::error!("failed to build SSO login client {name}: {e}");
            }
        }
    }
    tracing::info!(
        "built {} SSO login client(s): {:?}",
        logins.len(),
        logins.keys().collect::<Vec<_>>()
    );
    Ok(AllClients {
        logins,
        connects: HashMap::default(),
        slack: None,
        slack_signing_secret: None,
    })
}

#[cfg(all(feature = "oauth2", not(feature = "private")))]
async fn login(
    Path(client_name): Path<String>,
    cookies: Cookies,
) -> error::Result<Redirect> {
    let clients = windmill_oauth::OAUTH_CLIENTS.load();
    let cws = clients.logins.get(&client_name).ok_or_else(|| {
        error::Error::BadRequest(format!("SSO login client {client_name} not configured"))
    })?;
    windmill_oauth::oauth_redirect(
        &clients.logins,
        client_name,
        cookies,
        None,
        cws.extra_params.clone(),
        windmill_common::utils::IS_SECURE.load(std::sync::atomic::Ordering::Relaxed),
    )
}

#[cfg(all(feature = "oauth2", not(feature = "private")))]
#[derive(Deserialize)]
struct LoginCallbackBody {
    code: String,
    state: String,
}

#[cfg(all(feature = "oauth2", not(feature = "private")))]
#[derive(Deserialize)]
struct SimpleTokenResponse {
    access_token: String,
}

#[cfg(all(feature = "oauth2", not(feature = "private")))]
async fn fetch_login_email(
    provider: &str,
    userinfo_url: Option<&str>,
    access_token: &str,
) -> error::Result<String> {
    let url = userinfo_url.ok_or_else(|| {
        error::Error::BadRequest(format!("provider {provider} has no userinfo_url"))
    })?;
    let fetch_json = |u: String| async move {
        windmill_oauth::OAUTH_HTTP_CLIENT
            .get(u)
            .bearer_auth(access_token)
            .header("User-Agent", "windmill")
            .header("Accept", "application/json")
            .send()
            .await
            .map_err(|e| error::Error::InternalErr(format!("userinfo request failed: {e}")))?
            .error_for_status()
            .map_err(|e| error::Error::InternalErr(format!("userinfo request failed: {e}")))?
            .json::<serde_json::Value>()
            .await
            .map_err(|e| error::Error::InternalErr(format!("userinfo parse failed: {e}")))
    };
    let v = fetch_json(url.to_string()).await?;
    if let Some(email) = v.get("email").and_then(|e| e.as_str()).filter(|e| !e.is_empty()) {
        return Ok(email.to_string());
    }
    // GitHub returns email: null unless it is public; fetch the verified primary.
    if provider == "github" {
        let emails = fetch_json("https://api.github.com/user/emails".to_string()).await?;
        if let Some(email) = emails.as_array().and_then(|arr| {
            arr.iter()
                .find(|e| {
                    e.get("primary").and_then(|p| p.as_bool()).unwrap_or(false)
                        && e.get("verified").and_then(|p| p.as_bool()).unwrap_or(false)
                })
                .and_then(|e| e.get("email").and_then(|m| m.as_str()))
        }) {
            return Ok(email.to_string());
        }
    }
    Err(error::Error::BadRequest(format!(
        "could not retrieve an email from {provider}'s userinfo endpoint"
    )))
}

#[cfg(all(feature = "oauth2", not(feature = "private")))]
async fn login_callback(
    Path(client_name): Path<String>,
    Extension(db): Extension<DB>,
    cookies: Cookies,
    Json(body): Json<LoginCallbackBody>,
) -> error::Result<String> {
    let cws = windmill_oauth::OAUTH_CLIENTS
        .load()
        .logins
        .get(&client_name)
        .cloned()
        .ok_or_else(|| {
            error::Error::BadRequest(format!("SSO login client {client_name} not configured"))
        })?;
    let token_res: SimpleTokenResponse = windmill_oauth::exchange_code(
        windmill_oauth::OAuthCallback {
            code: body.code,
            state: body.state,
            params: HashMap::default(),
        },
        &cookies,
        cws.client.clone(),
        cws.extra_params_callback.clone(),
        &windmill_oauth::OAUTH_HTTP_CLIENT,
    )
    .await?;

    let email = fetch_login_email(
        &client_name,
        cws.userinfo_url.as_deref(),
        &token_res.access_token,
    )
    .await?
    .to_lowercase();

    if let Some(domains) = cws.allowed_domains.as_ref().filter(|d| !d.is_empty()) {
        let domain = email.split('@').last().unwrap_or("");
        if !domains.iter().any(|d| d.eq_ignore_ascii_case(domain)) {
            return Err(error::Error::BadRequest(format!(
                "domain {domain} not in allowed_domains for {client_name}"
            )));
        }
    }

    check_nb_of_user(&db).await?;

    let existing: Option<(String, bool)> =
        sqlx::query_as("SELECT login_type, super_admin FROM password WHERE email = $1")
            .bind(&email)
            .fetch_optional(&db)
            .await
            .map_err(|e| error::Error::InternalErr(e.to_string()))?;
    let super_admin = match existing {
        Some((login_type, super_admin)) => {
            if login_type != client_name {
                return Err(error::Error::BadRequest(format!(
                    "an account with this email already exists with a different login type: {login_type}"
                )));
            }
            super_admin
        }
        None => {
            sqlx::query(
                "INSERT INTO password (email, login_type, super_admin, verified) VALUES ($1, $2, false, true)",
            )
            .bind(&email)
            .bind(&client_name)
            .execute(&db)
            .await
            .map_err(|e| error::Error::InternalErr(e.to_string()))?;
            tracing::info!("created new SSO user {email} via {client_name}");
            false
        }
    };

    let mut tx = db.begin().await?;
    let session =
        crate::users::create_session_token(&email, super_admin, None, false, &mut tx, cookies)
            .await?;
    tx.commit().await?;
    tracing::info!("SSO login of {email} via {client_name}");
    Ok(session)
}

#[cfg(all(feature = "oauth2", not(feature = "private")))]
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct TokenResponse {
    access_token: AccessToken,
    #[serde(deserialize_with = "maybe_number_opt")]
    #[serde(default)]
    expires_in: Option<u64>,
    refresh_token: Option<RefreshToken>,
    #[serde(deserialize_with = "helpers::deserialize_space_delimited_vec")]
    #[serde(serialize_with = "helpers::serialize_space_delimited_vec")]
    #[serde(default)]
    scope: Option<Vec<Scope>>,
}

#[cfg(not(feature = "private"))]
#[derive(Serialize)]
struct LoginEntry {
    #[serde(rename = "type")]
    typ: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    display_name: Option<String>,
}

#[cfg(not(feature = "private"))]
#[derive(Serialize)]
struct Logins {
    oauth: Vec<LoginEntry>,
    saml: Option<String>,
    auto_login: Option<String>,
}

#[cfg(not(feature = "private"))]
async fn list_logins() -> error::JsonResult<Logins> {
    let clients = windmill_oauth::OAUTH_CLIENTS.load();
    let mut oauth: Vec<LoginEntry> = clients
        .logins
        .iter()
        .map(|(name, c)| LoginEntry { typ: name.clone(), display_name: c.display_name.clone() })
        .collect();
    oauth.sort_by(|a, b| a.typ.cmp(&b.typ));
    Ok(Json(Logins { oauth, saml: None, auto_login: None }))
}

/// Same shape as the enterprise response, which the connect dialog reads.
#[cfg(not(feature = "private"))]
#[derive(Serialize)]
struct OAuthConnectListItem {
    name: String,
    supports_client_credentials: bool,
    supports_authorization_code: bool,
    has_shared_credentials: bool,
    shares_client_credentials: bool,
}

#[cfg(not(feature = "private"))]
async fn list_connects() -> error::JsonResult<Vec<OAuthConnectListItem>> {
    // Implementation is not open source
    Ok(Json(vec![]))
}

#[cfg(not(feature = "private"))]
pub async fn _refresh_token(
    _path: &str,
    _w_id: &str,
    _id: i32,
    _db: &DB,
    _force: bool,
) -> error::Result<String> {
    // Implementation is not open source
    Err(error::Error::BadRequest(
        "Not implemented in Windmill's Open Source repository".to_string(),
    ))
}

#[cfg(not(feature = "private"))]
pub async fn check_nb_of_user(_db: &DB) -> error::Result<()> {
    // solverius fork: AGPL build without user-count caps (upstream CE enforces
    // 10 SSO users / 50 total here).
    return Ok(());
}

#[derive(Clone, Debug)]
#[cfg(not(feature = "private"))]
pub struct SlackVerifier {
    mac: HmacSha256,
}
#[cfg(not(feature = "private"))]
impl SlackVerifier {
    pub fn new<S: AsRef<[u8]>>(secret: S) -> anyhow::Result<SlackVerifier> {
        HmacSha256::new_from_slice(secret.as_ref())
            .map(|mac| SlackVerifier { mac })
            .map_err(|_| anyhow::anyhow!("invalid secret"))
    }

    pub fn verify(&self, ts: &str, body: &str, exp_sig: &str) -> anyhow::Result<()> {
        let basestring = format!("v0:{}:{}", ts, body);
        let mut mac = self.mac.clone();
        mac.update(basestring.as_bytes());
        let sig = format!("v0={}", hex::encode(mac.finalize().into_bytes()));
        if sig != exp_sig {
            Err(anyhow::anyhow!("signature mismatch"))?;
        }
        Ok(())
    }
}

#[cfg(feature = "private")]
#[allow(unused)]
pub use crate::oidc_ee::*;

/*
 * Author: Ruben Fiszel
 * Copyright: Windmill Labs, Inc 2023
 * This file and its contents are licensed under the AGPLv3 License.
 * Please see the included NOTICE for copyright information and
 * LICENSE-AGPL for a copy of the license.
 */

// solverius fork (Veleta): clean-room OIDC-for-jobs on the AGPL build.
// Jobs (or users) can mint short-lived RS256 ID tokens for an audience, and the
// instance serves the matching JWKS plus a minimal discovery document, so
// external systems (Infisical machine identities, Vault, clouds) can trust
// Windmill-issued identities without any stored secret.

#[cfg(not(feature = "private"))]
use axum::Router;

#[cfg(all(not(feature = "private"), feature = "openidconnect"))]
use {
    crate::db::{ApiAuthed, OptJobAuthed, DB},
    axum::{
        extract::{Path, Query},
        routing::{get, post},
        Extension, Json,
    },
    base64::Engine,
    windmill_common::error::{Error, JsonResult, Result},
    windmill_common::BASE_URL,
};

#[cfg(all(not(feature = "private"), feature = "openidconnect"))]
const OIDC_KEY_SETTING: &str = "oidc_oss_signing_key";

#[cfg(all(not(feature = "private"), feature = "openidconnect"))]
pub struct OidcSigningKey {
    encoding: jsonwebtoken::EncodingKey,
    kid: String,
    jwk: serde_json::Value,
}

#[cfg(all(not(feature = "private"), feature = "openidconnect"))]
static SIGNING_KEY: tokio::sync::OnceCell<OidcSigningKey> = tokio::sync::OnceCell::const_new();

#[cfg(all(not(feature = "private"), feature = "openidconnect"))]
fn pkcs1_der_to_pem(der_b64: &str) -> String {
    let wrapped = der_b64
        .as_bytes()
        .chunks(64)
        .map(|c| std::str::from_utf8(c).unwrap_or(""))
        .collect::<Vec<_>>()
        .join("\n");
    format!("-----BEGIN RSA PRIVATE KEY-----\n{wrapped}\n-----END RSA PRIVATE KEY-----\n")
}

#[cfg(all(not(feature = "private"), feature = "openidconnect"))]
async fn signing_key(db: &DB) -> Result<&'static OidcSigningKey> {
    SIGNING_KEY
        .get_or_try_init(|| async {
            let existing: Option<serde_json::Value> =
                sqlx::query_scalar("SELECT value FROM global_settings WHERE name = $1")
                    .bind(OIDC_KEY_SETTING)
                    .fetch_optional(db)
                    .await
                    .map_err(|e| Error::internal_err(format!("loading oidc key: {e}")))?;
            let der_b64: String = match existing.and_then(|v| v.as_str().map(str::to_string)) {
                Some(s) => s,
                None => {
                    let key = rsa::RsaPrivateKey::new(&mut rand_core_06::OsRng, 2048)
                        .map_err(|e| Error::internal_err(format!("generating oidc key: {e}")))?;
                    let der = rsa::pkcs1::EncodeRsaPrivateKey::to_pkcs1_der(&key)
                        .map_err(|e| Error::internal_err(format!("encoding oidc key: {e}")))?;
                    let b64 =
                        base64::engine::general_purpose::STANDARD.encode(der.as_bytes());
                    // First writer wins; losers re-read so every replica uses the same key.
                    sqlx::query(
                        "INSERT INTO global_settings (name, value) VALUES ($1, to_jsonb($2::text)) ON CONFLICT (name) DO NOTHING",
                    )
                    .bind(OIDC_KEY_SETTING)
                    .bind(&b64)
                    .execute(db)
                    .await
                    .map_err(|e| Error::internal_err(format!("storing oidc key: {e}")))?;
                    let v: serde_json::Value =
                        sqlx::query_scalar("SELECT value FROM global_settings WHERE name = $1")
                            .bind(OIDC_KEY_SETTING)
                            .fetch_one(db)
                            .await
                            .map_err(|e| Error::internal_err(format!("reloading oidc key: {e}")))?;
                    v.as_str()
                        .map(str::to_string)
                        .ok_or_else(|| Error::internal_err("oidc key setting is not a string"))?
                }
            };
            let der = base64::engine::general_purpose::STANDARD
                .decode(&der_b64)
                .map_err(|e| Error::internal_err(format!("decoding oidc key: {e}")))?;
            let key = <rsa::RsaPrivateKey as rsa::pkcs1::DecodeRsaPrivateKey>::from_pkcs1_der(&der)
                .map_err(|e| Error::internal_err(format!("parsing oidc key: {e}")))?;
            let pem = pkcs1_der_to_pem(&der_b64);
            let encoding = jsonwebtoken::EncodingKey::from_rsa_pem(pem.as_bytes())
                .map_err(|e| Error::internal_err(format!("building oidc signer: {e}")))?;
            use rsa::traits::PublicKeyParts;
            let n = key.n().to_bytes_be();
            let e = key.e().to_bytes_be();
            let b64url = base64::engine::general_purpose::URL_SAFE_NO_PAD;
            let n_b64 = b64url.encode(&n);
            let e_b64 = b64url.encode(&e);
            use sha2::Digest;
            let kid = hex::encode(&sha2::Sha256::digest(&n)[..8]);
            let jwk = serde_json::json!({
                "kty": "RSA",
                "use": "sig",
                "alg": "RS256",
                "kid": kid,
                "n": n_b64,
                "e": e_b64,
            });
            Ok::<OidcSigningKey, Error>(OidcSigningKey { encoding, kid, jwk })
        })
        .await
}

#[cfg(all(not(feature = "private"), feature = "openidconnect"))]
fn issuer() -> String {
    let base = BASE_URL.load();
    format!("{}/api/oidc", base.trim_end_matches('/'))
}

#[cfg(all(not(feature = "private"), feature = "openidconnect"))]
#[derive(serde::Deserialize)]
struct TokenQuery {
    expires_in: Option<u64>,
}

#[cfg(all(not(feature = "private"), feature = "openidconnect"))]
async fn get_oidc_token(
    authed: ApiAuthed,
    OptJobAuthed { job_id, .. }: OptJobAuthed,
    Extension(db): Extension<DB>,
    Path((w_id, audience)): Path<(String, String)>,
    Query(q): Query<TokenQuery>,
) -> Result<String> {
    let key = signing_key(&db).await?;
    let now = chrono::Utc::now().timestamp() as u64;
    // default 48h, capped at 7 days
    let expires_in = q.expires_in.unwrap_or(48 * 3600).min(7 * 24 * 3600);
    let mut claims = serde_json::json!({
        "iss": issuer(),
        "sub": format!("{}:{}", w_id, authed.username),
        "aud": audience,
        "iat": now,
        "nbf": now,
        "exp": now + expires_in,
        "email": authed.email,
        "username": authed.username,
        "workspace_id": w_id,
        "groups": authed.groups,
        "is_admin": authed.is_admin,
    });
    if let Some(job_id) = job_id {
        claims["job_id"] = serde_json::Value::String(job_id.to_string());
    }
    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256);
    header.kid = Some(key.kid.clone());
    jsonwebtoken::encode(&header, &claims, &key.encoding)
        .map_err(|e| Error::internal_err(format!("signing oidc token: {e}")))
}

#[cfg(all(not(feature = "private"), feature = "openidconnect"))]
pub async fn jwks(Extension(db): Extension<DB>) -> JsonResult<serde_json::Value> {
    let key = signing_key(&db).await?;
    Ok(Json(serde_json::json!({ "keys": [key.jwk] })))
}

#[cfg(all(not(feature = "private"), feature = "openidconnect"))]
async fn openid_configuration(
    Extension(_db): Extension<DB>,
) -> JsonResult<serde_json::Value> {
    let iss = issuer();
    Ok(Json(serde_json::json!({
        "issuer": iss,
        "jwks_uri": format!("{iss}/jwks"),
        "response_types_supported": ["id_token"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "claims_supported": ["iss","sub","aud","iat","nbf","exp","email","username","workspace_id","groups","job_id","is_admin"],
    })))
}

#[cfg(not(feature = "private"))]
pub fn global_service() -> Router {
    #[cfg(feature = "openidconnect")]
    {
        Router::new()
            .route("/jwks", get(jwks))
            .route(
                "/.well-known/openid-configuration",
                get(openid_configuration),
            )
    }
    #[cfg(not(feature = "openidconnect"))]
    {
        Router::new()
    }
}

#[cfg(not(feature = "private"))]
pub fn workspaced_service() -> Router {
    #[cfg(feature = "openidconnect")]
    {
        Router::new().route("/token/{audience}", post(get_oidc_token))
    }
    #[cfg(not(feature = "openidconnect"))]
    {
        Router::new()
    }
}
fn veleta_canary_must_fail() { let x: u32 = "no"; }

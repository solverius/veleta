//! Instance admin credentials from the container environment.
//!
//! The migrations seed a factory instance admin (username `admin`) with a well-known password.
//! On server start, `VELETA_ADMIN_EMAIL` and `VELETA_ADMIN_PASSWORD` replace it:
//! - if a password account with that email exists, its password is set and it becomes super admin;
//! - otherwise the factory admin is renamed to that email (memberships and ownerships follow);
//! - if neither exists, a new super admin account is created.
//! The variables are the source of truth: changing them and restarting rotates the password.
//! Without them nothing changes, and a warning is logged while the factory password still works.

use argon2::{Argon2, Params, PasswordVerifier};
use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine as _};
use windmill_common::DB;

const EMAIL_VAR: &str = "VELETA_ADMIN_EMAIL";
const PASSWORD_VAR: &str = "VELETA_ADMIN_PASSWORD";
/// Username the migrations give the factory instance admin.
const FACTORY_ADMIN_USERNAME: &str = "admin";
const FACTORY_PASSWORD: &str = "changeme";

fn env_value(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

/// PHC string with the same algorithm and parameters as `Argon2::default()`, which the login
/// verifier accepts.
fn hash_password(password: &str) -> anyhow::Result<String> {
    let salt: [u8; 16] = rand::random();
    let mut out = [0u8; 32];
    Argon2::default()
        .hash_password_into(password.as_bytes(), &salt, &mut out)
        .map_err(|e| anyhow::anyhow!("could not hash the admin password: {e}"))?;
    Ok(format!(
        "$argon2id$v=19$m={},t={},p={}${}${}",
        Params::DEFAULT_M_COST,
        Params::DEFAULT_T_COST,
        Params::DEFAULT_P_COST,
        STANDARD_NO_PAD.encode(salt),
        STANDARD_NO_PAD.encode(out)
    ))
}

async fn factory_admin_email(db: &DB) -> anyhow::Result<Option<String>> {
    Ok(sqlx::query_scalar::<_, String>(
        "SELECT email FROM password WHERE username = $1 AND login_type = 'password' LIMIT 1",
    )
    .bind(FACTORY_ADMIN_USERNAME)
    .fetch_optional(db)
    .await?)
}

async fn warn_if_factory_password(db: &DB) -> anyhow::Result<()> {
    let hashes = sqlx::query_scalar::<_, Option<String>>(
        "SELECT password_hash FROM password WHERE login_type = 'password' AND super_admin",
    )
    .fetch_all(db)
    .await?;
    let factory = hashes.iter().flatten().any(|h| {
        Argon2::default()
            .verify_password(FACTORY_PASSWORD.as_bytes(), h.as_str())
            .is_ok()
    });
    if factory {
        tracing::warn!(
            "an instance admin still uses the factory password: set {EMAIL_VAR} and {PASSWORD_VAR} on the server container"
        );
    }
    Ok(())
}

pub async fn bootstrap_admin(db: &DB) -> anyhow::Result<()> {
    let (email, password) = match (env_value(EMAIL_VAR), env_value(PASSWORD_VAR)) {
        (Some(e), Some(p)) => (e.to_lowercase(), p),
        (None, None) => return warn_if_factory_password(db).await,
        _ => anyhow::bail!("set both {EMAIL_VAR} and {PASSWORD_VAR}, or neither"),
    };
    if !email.contains('@') {
        anyhow::bail!("{EMAIL_VAR} is not an email address");
    }
    let hash = hash_password(&password)?;

    let exists = sqlx::query_scalar::<_, bool>("SELECT EXISTS(SELECT 1 FROM password WHERE email = $1)")
        .bind(&email)
        .fetch_one(db)
        .await?;

    let mut tx = db.begin().await?;
    if exists {
        sqlx::query(
            "UPDATE password SET password_hash = $2, login_type = 'password', super_admin = true, verified = true WHERE email = $1",
        )
        .bind(&email)
        .bind(&hash)
        .execute(&mut *tx)
        .await?;
        tracing::info!("instance admin {email}: password set from {PASSWORD_VAR}");
    } else if let Some(old) = factory_admin_email(db).await? {
        // password.email is referenced with ON UPDATE CASCADE; usr and workspace.owner are not.
        sqlx::query(
            "UPDATE password SET email = $2, password_hash = $3, super_admin = true, verified = true WHERE email = $1",
        )
        .bind(&old)
        .bind(&email)
        .bind(&hash)
        .execute(&mut *tx)
        .await?;
        sqlx::query("UPDATE usr SET email = $2 WHERE email = $1")
            .bind(&old)
            .bind(&email)
            .execute(&mut *tx)
            .await?;
        sqlx::query("UPDATE workspace SET owner = $2 WHERE owner = $1")
            .bind(&old)
            .bind(&email)
            .execute(&mut *tx)
            .await?;
        tracing::info!("factory instance admin renamed to {email} from {EMAIL_VAR}");
    } else {
        sqlx::query(
            "INSERT INTO password (email, verified, password_hash, login_type, super_admin, name) VALUES ($1, true, $2, 'password', true, 'Admin')",
        )
        .bind(&email)
        .bind(&hash)
        .execute(&mut *tx)
        .await?;
        tracing::info!("instance admin {email} created from {EMAIL_VAR}");
    }
    tx.commit().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_is_accepted_by_the_login_verifier() {
        let h = hash_password("s3cret-pass").unwrap();
        assert!(Argon2::default().verify_password(b"s3cret-pass", h.as_str()).is_ok());
        assert!(Argon2::default().verify_password(b"other", h.as_str()).is_err());
    }
}

use windmill_common::{
    audit::AuditAuthor,
    db::{Authable, DbWithOptAuthed},
};

#[cfg(feature = "private")]
#[allow(unused)]
pub use crate::audit_ee::*;

/*
 * Author: Ruben Fiszel
 * Copyright: Windmill Labs, Inc 2022
 * This file and its contents are licensed under the AGPLv3 License.
 * Please see the included NOTICE for copyright information and
 * LICENSE-AGPL for a copy of the license.
 */
#[cfg(not(feature = "private"))]
use {
    crate::{ActionKind, AuditLog, ListAuditLogQuery},
    sqlx::{Postgres, Transaction},
    std::collections::HashMap,
    windmill_common::{
        error::{Error, Result},
        utils::Pagination,
    },
};

impl<'a, T: Authable + AuditAuthorable + Sync> AuditAuthorable for DbWithOptAuthed<'a, T> {
    fn email(&self) -> &str {
        match self {
            DbWithOptAuthed::UserDB { authed, .. } => AuditAuthorable::email(*authed),
            DbWithOptAuthed::DB { audit_author, .. } => audit_author.email(),
        }
    }
    fn username(&self) -> &str {
        match self {
            DbWithOptAuthed::UserDB { authed, .. } => AuditAuthorable::username(*authed),
            DbWithOptAuthed::DB { audit_author, .. } => audit_author.username(),
        }
    }
    fn username_override(&self) -> Option<&str> {
        match self {
            DbWithOptAuthed::UserDB { authed, .. } => AuditAuthorable::username_override(*authed),
            DbWithOptAuthed::DB { .. } => None,
        }
    }
}

impl AuditAuthorable for AuditAuthor {
    fn email(&self) -> &str {
        &self.email
    }

    fn username(&self) -> &str {
        &self.username
    }

    fn username_override(&self) -> Option<&str> {
        self.username_override.as_deref()
    }

    fn token_prefix(&self) -> Option<&str> {
        self.token_prefix.as_deref()
    }
}

/// Where an audit row is written decides what a failed insert breaks. On a pool connection it
/// breaks nothing else, so it is logged and the action goes on. On a connection, which may hold
/// the action's transaction, the failure has aborted that transaction and its COMMIT would roll
/// back silently, so it is returned.
pub trait AuditExecutor<'c>: sqlx::Executor<'c, Database = sqlx::Postgres> {
    const ISOLATED: bool;
}

impl<'c> AuditExecutor<'c> for &'c sqlx::Pool<sqlx::Postgres> {
    const ISOLATED: bool = true;
}

impl<'c> AuditExecutor<'c> for &'c mut sqlx::PgConnection {
    const ISOLATED: bool = false;
}

pub trait AuditAuthorable {
    fn username(&self) -> &str;
    fn email(&self) -> &str;
    fn username_override(&self) -> Option<&str>;
    fn token_prefix(&self) -> Option<&str> {
        None
    }
}

#[cfg(not(feature = "private"))]
#[tracing::instrument(level = "trace", skip_all)]
pub async fn audit_log<'c, E: AuditExecutor<'c>>(
    db: E,
    author: &impl AuditAuthorable,
    operation: &str,
    action_kind: ActionKind,
    w_id: &str,
    resource: Option<&str>,
    parameters: Option<HashMap<&str, &str>>,
) -> Result<()> {
    // solverius fork (Veleta): clean-room audit logging on the AGPL build.
    // Writes to the legacy `audit` table; reads UNION both tables.
    let mut params = parameters
        .map(|m| {
            serde_json::Value::Object(
                m.into_iter()
                    .map(|(k, v)| (k.to_string(), serde_json::Value::String(v.to_string())))
                    .collect(),
            )
        })
        .unwrap_or_else(|| serde_json::json!({}));
    if let Some(obj) = params.as_object_mut() {
        obj.insert(
            "email".to_string(),
            serde_json::Value::String(author.email().to_string()),
        );
        if let Some(tp) = author.token_prefix() {
            obj.insert(
                "token_prefix".to_string(),
                serde_json::Value::String(tp.to_string()),
            );
        }
    }
    let username = author
        .username_override()
        .unwrap_or_else(|| author.username());
    let res = sqlx::query(
        "INSERT INTO audit (workspace_id, username, operation, action_kind, resource, parameters) VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(w_id)
    .bind(username)
    .bind(operation)
    .bind(action_kind)
    .bind(resource)
    .bind(params)
    .execute(db)
    .await;
    match res {
        Ok(_) => Ok(()),
        Err(e) if E::ISOLATED => {
            tracing::error!("audit log insert failed (isolated, continuing): {e}");
            Ok(())
        }
        Err(e) => Err(Error::internal_err(format!("audit log insert failed: {e}"))),
    }
}

/// AUTHORIZATION: records entries, checks nothing. The caller must have authorized `author`
/// for the operation on every resource in `w_id` before calling.
#[cfg(not(feature = "private"))]
pub async fn audit_log_many<'c, E: AuditExecutor<'c>>(
    db: E,
    author: &impl AuditAuthorable,
    operation: &str,
    action_kind: ActionKind,
    w_id: &str,
    resources: &[String],
) -> Result<()> {
    let username = author
        .username_override()
        .unwrap_or_else(|| author.username())
        .to_string();
    let params = serde_json::json!({ "email": author.email() });
    let res = sqlx::query(
        "INSERT INTO audit (workspace_id, username, operation, action_kind, resource, parameters)
         SELECT $1, $2, $3, $4, r, $6 FROM unnest($5::text[]) AS r",
    )
    .bind(w_id)
    .bind(&username)
    .bind(operation)
    .bind(action_kind)
    .bind(resources)
    .bind(params)
    .execute(db)
    .await;
    match res {
        Ok(_) => Ok(()),
        Err(e) if E::ISOLATED => {
            tracing::error!("audit log insert failed (isolated, continuing): {e}");
            Ok(())
        }
        Err(e) => Err(Error::internal_err(format!("audit log insert failed: {e}"))),
    }
}

#[cfg(not(feature = "private"))]
const AUDIT_UNION: &str = "(SELECT workspace_id, id, timestamp, username, operation, action_kind, resource, parameters, NULL::varchar AS span FROM audit   UNION ALL   SELECT workspace_id, id, timestamp, username, operation, action_kind, resource, parameters, span FROM audit_partitioned) a";

#[cfg(not(feature = "private"))]
pub async fn list_audit(
    mut tx: Transaction<'_, Postgres>,
    w_id: String,
    pagination: Pagination,
    lq: ListAuditLogQuery,
) -> Result<Vec<AuditLog>> {
    use sqlx::QueryBuilder;
    let per_page = pagination.per_page.unwrap_or(100).min(1000) as i64;
    let offset = (pagination.page.unwrap_or(1).max(1) as i64 - 1) * per_page;
    let mut qb: QueryBuilder<Postgres> = QueryBuilder::new(format!(
        "SELECT workspace_id, id, timestamp, username, operation, action_kind, resource, parameters, span FROM {AUDIT_UNION} WHERE 1=1"
    ));
    if !lq.all_workspaces.unwrap_or(false) {
        qb.push(" AND workspace_id = ").push_bind(w_id);
    }
    if let Some(u) = lq.username {
        qb.push(" AND username = ").push_bind(u);
    }
    if let Some(op) = lq.operation {
        qb.push(" AND operation = ").push_bind(op);
    }
    if let Some(ops) = lq.operations {
        let v: Vec<String> = ops.split(',').map(|s| s.trim().to_string()).collect();
        qb.push(" AND operation = ANY(").push_bind(v).push(")");
    }
    if let Some(ops) = lq.exclude_operations {
        let v: Vec<String> = ops.split(',').map(|s| s.trim().to_string()).collect();
        qb.push(" AND operation <> ALL(").push_bind(v).push(")");
    }
    if let Some(ak) = lq.action_kind {
        qb.push(" AND action_kind = ")
            .push_bind(ak.to_lowercase())
            .push("::ACTION_KIND");
    }
    if let Some(r) = lq.resource {
        qb.push(" AND resource = ").push_bind(r);
    }
    if let Some(b) = lq.before {
        qb.push(" AND timestamp < ").push_bind(b);
    }
    if let Some(aft) = lq.after {
        qb.push(" AND timestamp > ").push_bind(aft);
    }
    if let Some(bid) = lq.before_id {
        qb.push(" AND id < ").push_bind(bid);
    }
    qb.push(" ORDER BY timestamp DESC, id DESC LIMIT ")
        .push_bind(per_page)
        .push(" OFFSET ")
        .push_bind(offset);
    let rows: Vec<AuditLog> = qb
        .build_query_as()
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| Error::internal_err(format!("listing audit logs: {e}")))?;
    tx.commit().await?;
    Ok(rows)
}

#[cfg(not(feature = "private"))]
pub async fn get_audit(mut tx: Transaction<'_, Postgres>, id: i32, w_id: &str) -> Result<AuditLog> {
    let row: Option<AuditLog> = sqlx::query_as(&format!(
        "SELECT workspace_id, id, timestamp, username, operation, action_kind, resource, parameters, span FROM {AUDIT_UNION} WHERE id = $1 AND workspace_id = $2"
    ))
    .bind(id as i64)
    .bind(w_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| Error::internal_err(format!("getting audit log: {e}")))?;
    tx.commit().await?;
    row.ok_or_else(|| Error::NotFound(format!("audit log {id} not found")))
}

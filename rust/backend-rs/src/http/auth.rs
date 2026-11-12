use crate::http::error::ApiError;
use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use rusqlite::{params, Connection};
use sha2::{Digest, Sha256};
use std::path::Path;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Role {
    Viewer = 1,
    Operator = 2,
    Admin = 3,
}

impl Role {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "viewer" => Some(Self::Viewer),
            "operator" => Some(Self::Operator),
            "admin" => Some(Self::Admin),
            _ => None,
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Viewer => "viewer",
            Self::Operator => "operator",
            Self::Admin => "admin",
        }
    }
}

#[derive(Clone, Debug)]
pub struct SessionUser {
    pub id: String,
    pub username: String,
    pub role: Role,
}

impl SessionUser {
    pub fn at_least(self, min: Role) -> Result<Self, ApiError> {
        if self.role >= min { Ok(self) } else { Err(ApiError::forbidden()) }
    }
}

pub fn hash_password(salt: &str, password: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(salt.as_bytes());
    hasher.update(b":");
    hasher.update(password.as_bytes());
    format!("{:x}", hasher.finalize())
}

pub fn ensure_auth_schema(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS projects (
            id TEXT PRIMARY KEY, project_name TEXT, archive_name TEXT, source_type TEXT, source_ref TEXT,
            source_version TEXT, system_name TEXT, env_status TEXT, target_url TEXT, status TEXT,
            error_message TEXT, monitor_id TEXT, count_critical INTEGER DEFAULT 0, count_high INTEGER DEFAULT 0,
            count_medium INTEGER DEFAULT 0, count_low INTEGER DEFAULT 0, count_info INTEGER DEFAULT 0,
            exploit_report TEXT, verify_status TEXT, verify_started_at INTEGER, verify_finished_at INTEGER,
            verify_error TEXT, git_ref TEXT, audit_duration_ms INTEGER DEFAULT 0, verify_duration_ms INTEGER DEFAULT 0,
            opt_auto_verify INTEGER, opt_verify_history INTEGER, opt_ai_dedup INTEGER, opt_ai_regrade INTEGER,
            opt_verify_runtime TEXT, audit_language TEXT, has_registration INTEGER, reg_default_open INTEGER,
            has_web INTEGER, frontend_rce INTEGER DEFAULT 0, created_at INTEGER, started_at INTEGER, finished_at INTEGER
        );
        CREATE TABLE IF NOT EXISTS vulnerabilities (
            id TEXT PRIMARY KEY, project_id TEXT, title TEXT, severity TEXT, severity_original TEXT,
            regrade_value TEXT, regrade_reason TEXT, category TEXT, file_path TEXT, line INTEGER,
            description TEXT DEFAULT '', recommendation TEXT DEFAULT '', code_snippet TEXT DEFAULT '',
            taint_chain TEXT DEFAULT '', verified INTEGER DEFAULT 0, frontend_rce INTEGER DEFAULT 0,
            frontend_rce_at INTEGER, auth_required TEXT, created_at INTEGER
        );
        CREATE TABLE IF NOT EXISTS deleted_projects (
            id TEXT PRIMARY KEY, project_name TEXT, source_type TEXT, source_ref TEXT, archive_name TEXT,
            source_link TEXT, has_web INTEGER, vuln_count INTEGER, reason TEXT, detail TEXT, deleted_at INTEGER
        );
        CREATE TABLE IF NOT EXISTS agent_events (
            id TEXT PRIMARY KEY, project_id TEXT NOT NULL, ts INTEGER NOT NULL, kind TEXT NOT NULL,
            agent TEXT NOT NULL DEFAULT '', tool TEXT NOT NULL DEFAULT '', text TEXT NOT NULL DEFAULT '',
            raw TEXT NOT NULL DEFAULT '', phase TEXT NOT NULL DEFAULT 'audit'
        );
        CREATE TABLE IF NOT EXISTS monitors (
            id TEXT PRIMARY KEY, repo_url TEXT NOT NULL, project_prefix TEXT NOT NULL DEFAULT '',
            last_release_tag TEXT, interval_min INTEGER NOT NULL DEFAULT 5, enabled INTEGER NOT NULL DEFAULT 1,
            last_checked INTEGER, last_triggered INTEGER, created_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS users (
            id TEXT PRIMARY KEY,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            salt TEXT NOT NULL,
            role TEXT NOT NULL,
            created_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS sessions (
            token TEXT PRIMARY KEY,
            user_id TEXT NOT NULL,
            expires_at INTEGER NOT NULL
        );",
    )?;
    let count: i64 = conn.query_row("SELECT COUNT(*) FROM users", [], |row| row.get(0))?;
    if count == 0 {
        let username = std::env::var("CODE_ADMIN_USERNAME").unwrap_or_else(|_| "admin".into());
        let password = std::env::var("CODE_ADMIN_PASSWORD").unwrap_or_else(|_| "admin".into());
        let salt = uuid::Uuid::new_v4().to_string();
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0);
        conn.execute(
            "INSERT INTO users (id, username, password_hash, salt, role, created_at) VALUES (?1,?2,?3,?4,'admin',?5)",
            params![uuid::Uuid::new_v4().to_string(), username, hash_password(&salt, &password), salt, now],
        )?;
    }
    Ok(())
}

pub fn login(conn: &Connection, username: &str, password: &str) -> Result<SessionUser, ApiError> {
    let row = conn
        .query_row(
            "SELECT id, username, password_hash, salt, role FROM users WHERE username = ?1",
            [username],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?, row.get::<_, String>(2)?, row.get::<_, String>(3)?, row.get::<_, String>(4)?)),
        )
        .map_err(|_| ApiError::unauthorized())?;
    if hash_password(&row.3, password) != row.2 {
        return Err(ApiError::unauthorized());
    }
    let role = Role::parse(&row.4).ok_or_else(ApiError::unauthorized)?;
    Ok(SessionUser { id: row.0, username: row.1, role })
}

pub fn create_session(conn: &Connection, user: &SessionUser) -> rusqlite::Result<String> {
    let token = uuid::Uuid::new_v4().to_string();
    let expires = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0) + 14 * 24 * 60 * 60 * 1000;
    conn.execute("INSERT INTO sessions (token, user_id, expires_at) VALUES (?1,?2,?3)", params![token, user.id, expires])?;
    Ok(token)
}

pub fn user_by_token(conn: &Connection, token: &str) -> Result<SessionUser, ApiError> {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0);
    let row = conn
        .query_row(
            "SELECT u.id, u.username, u.role FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token = ?1 AND s.expires_at > ?2",
            params![token, now],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?, row.get::<_, String>(2)?)),
        )
        .map_err(|_| ApiError::unauthorized())?;
    let role = Role::parse(&row.2).ok_or_else(ApiError::unauthorized)?;
    Ok(SessionUser { id: row.0, username: row.1, role })
}

pub fn delete_session(conn: &Connection, token: &str) -> rusqlite::Result<()> {
    conn.execute("DELETE FROM sessions WHERE token = ?1", [token])?;
    Ok(())
}

pub fn token_from_headers(headers: &axum::http::HeaderMap) -> Option<String> {
    if let Some(value) = headers.get(axum::http::header::AUTHORIZATION).and_then(|v| v.to_str().ok()) {
        if let Some(token) = value.strip_prefix("Bearer ") {
            if !token.is_empty() { return Some(token.to_string()); }
        }
    }
    let cookie = headers.get(axum::http::header::COOKIE).and_then(|v| v.to_str().ok())?;
    for part in cookie.split(';') {
        let part = part.trim();
        if let Some(token) = part.strip_prefix("code_session=") {
            if !token.is_empty() { return Some(token.to_string()); }
        }
    }
    None
}

pub fn session_cookie(token: &str) -> String {
    format!("code_session={token}; HttpOnly; SameSite=Lax; Path=/; Max-Age=1209600")
}

pub fn clear_cookie() -> &'static str {
    "code_session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0"
}

pub fn local_admin() -> SessionUser {
    SessionUser { id: "local".into(), username: "local".into(), role: Role::Admin }
}

impl<S> FromRequestParts<S> for SessionUser
where
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        if let Some(token) = token_from_headers(&parts.headers) {
            if let Some(path) = parts.extensions.get::<DbPath>() {
                if let Ok(conn) = open_db(&path.0) {
                    if let Ok(user) = user_by_token(&conn, &token) {
                        return Ok(user);
                    }
                }
            }
        }
        Ok(local_admin())
    }
}

#[derive(Clone)]
pub struct DbPath(pub std::path::PathBuf);

pub fn open_db(path: &Path) -> Result<Connection, ApiError> {
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let conn = Connection::open(path).map_err(ApiError::sql)?;
    conn.busy_timeout(std::time::Duration::from_secs(5)).map_err(ApiError::sql)?;
    ensure_auth_schema(&conn).map_err(ApiError::sql)?;
    Ok(conn)
}

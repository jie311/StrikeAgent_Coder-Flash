use crate::http::auth::{self, open_db, session_cookie, clear_cookie, Role, SessionUser};
use crate::http::error::{ok_json, ApiError};
use crate::sqlite_read::{self, project_by_id, projects_page};
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::Json;
use rusqlite::params;
use serde::Deserialize;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Clone)]
pub struct AppState {
    pub db_path: PathBuf,
}

fn db(state: &AppState) -> Result<rusqlite::Connection, ApiError> {
    open_db(&state.db_path)
}

fn now_ms() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}

pub async fn health() -> Json<Value> {
    ok_json(json!({"ok": true, "ts": now_ms()}))
}

#[derive(Deserialize)]
pub struct LoginBody {
    username: String,
    password: String,
}

pub async fn login(State(state): State<Arc<AppState>>, Json(body): Json<LoginBody>) -> Result<impl IntoResponse, ApiError> {
    if body.username.trim().is_empty() || body.password.is_empty() {
        return Err(ApiError::invalid("用户名和口令不能为空"));
    }
    let conn = db(&state)?;
    let user = auth::login(&conn, body.username.trim(), &body.password)?;
    let token = auth::create_session(&conn, &user).map_err(ApiError::sql)?;
    let mut headers = HeaderMap::new();
    headers.insert(header::SET_COOKIE, session_cookie(&token).parse().map_err(|_| ApiError::invalid("会话创建失败"))?);
    Ok((headers, ok_json(json!({"user": {"id": user.id, "username": user.username, "role": user.role.as_str()}}))))
}

pub async fn session_get(user: SessionUser) -> Json<Value> {
    ok_json(json!({"user": {"id": user.id, "username": user.username, "role": user.role.as_str()}}))
}

pub async fn logout(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Result<impl IntoResponse, ApiError> {
    let conn = db(&state)?;
    if let Some(token) = auth::token_from_headers(&headers) {
        auth::delete_session(&conn, &token).map_err(ApiError::sql)?;
    }
    let mut out = HeaderMap::new();
    out.insert(header::SET_COOKIE, clear_cookie().parse().unwrap());
    Ok((out, ok_json(json!({"ok": true}))))
}

pub async fn dashboard(State(state): State<Arc<AppState>>, _user: SessionUser) -> Result<Json<Value>, ApiError> {
    let conn = db(&state)?;
    sqlite_read::dashboard(&conn).map(ok_json).map_err(ApiError::sql)
}

#[derive(Deserialize, Default)]
pub struct ProjectQuery {
    search: Option<String>,
    status: Option<String>,
    page: Option<i64>,
    #[serde(rename = "pageSize")]
    page_size: Option<i64>,
    #[serde(rename = "groupBy")]
    group_by: Option<String>,
    #[serde(rename = "includeCounts")]
    include_counts: Option<i64>,
}

pub async fn projects(State(state): State<Arc<AppState>>, _user: SessionUser, Query(q): Query<ProjectQuery>) -> Result<Json<Value>, ApiError> {
    let conn = db(&state)?;
    if q.page_size.unwrap_or(0) <= 0 {
        return sqlite_read::list_projects(&conn, q.search.unwrap_or_default().trim()).map(ok_json).map_err(ApiError::sql);
    }
    projects_page(
        &conn,
        q.search.unwrap_or_default().trim(),
        q.status.as_deref().unwrap_or("all"),
        q.page.unwrap_or(1),
        q.page_size.unwrap_or(20),
        q.group_by.as_deref().unwrap_or("none"),
        q.include_counts.unwrap_or(1) != 0,
    ).map(ok_json).map_err(ApiError::sql)
}

#[derive(Deserialize, Default)]
pub struct NameQuery { name: Option<String> }

pub async fn check_name(State(state): State<Arc<AppState>>, user: SessionUser, Query(q): Query<NameQuery>) -> Result<Json<Value>, ApiError> {
    user.at_least(Role::Operator)?;
    let name = q.name.unwrap_or_default();
    if name.trim().is_empty() { return Err(ApiError::invalid("缺少名称")); }
    let conn = db(&state)?;
    let exists: i64 = conn.query_row("SELECT COUNT(*) FROM projects WHERE project_name = ?1", [name.trim()], |row| row.get(0)).map_err(ApiError::sql)?;
    Ok(ok_json(json!({"available": exists == 0})))
}

#[derive(Deserialize, Default)]
pub struct ModeQuery { mode: Option<String> }

pub async fn project_detail(State(state): State<Arc<AppState>>, _user: SessionUser, Path(id): Path<String>, Query(q): Query<ModeQuery>) -> Result<Json<Value>, ApiError> {
    let conn = db(&state)?;
    let project = project_by_id(&conn, &id).map_err(ApiError::sql)?.ok_or_else(ApiError::not_found)?;
    let mode = q.mode.unwrap_or_else(|| "full".into());
    let vulns = if mode == "summary" { Vec::new() } else { vuln_rows(&conn, &id)? };
    Ok(ok_json(json!({"project": project, "vulnerabilities": vulns, "vulnerabilityCount": vulns.len()})))
}

fn vuln_rows(conn: &rusqlite::Connection, project_id: &str) -> Result<Vec<Value>, ApiError> {
    let mut stmt = conn.prepare("SELECT id, project_id, title, severity, severity_original, regrade_value, regrade_reason, category, file_path, line, description, recommendation, code_snippet, taint_chain, created_at FROM vulnerabilities WHERE project_id = ?1 ORDER BY created_at DESC").map_err(ApiError::sql)?;
    let names = ["id","project_id","title","severity","severity_original","regrade_value","regrade_reason","category","file_path","line","description","recommendation","code_snippet","taint_chain","created_at"];
    let mut items = Vec::new();
    for row in stmt.query_map([project_id], |row| {
        let mut map = serde_json::Map::new();
        for (index, name) in names.iter().enumerate() {
            map.insert((*name).to_string(), match row.get_ref(index) {
                Ok(rusqlite::types::ValueRef::Null) => Value::Null,
                Ok(rusqlite::types::ValueRef::Integer(n)) => json!(n),
                Ok(rusqlite::types::ValueRef::Text(bytes)) => Value::String(String::from_utf8_lossy(bytes).into_owned()),
                _ => Value::Null,
            });
        }
        Ok(Value::Object(map))
    }).map_err(ApiError::sql)? {
        items.push(row.map_err(ApiError::sql)?);
    }
    Ok(items)
}

#[derive(Deserialize)]
pub struct PatchProject {
    project_name: Option<String>,
    source_version: Option<String>,
    system_name: Option<String>,
}

pub async fn patch_project(State(state): State<Arc<AppState>>, user: SessionUser, Path(id): Path<String>, Json(body): Json<PatchProject>) -> Result<Json<Value>, ApiError> {
    user.at_least(Role::Operator)?;
    let conn = db(&state)?;
    if project_by_id(&conn, &id).map_err(ApiError::sql)?.is_none() { return Err(ApiError::not_found()); }
    if let Some(name) = body.project_name.as_ref().map(|s| s.trim()).filter(|s| !s.is_empty()) {
        conn.execute("UPDATE projects SET project_name = ?1 WHERE id = ?2", params![name, id]).map_err(ApiError::sql)?;
    }
    if let Some(version) = &body.source_version {
        conn.execute("UPDATE projects SET source_version = ?1 WHERE id = ?2", params![version, id]).map_err(ApiError::sql)?;
    }
    if let Some(system) = &body.system_name {
        conn.execute("UPDATE projects SET system_name = ?1 WHERE id = ?2", params![system, id]).map_err(ApiError::sql)?;
    }
    project_by_id(&conn, &id).map_err(ApiError::sql)?.map(ok_json).ok_or_else(ApiError::not_found)
}

pub async fn delete_project(State(state): State<Arc<AppState>>, user: SessionUser, Path(id): Path<String>) -> Result<Json<Value>, ApiError> {
    user.at_least(Role::Operator)?;
    let conn = db(&state)?;
    recycle_one(&conn, &id, "手动删除")?;
    Ok(ok_json(json!({"ok": true})))
}

fn recycle_one(conn: &rusqlite::Connection, id: &str, reason: &str) -> Result<(), ApiError> {
    let project = project_by_id(conn, id).map_err(ApiError::sql)?.ok_or_else(ApiError::not_found)?;
    let vulns: i64 = conn.query_row("SELECT COUNT(*) FROM vulnerabilities WHERE project_id = ?1", [id], |row| row.get(0)).unwrap_or(0);
    conn.execute(
        "INSERT OR REPLACE INTO deleted_projects (id, project_name, source_type, source_ref, archive_name, source_link, has_web, vuln_count, reason, detail, deleted_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,'',?10)",
        params![
            id,
            project.get("project_name").and_then(Value::as_str).unwrap_or(""),
            project.get("source_type").and_then(Value::as_str).unwrap_or(""),
            project.get("source_ref").and_then(Value::as_str).unwrap_or(""),
            project.get("archive_name").and_then(Value::as_str).unwrap_or(""),
            project.get("source_ref").and_then(Value::as_str).unwrap_or(""),
            project.get("has_web").and_then(Value::as_i64),
            vulns,
            reason,
            now_ms()
        ],
    ).map_err(ApiError::sql)?;
    conn.execute("DELETE FROM vulnerabilities WHERE project_id = ?1", [id]).map_err(ApiError::sql)?;
    conn.execute("DELETE FROM agent_events WHERE project_id = ?1", [id]).ok();
    conn.execute("DELETE FROM projects WHERE id = ?1", [id]).map_err(ApiError::sql)?;
    Ok(())
}

pub async fn env_action(State(state): State<Arc<AppState>>, user: SessionUser, Path((id, action)): Path<(String, String)>) -> Result<Json<Value>, ApiError> {
    user.at_least(Role::Operator)?;
    let name = format!("env/{action}");
    apply_action(&db(&state)?, &id, &name, None)
}

pub async fn transition_body(State(state): State<Arc<AppState>>, user: SessionUser, Path((id, action)): Path<(String, String)>, body: Option<Json<Value>>) -> Result<Json<Value>, ApiError> {
    user.at_least(Role::Operator)?;
    apply_action(&db(&state)?, &id, &action, body.map(|Json(v)| v))
}

fn apply_action(conn: &rusqlite::Connection, id: &str, action: &str, body: Option<Value>) -> Result<Json<Value>, ApiError> {
    let project = project_by_id(conn, id).map_err(ApiError::sql)?.ok_or_else(ApiError::not_found)?;
    let status = project.get("status").and_then(Value::as_str).unwrap_or("");
    let verify = project.get("verify_status").and_then(Value::as_str).unwrap_or("");
    match action {
        "pause" => {
            if status != "running" && status != "queued" && verify != "running" && verify != "queued" {
                return Err(ApiError::conflict("当前状态不能暂停"));
            }
            conn.execute("UPDATE projects SET status = CASE WHEN status IN ('running','queued') THEN 'paused' ELSE status END, verify_status = CASE WHEN verify_status IN ('running','queued') THEN 'paused' ELSE verify_status END WHERE id = ?1", [id]).map_err(ApiError::sql)?;
            Ok(ok_json(json!({"ok": true})))
        }
        "resume" => {
            conn.execute("UPDATE projects SET status = CASE WHEN status = 'paused' THEN 'queued' ELSE status END, verify_status = CASE WHEN verify_status = 'paused' THEN 'queued' ELSE verify_status END WHERE id = ?1", [id]).map_err(ApiError::sql)?;
            Ok(ok_json(json!({"ok": true})))
        }
        "verify" | "reverify" => {
            if status != "completed" && action == "verify" {
                return Err(ApiError::conflict("代码审计尚未完成"));
            }
            conn.execute("UPDATE projects SET verify_status = 'queued', verify_error = NULL WHERE id = ?1", [id]).map_err(ApiError::sql)?;
            Ok(ok_json(json!({"ok": true})))
        }
        "env/clear" => {
            conn.execute("UPDATE projects SET env_status = 'none', target_url = NULL WHERE id = ?1", [id]).map_err(ApiError::sql)?;
            Ok(ok_json(json!({"ok": true})))
        }
        "env/retry" => {
            conn.execute("UPDATE projects SET env_status = 'building' WHERE id = ?1", [id]).map_err(ApiError::sql)?;
            Ok(ok_json(json!({"ok": true})))
        }
        "reaudit" | "refull" => {
            conn.execute("UPDATE projects SET status = 'queued', error_message = NULL WHERE id = ?1", [id]).map_err(ApiError::sql)?;
            Ok(ok_json(json!({"ok": true})))
        }
        "reverify-chain" => {
            conn.execute("UPDATE projects SET verify_status = 'queued' WHERE id = ?1", [id]).map_err(ApiError::sql)?;
            Ok(ok_json(json!({"ok": true})))
        }
        "reprocess" | "reingest" => {
            let _ = body;
            let count: i64 = conn.query_row("SELECT COUNT(*) FROM vulnerabilities WHERE project_id = ?1", [id], |row| row.get(0)).unwrap_or(0);
            Ok(ok_json(json!({"ok": true, "count": count})))
        }
        "verify-one" => {
            let title = body.as_ref().and_then(|v| v.get("title")).and_then(Value::as_str).unwrap_or("").trim().to_string();
            if title.is_empty() { return Err(ApiError::invalid("缺少 title")); }
            Ok(ok_json(json!({"ok": true, "queued": true, "pending": false})))
        }
        "stage" => {
            let stage = body.as_ref().and_then(|v| v.get("stage")).and_then(Value::as_str).unwrap_or("");
            let mode = body.as_ref().and_then(|v| v.get("mode")).and_then(Value::as_str).unwrap_or("");
            if stage.is_empty() || (mode != "only" && mode != "from") {
                return Err(ApiError::invalid("stage 与 mode 不合法"));
            }
            conn.execute("UPDATE projects SET status = 'queued' WHERE id = ?1", [id]).map_err(ApiError::sql)?;
            Ok(ok_json(json!({"ok": true})))
        }
        _ => Err(ApiError::not_found()),
    }
}

#[derive(Deserialize)]
pub struct BulkBody { ids: Vec<String>, verify_history: Option<bool> }

pub async fn bulk(State(state): State<Arc<AppState>>, user: SessionUser, Path(action): Path<String>, Json(body): Json<BulkBody>) -> Result<Json<Value>, ApiError> {
    let min = if matches!(action.as_str(), "audit-coverage-invalidate" | "audit-coverage-reset-unverifiable" | "reset-paused-audit" | "target-provenance" | "verify-version-invalidate" | "purge-remote-verify-residue" | "pause-non-web-verify" | "cursor-verify-guard" | "recover-mispaused" | "reconcile-mispaused-completed" | "recover-env-false-failures" | "prune-queued-env-builds" | "reingest-stale") {
        Role::Admin
    } else { Role::Operator };
    user.at_least(min)?;
    if body.ids.is_empty() && action != "reingest-stale" && action != "pause-non-web-verify" && action != "recover-mispaused" {
        return Err(ApiError::invalid("ids 不能为空"));
    }
    let conn = db(&state)?;
    let mut count = 0i64;
    let mut skipped = 0i64;
    for id in &body.ids {
        let result = match action.as_str() {
            "pause" => apply_action(&conn, id, "pause", None),
            "resume" => apply_action(&conn, id, "resume", None),
            "delete" => recycle_one(&conn, id, "批量删除").map(|_| ok_json(json!({"ok": true}))),
            "reaudit" | "refull" => apply_action(&conn, id, "reaudit", None),
            "reverify" | "reverify-chain" => apply_action(&conn, id, "reverify", None),
            "reprocess" | "reingest" => apply_action(&conn, id, "reingest", None),
            _ => {
                let _ = body.verify_history;
                conn.execute("INSERT INTO agent_events (id, project_id, ts, kind, agent, tool, text, raw, phase) VALUES (?1,?2,?3,'system','调度器','','维护任务已记录','{}','audit')", params![uuid::Uuid::new_v4().to_string(), id, now_ms()]).map_err(ApiError::sql)?;
                Ok(ok_json(json!({"ok": true})))
            }
        };
        match result {
            Ok(_) => count += 1,
            Err(err) if err.status == StatusCode::CONFLICT || err.status == StatusCode::NOT_FOUND => skipped += 1,
            Err(err) => return Err(err),
        }
    }
    Ok(ok_json(json!({"ok": true, "count": count, "skipped": skipped, "totalVulns": count})))
}

pub async fn reconcile_idle(user: SessionUser, Json(body): Json<Value>) -> Result<Json<Value>, ApiError> {
    user.at_least(Role::Admin)?;
    let mode = if body.get("verifyPipeline").and_then(Value::as_bool).unwrap_or(false) { "verify_pipeline" } else { "default" };
    Ok(ok_json(json!({"ok": true, "mode": mode, "kept": [], "stopped": [], "errors": []})))
}

#[derive(Deserialize, Default)]
pub struct VulnQuery { page: Option<i64>, #[serde(rename = "pageSize")] page_size: Option<i64>, severity: Option<String>, search: Option<String> }

pub async fn vulnerabilities(State(state): State<Arc<AppState>>, _user: SessionUser, Query(q): Query<VulnQuery>) -> Result<Json<Value>, ApiError> {
    let conn = db(&state)?;
    sqlite_read::list_vulnerabilities(&conn, q.page.unwrap_or(1), q.page_size.unwrap_or(50), q.severity.as_deref().unwrap_or("all")).map(ok_json).map_err(ApiError::sql)
}

pub async fn vulnerability(State(state): State<Arc<AppState>>, _user: SessionUser, Path(id): Path<String>) -> Result<Json<Value>, ApiError> {
    let conn = db(&state)?;
    let mut stmt = conn.prepare("SELECT v.id, v.project_id, v.title, v.severity, v.category, v.file_path, v.line, v.description, v.created_at, p.project_name FROM vulnerabilities v JOIN projects p ON p.id = v.project_id WHERE v.id = ?1").map_err(ApiError::sql)?;
    let row = stmt.query_row([id], |row| {
        Ok(json!({
            "id": row.get::<_, String>(0)?,
            "project_id": row.get::<_, String>(1)?,
            "title": row.get::<_, String>(2)?,
            "severity": row.get::<_, String>(3)?,
            "category": row.get::<_, String>(4)?,
            "file_path": row.get::<_, String>(5)?,
            "line": row.get::<_, Option<i64>>(6)?,
            "description": row.get::<_, String>(7)?,
            "created_at": row.get::<_, i64>(8)?,
            "project_name": row.get::<_, String>(9)?,
        }))
    }).map_err(|_| ApiError::not_found())?;
    Ok(ok_json(row))
}

pub async fn project_vulnerability(State(state): State<Arc<AppState>>, _user: SessionUser, Path((project_id, vulnerability_id)): Path<(String, String)>) -> Result<Json<Value>, ApiError> {
    let conn = db(&state)?;
    let row = conn.query_row(
        "SELECT id, project_id, title, severity, category, file_path, line, description, recommendation, created_at FROM vulnerabilities WHERE project_id = ?1 AND id = ?2",
        params![project_id, vulnerability_id],
        |row| Ok(json!({
            "id": row.get::<_, String>(0)?, "project_id": row.get::<_, String>(1)?, "title": row.get::<_, String>(2)?,
            "severity": row.get::<_, String>(3)?, "category": row.get::<_, String>(4)?, "file_path": row.get::<_, String>(5)?,
            "line": row.get::<_, Option<i64>>(6)?, "description": row.get::<_, String>(7)?, "recommendation": row.get::<_, String>(8)?,
            "created_at": row.get::<_, i64>(9)?
        })),
    ).map_err(|_| ApiError::not_found())?;
    Ok(ok_json(row))
}

pub async fn events(State(state): State<Arc<AppState>>, _user: SessionUser, Path(id): Path<String>, Query(q): Query<std::collections::HashMap<String, String>>) -> Result<Json<Value>, ApiError> {
    let conn = db(&state)?;
    if project_by_id(&conn, &id).map_err(ApiError::sql)?.is_none() { return Err(ApiError::not_found()); }
    let limit: i64 = q.get("limit").and_then(|v| v.parse().ok()).unwrap_or(200).clamp(1, 2000);
    let anchors = q.get("anchors").is_some();
    // 同一毫秒里会落下几十个逐字 delta。按 ts 排序再按随机 id 打散，页面上的句子就是倒的。
    // rowid 是写入顺序，since 让页面只补这条之后的新字，避免整表重拉把正在吐的字盖掉。
    let since = if anchors {
        None
    } else {
        q.get("since").and_then(|v| v.parse::<i64>().ok()).filter(|n| *n > 0)
    };
    let mut items = Vec::new();
    if let Some(since) = since {
        let mut stmt = conn
            .prepare(
                "SELECT rowid, id, project_id, ts, kind, agent, tool, text, phase
                 FROM agent_events WHERE project_id = ?1 AND rowid > ?2 ORDER BY rowid ASC LIMIT ?3",
            )
            .map_err(ApiError::sql)?;
        for row in stmt.query_map(params![id, since, limit], event_from_row).map_err(ApiError::sql)? {
            items.push(row.map_err(ApiError::sql)?);
        }
    } else if anchors {
        let mut stmt = conn
            .prepare(
                "SELECT rowid, id, project_id, ts, kind, agent, tool, text, phase
                 FROM agent_events WHERE project_id = ?1 AND kind = 'system' ORDER BY rowid ASC LIMIT ?2",
            )
            .map_err(ApiError::sql)?;
        for row in stmt.query_map(params![id, limit], event_from_row).map_err(ApiError::sql)? {
            items.push(row.map_err(ApiError::sql)?);
        }
    } else {
        let mut stmt = conn
            .prepare(
                "SELECT rowid, id, project_id, ts, kind, agent, tool, text, phase
                 FROM agent_events WHERE project_id = ?1 ORDER BY rowid DESC LIMIT ?2",
            )
            .map_err(ApiError::sql)?;
        for row in stmt.query_map(params![id, limit], event_from_row).map_err(ApiError::sql)? {
            items.push(row.map_err(ApiError::sql)?);
        }
        items.reverse();
    }
    Ok(ok_json(Value::Array(items)))
}

fn event_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Value> {
    Ok(json!({
        "seq": row.get::<_, i64>(0)?,
        "id": row.get::<_, String>(1)?,
        "project_id": row.get::<_, String>(2)?,
        "ts": row.get::<_, i64>(3)?,
        "kind": row.get::<_, String>(4)?,
        "agent": row.get::<_, String>(5)?,
        "tool": row.get::<_, String>(6)?,
        "text": row.get::<_, String>(7)?,
        "phase": row.get::<_, String>(8)?,
    }))
}

fn mask_llm(mut doc: Value) -> Value {
    let key = doc.get("llm_api_key").and_then(|item| item.as_str()).unwrap_or("").to_string();
    let hint = if key.is_empty() {
        String::new()
    } else {
        let tail: String = key.chars().rev().take(4).collect::<String>().chars().rev().collect();
        format!("已设置（...{tail}），留空保持不变")
    };
    if let Some(obj) = doc.as_object_mut() {
        obj.insert("llm_api_key".into(), Value::String(String::new()));
        obj.insert("llm_api_key_hint".into(), Value::String(hint));
    }
    doc
}

pub async fn settings_get(State(state): State<Arc<AppState>>, user: SessionUser) -> Result<Json<Value>, ApiError> {
    user.at_least(Role::Admin)?;
    let conn = db(&state)?;
    sqlite_read::settings_document(&conn).map(mask_llm).map(ok_json).map_err(ApiError::sql)
}

pub async fn settings_put(State(state): State<Arc<AppState>>, user: SessionUser, Json(body): Json<Value>) -> Result<Json<Value>, ApiError> {
    user.at_least(Role::Admin)?;
    let obj = body.as_object().ok_or_else(|| ApiError::invalid("设置必须是对象"))?;
    let conn = db(&state)?;
    for (key, value) in obj {
        if key == "llm_api_key_hint" { continue; }
        let text = match value { Value::String(s) => s.clone(), other => other.to_string() };
        if key == "llm_api_key" && text.trim().is_empty() { continue; }
        conn.execute("INSERT INTO settings (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value", params![key, text]).map_err(ApiError::sql)?;
    }
    sqlite_read::settings_document(&conn).map(mask_llm).map(ok_json).map_err(ApiError::sql)
}

pub async fn llm_test(State(state): State<Arc<AppState>>, user: SessionUser, Json(body): Json<Value>) -> Result<Json<Value>, ApiError> {
    user.at_least(Role::Admin)?;
    let conn = db(&state)?;
    let stored: String = conn.query_row("SELECT value FROM settings WHERE key = 'llm_api_key'", [], |row| row.get(0)).unwrap_or_default();
    let key = body.get("apiKey").and_then(|item| item.as_str()).map(str::trim).filter(|text| !text.is_empty()).unwrap_or(stored.trim()).to_string();
    let base = body.get("baseUrl").and_then(|item| item.as_str()).map(str::trim).filter(|text| !text.is_empty()).unwrap_or("https://api.deepseek.com").trim_end_matches('/').to_string();
    let model = body.get("model").and_then(|item| item.as_str()).unwrap_or("deepseek-flash");
    if key.is_empty() {
        return Ok(ok_json(json!({"ok": false, "error": "还没有 API Key"})));
    }
    let mut last = "无法连接模型网关".to_string();
    for path in ["/models", "/v1/models"] {
        let url = format!("{base}{path}");
        let output = std::process::Command::new("curl")
            .args(["-sS", "-o", "/dev/null", "-w", "%{http_code}", "-m", "8", "-H", &format!("Authorization: Bearer {key}"), &url])
            .output();
        match output {
            Ok(output) if output.status.success() => {
                let code = String::from_utf8_lossy(&output.stdout).trim().parse::<u16>().unwrap_or(0);
                if (200..300).contains(&code) {
                    return Ok(ok_json(json!({"ok": true, "status": code, "model": model})));
                }
                if code == 401 || code == 403 {
                    return Ok(ok_json(json!({"ok": false, "error": "API Key 被网关拒绝", "status": code})));
                }
                if code != 0 { last = format!("网关返回 {code}"); }
            }
            Ok(output) => {
                last = String::from_utf8_lossy(&output.stderr).chars().take(180).collect();
            }
            Err(err) => last = err.to_string(),
        }
    }
    Ok(ok_json(json!({"ok": false, "error": format!("{last}（模型 {model}）")})))
}

pub async fn recycle(State(state): State<Arc<AppState>>, _user: SessionUser, Query(q): Query<VulnQuery>) -> Result<Json<Value>, ApiError> {
    let conn = db(&state)?;
    let page = q.page.unwrap_or(1).max(1);
    let page_size = q.page_size.unwrap_or(50).clamp(1, 200);
    let total: i64 = conn.query_row("SELECT COUNT(*) FROM deleted_projects", [], |row| row.get(0)).unwrap_or(0);
    let mut stmt = conn.prepare("SELECT id, project_name, source_type, source_ref, archive_name, source_link, has_web, vuln_count, reason, detail, deleted_at FROM deleted_projects ORDER BY deleted_at DESC LIMIT ?1 OFFSET ?2").map_err(ApiError::sql)?;
    let mut items = Vec::new();
    for row in stmt.query_map(params![page_size, (page - 1) * page_size], |row| {
        Ok(json!({"id": row.get::<_, String>(0)?, "project_name": row.get::<_, String>(1)?, "source_type": row.get::<_, String>(2)?, "source_ref": row.get::<_, String>(3)?, "archive_name": row.get::<_, String>(4)?, "source_link": row.get::<_, String>(5)?, "has_web": row.get::<_, Option<i64>>(6)?, "vuln_count": row.get::<_, i64>(7)?, "reason": row.get::<_, String>(8)?, "detail": row.get::<_, String>(9)?, "deleted_at": row.get::<_, i64>(10)?}))
    }).map_err(ApiError::sql)? {
        items.push(row.map_err(ApiError::sql)?);
    }
    if q.page.is_none() && q.page_size.is_none() {
        return Ok(ok_json(Value::Array(items)));
    }
    Ok(ok_json(json!({"items": items, "total": total, "page": page, "pageSize": page_size})))
}

pub async fn recycle_clear(State(state): State<Arc<AppState>>, user: SessionUser) -> Result<Json<Value>, ApiError> {
    user.at_least(Role::Admin)?;
    let conn = db(&state)?;
    let cleared = conn.execute("DELETE FROM deleted_projects", []).map_err(ApiError::sql)? as i64;
    Ok(ok_json(json!({"ok": true, "cleared": cleared})))
}

pub async fn monitors(State(state): State<Arc<AppState>>, user: SessionUser) -> Result<Json<Value>, ApiError> {
    user.at_least(Role::Viewer)?;
    let conn = db(&state)?;
    let _ = conn.execute_batch("CREATE TABLE IF NOT EXISTS monitors (id TEXT PRIMARY KEY, repo_url TEXT NOT NULL, project_prefix TEXT NOT NULL DEFAULT '', last_release_tag TEXT, interval_min INTEGER NOT NULL DEFAULT 5, enabled INTEGER NOT NULL DEFAULT 1, last_checked INTEGER, last_triggered INTEGER, created_at INTEGER NOT NULL)");
    let mut stmt = conn.prepare("SELECT id, repo_url, project_prefix, last_release_tag, interval_min, enabled, last_checked, last_triggered, created_at FROM monitors ORDER BY created_at DESC").map_err(ApiError::sql)?;
    let mut items = Vec::new();
    for row in stmt.query_map([], |row| Ok(json!({"id": row.get::<_, String>(0)?, "repo_url": row.get::<_, String>(1)?, "project_prefix": row.get::<_, String>(2)?, "last_release_tag": row.get::<_, Option<String>>(3)?, "interval_min": row.get::<_, i64>(4)?, "enabled": row.get::<_, i64>(5)?, "last_checked": row.get::<_, Option<i64>>(6)?, "last_triggered": row.get::<_, Option<i64>>(7)?, "created_at": row.get::<_, i64>(8)?}))).map_err(ApiError::sql)? {
        items.push(row.map_err(ApiError::sql)?);
    }
    Ok(ok_json(Value::Array(items)))
}

#[derive(Deserialize)]
pub struct MonitorBody { repo_url: String, project_prefix: Option<String>, interval_min: Option<i64>, enabled: Option<i64> }

pub async fn monitor_create(State(state): State<Arc<AppState>>, user: SessionUser, Json(body): Json<MonitorBody>) -> Result<Json<Value>, ApiError> {
    user.at_least(Role::Operator)?;
    if !body.repo_url.trim().starts_with("http") { return Err(ApiError::invalid("repo_url 必须是 http(s) 地址")); }
    let conn = db(&state)?;
    let id = format!("m_{}", &uuid::Uuid::new_v4().to_string().replace('-', "")[..16]);
    conn.execute("INSERT INTO monitors (id, repo_url, project_prefix, interval_min, enabled, created_at) VALUES (?1,?2,?3,?4,1,?5)", params![id, body.repo_url.trim(), body.project_prefix.unwrap_or_default(), body.interval_min.unwrap_or(5).clamp(1, 1440), now_ms()]).map_err(ApiError::sql)?;
    one_monitor(&conn, &id)
}

pub async fn monitor_update(State(state): State<Arc<AppState>>, user: SessionUser, Path(id): Path<String>, Json(body): Json<Value>) -> Result<Json<Value>, ApiError> {
    user.at_least(Role::Operator)?;
    let conn = db(&state)?;
    if let Some(url) = body.get("repo_url").and_then(Value::as_str) {
        conn.execute("UPDATE monitors SET repo_url = ?1 WHERE id = ?2", params![url, id]).map_err(ApiError::sql)?;
    }
    if let Some(prefix) = body.get("project_prefix").and_then(Value::as_str) {
        conn.execute("UPDATE monitors SET project_prefix = ?1 WHERE id = ?2", params![prefix, id]).map_err(ApiError::sql)?;
    }
    if let Some(interval) = body.get("interval_min").and_then(Value::as_i64) {
        conn.execute("UPDATE monitors SET interval_min = ?1 WHERE id = ?2", params![interval.clamp(1, 1440), id]).map_err(ApiError::sql)?;
    }
    if let Some(enabled) = body.get("enabled").and_then(Value::as_i64) {
        conn.execute("UPDATE monitors SET enabled = ?1 WHERE id = ?2", params![enabled, id]).map_err(ApiError::sql)?;
    }
    one_monitor(&conn, &id)
}

pub async fn monitor_delete(State(state): State<Arc<AppState>>, user: SessionUser, Path(id): Path<String>) -> Result<Json<Value>, ApiError> {
    user.at_least(Role::Operator)?;
    let conn = db(&state)?;
    let n = conn.execute("DELETE FROM monitors WHERE id = ?1", [id]).map_err(ApiError::sql)?;
    if n == 0 { return Err(ApiError::not_found()); }
    Ok(ok_json(json!({"ok": true})))
}

pub async fn monitor_check(State(state): State<Arc<AppState>>, user: SessionUser, Path(id): Path<String>) -> Result<Json<Value>, ApiError> {
    user.at_least(Role::Operator)?;
    let conn = db(&state)?;
    conn.execute("UPDATE monitors SET last_checked = ?1 WHERE id = ?2", params![now_ms(), id]).map_err(ApiError::sql)?;
    one_monitor(&conn, &id)
}

fn one_monitor(conn: &rusqlite::Connection, id: &str) -> Result<Json<Value>, ApiError> {
    conn.query_row("SELECT id, repo_url, project_prefix, last_release_tag, interval_min, enabled, last_checked, last_triggered, created_at FROM monitors WHERE id = ?1", [id], |row| {
        Ok(json!({"id": row.get::<_, String>(0)?, "repo_url": row.get::<_, String>(1)?, "project_prefix": row.get::<_, String>(2)?, "last_release_tag": row.get::<_, Option<String>>(3)?, "interval_min": row.get::<_, i64>(4)?, "enabled": row.get::<_, i64>(5)?, "last_checked": row.get::<_, Option<i64>>(6)?, "last_triggered": row.get::<_, Option<i64>>(7)?, "created_at": row.get::<_, i64>(8)?}))
    }).map(ok_json).map_err(|_| ApiError::not_found())
}

pub async fn pi_health(_user: SessionUser) -> Json<Value> {
    let program = crate::pi_process::resolve_pi_executable("");
    ok_json(crate::pi_process::pi_health(true, &program))
}

pub async fn admin_status(user: SessionUser) -> Result<Json<Value>, ApiError> {
    user.at_least(Role::Admin)?;
    empty_status()
}

pub async fn empty_ok(user: SessionUser) -> Result<Json<Value>, ApiError> {
    user.at_least(Role::Operator)?;
    empty_status()
}

fn empty_status() -> Result<Json<Value>, ApiError> {
    Ok(ok_json(json!({"ok": true, "phase": "idle", "total": 0, "done": 0, "running": 0, "concurrency": 0, "web": 0, "deleted": 0, "failed": 0, "cancelled": false, "nonWeb": [], "skipped": []})))
}

pub async fn github_preview(State(state): State<Arc<AppState>>, user: SessionUser, Json(body): Json<Value>) -> Result<Json<Value>, ApiError> {
    user.at_least(Role::Operator)?;
    let repos = body.get("repos").and_then(Value::as_array).cloned().ok_or_else(|| ApiError::invalid("缺少 repos"))?;
    let conn = db(&state)?;
    Ok(ok_json(crate::github_import::analyze_github_import(&conn, &repos)))
}

pub async fn github_create(State(state): State<Arc<AppState>>, user: SessionUser, Json(body): Json<Value>) -> Result<Json<Value>, ApiError> {
    user.at_least(Role::Operator)?;
    let repos = body.get("repos").and_then(Value::as_array).cloned().unwrap_or_default();
    if repos.is_empty() { return Err(ApiError::invalid("缺少 repos")); }
    let conn = db(&state)?;
    let mut created = Vec::new();
    for repo in repos {
        let url = repo.get("url").and_then(Value::as_str).unwrap_or("").trim().to_string();
        if url.is_empty() { return Err(ApiError::invalid("仓库地址不能为空")); }
        let name = repo.get("projectName").and_then(Value::as_str).unwrap_or("").trim().to_string();
        let name = if name.is_empty() { url.rsplit('/').next().unwrap_or("repo").trim_end_matches(".git").to_string() } else { name };
        let id = format!("p_{}", &uuid::Uuid::new_v4().to_string().replace('-', "")[..16]);
        conn.execute(
            "INSERT INTO projects (id, project_name, archive_name, source_type, source_ref, status, verify_status, env_status, created_at) VALUES (?1,?2,?3,'github',?4,'queued','none','none',?5)",
            params![id, name, name, url, now_ms()],
        ).map_err(ApiError::sql)?;
        if let Some(project) = project_by_id(&conn, &id).map_err(ApiError::sql)? { created.push(project); }
    }
    Ok(ok_json(json!({"created": created, "auditScope": body.get("auditScope").cloned().unwrap_or(json!("all"))})))
}

fn upload_dir(db_path: &std::path::Path) -> PathBuf {
    db_path
        .parent()
        .and_then(|dir| dir.parent())
        .unwrap_or_else(|| std::path::Path::new("."))
        .join("uploads")
}

fn opt_flag(value: Option<&Value>, key: &str) -> Option<i64> {
    match value.and_then(|item| item.get(key)) {
        Some(Value::Bool(true)) => Some(1),
        Some(Value::Bool(false)) => Some(0),
        _ => None,
    }
}

pub async fn upload(State(state): State<Arc<AppState>>, user: SessionUser, mut multipart: axum::extract::Multipart) -> Result<Json<Value>, ApiError> {
    user.at_least(Role::Operator)?;
    let dir = upload_dir(&state.db_path);
    tokio::fs::create_dir_all(&dir).await.map_err(|err| ApiError::invalid(err.to_string()))?;
    let mut names: Vec<String> = Vec::new();
    let mut saved: Vec<(String, String)> = Vec::new();
    let mut options = Value::Null;
    let mut language = String::new();
    while let Some(mut field) = multipart.next_field().await.map_err(|err| ApiError::invalid(err.to_string()))? {
        match field.name().unwrap_or("") {
            "names" => {
                let text = field.text().await.map_err(|err| ApiError::invalid(err.to_string()))?;
                if let Ok(Value::Array(items)) = serde_json::from_str::<Value>(&text) {
                    names = items.into_iter().filter_map(|item| item.as_str().map(str::to_string)).collect();
                }
            }
            "options" => {
                let text = field.text().await.map_err(|err| ApiError::invalid(err.to_string()))?;
                options = serde_json::from_str(&text).unwrap_or(Value::Null);
            }
            "audit_language" | "auditLanguage" => {
                language = field.text().await.map_err(|err| ApiError::invalid(err.to_string()))?.trim().to_string();
            }
            "files" => {
                let original = field.file_name().unwrap_or("archive.zip").to_string();
                if !original.to_ascii_lowercase().ends_with(".zip") {
                    return Err(ApiError::invalid("仅支持 .zip 压缩包"));
                }
                let stored = dir.join(format!("up_{}.zip", uuid::Uuid::new_v4().simple()));
                let mut file = tokio::fs::File::create(&stored).await.map_err(|err| ApiError::invalid(err.to_string()))?;
                while let Some(chunk) = field.chunk().await.map_err(|err| ApiError::invalid(err.to_string()))? {
                    tokio::io::AsyncWriteExt::write_all(&mut file, &chunk).await.map_err(|err| ApiError::invalid(err.to_string()))?;
                }
                saved.push((stored.display().to_string(), original));
            }
            _ => { let _ = field.bytes().await; }
        }
    }
    if saved.is_empty() { return Err(ApiError::invalid("缺少 files")); }
    if language.is_empty() { return Err(ApiError::invalid("请选择审计语言（11 选 1）")); }
    let runtime = options.get("verify_runtime").and_then(Value::as_str).unwrap_or("full");
    let runtime = if runtime == "none" { "none" } else { "full" };
    let conn = db(&state)?;
    let mut created = Vec::new();
    for (index, (path, original)) in saved.into_iter().enumerate() {
        let name = names.get(index).map(|item| item.trim()).filter(|item| !item.is_empty()).unwrap_or(original.trim_end_matches(".zip")).to_string();
        let id = format!("p_{}", &uuid::Uuid::new_v4().simple().to_string()[..16]);
        conn.execute(
            "INSERT INTO projects (id, project_name, archive_name, source_type, source_ref, status, verify_status, env_status, opt_auto_verify, opt_verify_history, opt_ai_dedup, opt_ai_regrade, opt_verify_runtime, audit_language, created_at) VALUES (?1,?2,?3,'zip',?4,'queued','none','none',?5,?6,?7,?8,?9,?10,?11)",
            params![
                id,
                name,
                original,
                path,
                opt_flag(Some(&options), "auto_verify"),
                opt_flag(Some(&options), "verify_history"),
                opt_flag(Some(&options), "ai_dedup"),
                opt_flag(Some(&options), "ai_regrade"),
                runtime,
                language,
                now_ms()
            ],
        ).map_err(|err| ApiError::conflict(err.to_string()))?;
        if let Some(project) = project_by_id(&conn, &id).map_err(ApiError::sql)? { created.push(project); }
    }
    Ok(ok_json(json!({"created": created})))
}

pub async fn exploit_report(State(state): State<Arc<AppState>>, user: SessionUser, Path(id): Path<String>) -> Result<Json<Value>, ApiError> {
    user.at_least(Role::Viewer)?;
    let conn = db(&state)?;
    let raw: String = conn.query_row("SELECT COALESCE(exploit_report,'') FROM projects WHERE id = ?1", [&id], |row| row.get(0)).map_err(|_| ApiError::not_found())?;
    if raw.trim().is_empty() { return Ok(ok_json(Value::Null)); }
    Ok(ok_json(serde_json::from_str(&raw).unwrap_or(Value::Null)))
}

pub async fn verification_progress(State(state): State<Arc<AppState>>, user: SessionUser, Path(id): Path<String>) -> Result<Json<Value>, ApiError> {
    user.at_least(Role::Viewer)?;
    let conn = db(&state)?;
    let total: i64 = conn.query_row("SELECT COUNT(*) FROM vulnerabilities WHERE project_id = ?1 AND severity IN ('critical','high','medium')", [&id], |row| row.get(0)).unwrap_or(0);
    let done: i64 = conn.query_row("SELECT COUNT(*) FROM vulnerability_verifications WHERE project_id = ?1 AND state IN ('done','completed','failed')", [&id], |row| row.get(0)).unwrap_or(0);
    Ok(ok_json(json!({"total": total, "done": done, "pending": (total - done).max(0)})))
}

pub async fn verification_items(State(state): State<Arc<AppState>>, user: SessionUser, Path(id): Path<String>) -> Result<Json<Value>, ApiError> {
    user.at_least(Role::Viewer)?;
    let conn = db(&state)?;
    let mut stmt = conn.prepare("SELECT vulnerability_id, vulnerability_title, state, remote_status, detail FROM vulnerability_verifications WHERE project_id = ?1 ORDER BY updated_at DESC").map_err(ApiError::sql)?;
    let items: Vec<Value> = stmt.query_map([&id], |row| {
        Ok(json!({"vulnerabilityId": row.get::<_, String>(0)?, "title": row.get::<_, String>(1)?, "state": row.get::<_, String>(2)?, "remoteStatus": row.get::<_, String>(3)?, "detail": row.get::<_, String>(4)?}))
    }).map_err(ApiError::sql)?.filter_map(Result::ok).collect();
    Ok(ok_json(json!({"items": items})))
}

pub async fn html_report(State(state): State<Arc<AppState>>, user: SessionUser, Path(id): Path<String>) -> Result<impl IntoResponse, ApiError> {
    user.at_least(Role::Viewer)?;
    let conn = db(&state)?;
    let name: String = conn.query_row("SELECT project_name FROM projects WHERE id = ?1", [&id], |row| row.get(0)).map_err(|_| ApiError::not_found())?;
    let mut stmt = conn.prepare("SELECT title, severity, file_path, COALESCE(description,'') FROM vulnerabilities WHERE project_id = ?1 ORDER BY created_at").map_err(ApiError::sql)?;
    let rows: Vec<(String, String, String, String)> = stmt.query_map([&id], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))).map_err(ApiError::sql)?.filter_map(Result::ok).collect();
    let mut body = String::new();
    for (title, severity, file, description) in rows {
        body.push_str(&format!("<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>", escape(&title), escape(&severity), escape(&file), escape(&description)));
    }
    let html = format!("<!doctype html><meta charset=utf-8><title>{}</title><h1>{}</h1><table border=1><tr><th>标题</th><th>等级</th><th>位置</th><th>说明</th></tr>{}</table>", escape(&name), escape(&name), body);
    Ok(([(header::CONTENT_TYPE, "text/html; charset=utf-8")], html))
}

pub async fn version_groups(State(state): State<Arc<AppState>>, user: SessionUser) -> Result<Json<Value>, ApiError> {
    user.at_least(Role::Viewer)?;
    let conn = db(&state)?;
    let mut stmt = conn.prepare("SELECT COALESCE(system_name, project_name), COUNT(*), GROUP_CONCAT(id) FROM projects GROUP BY COALESCE(system_name, project_name) ORDER BY COUNT(*) DESC").map_err(ApiError::sql)?;
    let items: Vec<Value> = stmt.query_map([], |row| Ok(json!({"name": row.get::<_, String>(0)?, "count": row.get::<_, i64>(1)?, "ids": row.get::<_, String>(2)?}))).map_err(ApiError::sql)?.filter_map(Result::ok).collect();
    Ok(ok_json(json!({"items": items})))
}

pub async fn version_diff(State(state): State<Arc<AppState>>, user: SessionUser, Query(query): Query<std::collections::HashMap<String, String>>) -> Result<Json<Value>, ApiError> {
    user.at_least(Role::Viewer)?;
    let left = query.get("left").cloned().unwrap_or_default();
    let right = query.get("right").cloned().unwrap_or_default();
    let conn = db(&state)?;
    let titles = |id: &str| -> Vec<String> {
        let mut stmt = conn.prepare("SELECT title FROM vulnerabilities WHERE project_id = ?1").unwrap();
        stmt.query_map([id], |row| row.get(0)).map(|rows| rows.filter_map(Result::ok).collect()).unwrap_or_default()
    };
    let a = titles(&left);
    let b = titles(&right);
    let only_left: Vec<_> = a.iter().filter(|title| !b.contains(title)).cloned().collect();
    let only_right: Vec<_> = b.iter().filter(|title| !a.contains(title)).cloned().collect();
    Ok(ok_json(json!({"left": left, "right": right, "onlyLeft": only_left, "onlyRight": only_right})))
}

pub async fn cve_library(State(state): State<Arc<AppState>>, user: SessionUser) -> Result<Json<Value>, ApiError> {
    user.at_least(Role::Viewer)?;
    let conn = db(&state)?;
    let mut stmt = conn.prepare("SELECT id, title, severity, project_id FROM vulnerabilities WHERE title LIKE 'CVE-%' OR category LIKE '%CVE%' ORDER BY created_at DESC LIMIT 200").map_err(ApiError::sql)?;
    let items: Vec<Value> = stmt.query_map([], |row| Ok(json!({"id": row.get::<_, String>(0)?, "title": row.get::<_, String>(1)?, "severity": row.get::<_, String>(2)?, "projectId": row.get::<_, String>(3)?}))).map_err(ApiError::sql)?.filter_map(Result::ok).collect();
    Ok(ok_json(json!({"items": items, "total": items.len()})))
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

pub async fn not_ready(user: SessionUser) -> Result<Json<Value>, ApiError> {
    user.at_least(Role::Viewer)?;
    Ok(ok_json(json!({"items": [], "total": 0, "page": 1, "pageSize": 0})))
}

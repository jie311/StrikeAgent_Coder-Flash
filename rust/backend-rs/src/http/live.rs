//! 把 SQLite 里新写入的审计事件推给已连接的页面。
//! Pi 跑在另一个进程里，写库之后页面才能看到日志。

use axum::extract::ws::{Message, WebSocket};
use rusqlite::{Connection, OpenFlags};
use serde::Deserialize;
use serde_json::json;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Default)]
struct Filter {
    declared: bool,
    projects: bool,
    dashboard: bool,
    ids: Option<HashSet<String>>,
}

#[derive(Deserialize)]
struct Subscribe {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    scopes: Vec<String>,
    #[serde(rename = "projectIds", default)]
    project_ids: Vec<String>,
}

pub async fn handle(mut socket: WebSocket, db_path: PathBuf) {
    let hello = json!({ "type": "hello", "ts": now_ms() }).to_string();
    if socket.send(Message::Text(hello.into())).await.is_err() {
        return;
    }
    let mut cursor = max_event_row(&db_path);
    let mut statuses: HashMap<String, String> = HashMap::new();
    let mut seeded = false;
    let mut filter = Filter { projects: true, dashboard: true, ..Filter::default() };
    let mut tick = tokio::time::interval(Duration::from_millis(400));
    loop {
        tokio::select! {
            incoming = socket.recv() => {
                match incoming {
                    Some(Ok(Message::Text(text))) => {
                        if let Ok(msg) = serde_json::from_str::<Subscribe>(text.as_str()) {
                            if msg.kind == "subscribe" {
                                filter.declared = true;
                                filter.projects = msg.scopes.iter().any(|s| s == "projects");
                                filter.dashboard = msg.scopes.iter().any(|s| s == "dashboard");
                                filter.ids = if msg.project_ids.is_empty() {
                                    None
                                } else {
                                    Some(msg.project_ids.into_iter().collect())
                                };
                            }
                        }
                    }
                    Some(Ok(Message::Close(_))) | None => return,
                    Some(Ok(_)) => {}
                    Some(Err(_)) => return,
                }
            }
            _ = tick.tick() => {
                let batch = tokio::task::spawn_blocking({
                    let db_path = db_path.clone();
                    let statuses = statuses.clone();
                    move || poll(&db_path, cursor, statuses, seeded)
                }).await;
                let Ok(Ok((next, next_statuses, messages, did_seed))) = batch else { continue; };
                cursor = next;
                statuses = next_statuses;
                seeded = did_seed;
                for message in messages {
                    if !allow(&filter, &message) { continue; }
                    if socket.send(Message::Text(message.into())).await.is_err() {
                        return;
                    }
                }
            }
        }
    }
}

fn allow(filter: &Filter, message: &str) -> bool {
    if !filter.declared {
        return true;
    }
    let Ok(value) = serde_json::from_str::<serde_json::Value>(message) else { return false; };
    let kind = value.get("type").and_then(|v| v.as_str()).unwrap_or("");
    let project_id = value.get("projectId").and_then(|v| v.as_str()).unwrap_or("");
    let id_ok = filter.ids.as_ref().map(|ids| ids.contains(project_id)).unwrap_or(true);
    match kind {
        "agent_event" => filter.projects && id_ok,
        "project_status" => (filter.dashboard || filter.projects) && (filter.dashboard || id_ok),
        _ => false,
    }
}

fn poll(
    db_path: &Path,
    cursor: i64,
    mut statuses: HashMap<String, String>,
    seeded: bool,
) -> Result<(i64, HashMap<String, String>, Vec<String>, bool), String> {
    let conn = open_read(db_path)?;
    let mut messages = Vec::new();
    let mut next = cursor;
    let mut stmt = conn
        .prepare(
            "SELECT rowid, id, project_id, ts, kind, agent, tool, text, raw, phase
             FROM agent_events WHERE rowid > ?1 ORDER BY rowid ASC LIMIT 200",
        )
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map([cursor], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, String>(6)?,
                row.get::<_, String>(7)?,
                row.get::<_, String>(8)?,
                row.get::<_, String>(9)?,
            ))
        })
        .map_err(|e| e.to_string())?;
    for row in rows.filter_map(Result::ok) {
        next = next.max(row.0);
        messages.push(
            json!({
                "type": "agent_event",
                "projectId": row.2,
                "event": {
                    "seq": row.0,
                    "id": row.1,
                    "project_id": row.2,
                    "ts": row.3,
                    "kind": row.4,
                    "agent": row.5,
                    "tool": row.6,
                    "text": row.7,
                    "raw": row.8,
                    "phase": row.9,
                }
            })
            .to_string(),
        );
    }
    drop(stmt);

    let mut stmt = conn
        .prepare(
            "SELECT id, status, verify_status, env_status, IFNULL(error_message,''), IFNULL(verify_error,'')
             FROM projects",
        )
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
            ))
        })
        .map_err(|e| e.to_string())?;
    for row in rows.filter_map(Result::ok) {
        let key = format!("{}|{}|{}|{}|{}", row.1, row.2, row.3, row.4, row.5);
        let changed = statuses.get(&row.0).map(|prev| prev != &key).unwrap_or(true);
        statuses.insert(row.0.clone(), key);
        if seeded && changed {
            messages.push(
                json!({
                    "type": "project_status",
                    "projectId": row.0,
                    "status": row.1,
                    "verify_status": row.2,
                    "env_status": row.3,
                    "error_message": row.4,
                    "verify_error": row.5,
                })
                .to_string(),
            );
        }
    }
    Ok((next, statuses, messages, true))
}

fn max_event_row(db_path: &Path) -> i64 {
    open_read(db_path)
        .and_then(|conn| {
            conn.query_row("SELECT COALESCE(MAX(rowid), 0) FROM agent_events", [], |row| row.get(0))
                .map_err(|e| e.to_string())
        })
        .unwrap_or(0)
}

fn open_read(db_path: &Path) -> Result<Connection, String> {
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(db_path, flags).map_err(|e| e.to_string())?;
    conn.busy_timeout(Duration::from_millis(200)).map_err(|e| e.to_string())?;
    Ok(conn)
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

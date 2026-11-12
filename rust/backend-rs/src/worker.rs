//! 事件归档。审计本身由 Node 工人进程 spawn Pi，这里不再把 queued 改成 running。

use crate::event_archive::{encode_event_archive, ArchivedEvent};
use crate::http::auth::open_db;
use std::path::PathBuf;
use std::time::Duration;

pub fn spawn(db_path: PathBuf) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(30));
        loop {
            tick.tick().await;
            if let Err(err) = tick_once(&db_path) {
                eprintln!("后台任务：{err}");
            }
        }
    });
}

fn tick_once(db_path: &std::path::Path) -> Result<(), String> {
    let conn = open_db(db_path).map_err(|err| err.error)?;
    let _ = conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS monitors (
            id TEXT PRIMARY KEY, repo_url TEXT NOT NULL, project_prefix TEXT NOT NULL DEFAULT '',
            last_release_tag TEXT, interval_min INTEGER NOT NULL DEFAULT 5, enabled INTEGER NOT NULL DEFAULT 1,
            last_checked INTEGER, last_triggered INTEGER, created_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS agent_events (
            id TEXT PRIMARY KEY, project_id TEXT NOT NULL, ts INTEGER NOT NULL, kind TEXT NOT NULL,
            agent TEXT NOT NULL DEFAULT '', tool TEXT NOT NULL DEFAULT '', text TEXT NOT NULL DEFAULT '',
            raw TEXT NOT NULL DEFAULT '', phase TEXT NOT NULL DEFAULT 'audit'
        );",
    );
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0);
    archive_old_events(&conn, now)?;
    Ok(())
}

fn archive_old_events(conn: &rusqlite::Connection, now: i64) -> Result<(), String> {
    let cutoff = now - 3 * 24 * 60 * 60 * 1000;
    let mut stmt = conn.prepare("SELECT id, project_id, ts, kind, agent, tool, text, raw, phase FROM agent_events WHERE ts < ?1 LIMIT 500").map_err(|e| e.to_string())?;
    let events: Vec<ArchivedEvent> = stmt
        .query_map([cutoff], |row| Ok(ArchivedEvent {
            id: row.get(0)?, project_id: row.get(1)?, ts: row.get(2)?, kind: row.get(3)?,
            agent: row.get(4)?, tool: row.get(5)?, text: row.get(6)?, raw: row.get(7)?, phase: row.get(8)?,
        }))
        .map_err(|e| e.to_string())?
        .filter_map(Result::ok)
        .collect();
    drop(stmt);
    if events.is_empty() { return Ok(()); }
    let encoded = encode_event_archive(&events);
    let dir = conn.path().map(std::path::Path::new).and_then(|p| p.parent().map(|parent| parent.to_path_buf())).unwrap_or_else(|| PathBuf::from("backend/data"));
    let file = dir.join(format!("events-{now}.json.gz"));
    if std::fs::write(&file, &encoded.gzip).is_ok() {
        for event in &events {
            conn.execute("DELETE FROM agent_events WHERE id = ?1", [&event.id]).ok();
        }
    }
    Ok(())
}

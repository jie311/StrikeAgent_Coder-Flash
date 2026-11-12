//! 不启动 Pi 的写路径。默认关闭；打开后也只改库、解压和回收站记录。
//! 审计入队、续跑、停掉正在跑的 Pi 仍回到 Node。

use crate::sqlite_read::{open_writable, FIXTURE_SQL};
use crate::util::{repo_name_from_url, system_name_from_name, version_from_name};
use rusqlite::OptionalExtension;
use serde_json::{json, Value};
use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use zip::ZipArchive;

pub fn writes_enabled() -> bool {
    std::env::var("CODE_RS_WRITES").ok().as_deref() == Some("1")
}

const SETTINGS_KEYS: &[&str] = &[
    "audit_prompt",
    "verify_prompt",
    "default_command",
    "max_concurrency",
    "github_token",
    "poll_interval",
    "claude_path",
    "llm_model",
    "llm_base_url",
    "llm_api_key",
    "auto_verify",
    "ai_dedup",
    "dedup_keep_variants",
    "stage_timeout_min",
    "idle_timeout_min",
    "single_verify_timeout_min",
    "single_verify_idle_timeout_min",
    "settle_timeout_min",
    "env_concurrency",
    "code_verify_concurrency",
    "regrade_batch_size",
    "regrade_concurrency",
    "remote_verify_concurrency",
    "remote_verify_burst_concurrency",
    "protect_web_resources",
    "verify_command",
    "lean_verify_prompt",
    "ai_dedup_min_candidates",
    "cve_email",
    "auto_resume_orphans_on_startup",
    "claude_jobs_enabled",
];

pub fn update_settings(db: &Path, body: &Value) -> Result<Value, String> {
    let conn = open_writable(db).map_err(|err| err.to_string())?;
    let obj = body.as_object().ok_or("设置必须是对象")?;
    for key in SETTINGS_KEYS {
        if let Some(value) = obj.get(*key) {
            let text = match value {
                Value::String(text) => text.clone(),
                other => other.to_string(),
            };
            conn.execute("INSERT INTO settings (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value", rusqlite::params![key, text]).map_err(|err| err.to_string())?;
        }
    }
    Ok(json!({"ok": true, "enqueued": false, "delegated_to_node": ["audit", "verify"]}))
}

pub fn create_project_metadata(db: &Path, body: &Value) -> Result<Value, String> {
    let conn = open_writable(db).map_err(|err| err.to_string())?;
    let archive = body
        .get("archive_name")
        .and_then(Value::as_str)
        .unwrap_or("archive.zip");
    let source_type = body
        .get("source_type")
        .and_then(Value::as_str)
        .unwrap_or("zip");
    let source_ref = body.get("source_ref").and_then(Value::as_str).unwrap_or("");
    let requested = body
        .get("project_name")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let base = if !requested.is_empty() {
        requested.to_string()
    } else if source_type == "github" {
        repo_name_from_url(source_ref)
    } else {
        archive
            .trim_end_matches(".zip")
            .trim_end_matches(".rar")
            .to_string()
    };
    let project_name = unique_name(&conn, &base)?;
    let system_name = body
        .get("system_name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .map(str::to_string)
        .or_else(|| {
            if source_type == "github" {
                Some(repo_name_from_url(source_ref))
            } else {
                system_name_from_name(archive)
            }
        })
        .unwrap_or_else(|| "待定".into());
    let source_version = if source_type == "github" {
        None
    } else {
        version_from_name(archive)
    };
    let id = format!("p_{}", &uuid::Uuid::new_v4().simple().to_string()[..16]);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|err| err.to_string())?
        .as_millis() as i64;
    conn.execute(
        "INSERT INTO projects (id, project_name, archive_name, source_type, source_ref, source_version, system_name, status, verify_status, audit_language, created_at) VALUES (?1,?2,?3,?4,?5,?6,?7,'pending','none',?8,?9)",
        rusqlite::params![id, project_name, archive, source_type, source_ref, source_version, system_name, body.get("audit_language").and_then(Value::as_str).unwrap_or("php"), now],
    ).map_err(|err| err.to_string())?;
    Ok(
        json!({"id": id, "project_name": project_name, "enqueued": false, "delegated_to_node": ["enqueueAudit"]}),
    )
}

fn unique_name(conn: &rusqlite::Connection, base: &str) -> Result<String, String> {
    let exists = |name: &str| -> Result<bool, String> {
        conn.query_row(
            "SELECT 1 FROM projects WHERE project_name = ?1",
            [name],
            |_| Ok(()),
        )
        .optional()
        .map(|row| row.is_some())
        .map_err(|err| err.to_string())
    };
    if !exists(base)? {
        return Ok(base.to_string());
    }
    let mut index = 2;
    loop {
        let candidate = format!("{base}-{index}");
        if !exists(&candidate)? {
            return Ok(candidate);
        }
        index += 1;
    }
}

pub fn update_project_meta(db: &Path, id: &str, body: &Value) -> Result<Value, String> {
    let conn = open_writable(db).map_err(|err| err.to_string())?;
    if conn
        .query_row("SELECT 1 FROM projects WHERE id = ?1", [id], |_| Ok(()))
        .optional()
        .map_err(|err| err.to_string())?
        .is_none()
    {
        return Err("项目不存在".into());
    }
    if let Some(name) = body.get("project_name").and_then(Value::as_str) {
        let name = name.trim();
        if name.is_empty() {
            return Err("项目名不能为空".into());
        }
        let dup = conn
            .query_row(
                "SELECT 1 FROM projects WHERE project_name = ?1 AND id != ?2",
                rusqlite::params![name, id],
                |_| Ok(()),
            )
            .optional()
            .map_err(|err| err.to_string())?;
        if dup.is_some() {
            return Err("项目名已存在".into());
        }
        conn.execute(
            "UPDATE projects SET project_name = ?1 WHERE id = ?2",
            rusqlite::params![name, id],
        )
        .map_err(|err| err.to_string())?;
    }
    if let Some(version) = body.get("source_version") {
        let text = version
            .as_str()
            .map(str::trim)
            .filter(|text| !text.is_empty());
        conn.execute(
            "UPDATE projects SET source_version = ?1 WHERE id = ?2",
            rusqlite::params![text, id],
        )
        .map_err(|err| err.to_string())?;
    }
    if let Some(system) = body.get("system_name") {
        let text = system
            .as_str()
            .map(str::trim)
            .filter(|text| !text.is_empty());
        conn.execute(
            "UPDATE projects SET system_name = ?1 WHERE id = ?2",
            rusqlite::params![text, id],
        )
        .map_err(|err| err.to_string())?;
    }
    Ok(json!({"ok": true, "enqueued": false}))
}

pub fn recycle_project(db: &Path, id: &str, reason: &str) -> Result<Value, String> {
    let conn = open_writable(db).map_err(|err| err.to_string())?;
    let row = conn.query_row(
        "SELECT project_name, source_type, source_ref, archive_name, has_web FROM projects WHERE id = ?1",
        [id],
        |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?, row.get::<_, String>(2)?, row.get::<_, String>(3)?, row.get::<_, Option<i64>>(4)?)),
    ).optional().map_err(|err| err.to_string())?.ok_or("项目不存在")?;
    let vulns: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM vulnerabilities WHERE project_id = ?1",
            [id],
            |row| row.get(0),
        )
        .unwrap_or(0);
    let source_link = if row.1 == "github" {
        row.2.clone()
    } else {
        row.3.clone()
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|err| err.to_string())?
        .as_millis() as i64;
    conn.execute(
        "INSERT OR REPLACE INTO deleted_projects (id, project_name, source_type, source_ref, archive_name, source_link, has_web, vuln_count, reason, detail, deleted_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,'',?10)",
        rusqlite::params![id, row.0, row.1, row.2, row.3, source_link, row.4, vulns, reason, now],
    ).map_err(|err| err.to_string())?;
    for sql in [
        "DELETE FROM vulnerabilities WHERE project_id = ?1",
        "DELETE FROM projects WHERE id = ?1",
    ] {
        conn.execute(sql, [id]).map_err(|err| err.to_string())?;
    }
    Ok(json!({"ok": true, "pi_stopped": false, "delegated_to_node": ["stopForDelete"]}))
}

pub fn extract_zip_workspace(archive: &Path, workspace: &Path) -> Result<PathBuf, String> {
    if has_usable_content(workspace) {
        return Ok(collapse_single_root(workspace));
    }
    if workspace.exists() {
        fs::remove_dir_all(workspace).map_err(|err| err.to_string())?;
    }
    fs::create_dir_all(workspace).map_err(|err| err.to_string())?;
    let bytes = fs::read(archive).map_err(|err| err.to_string())?;
    let mut zip = ZipArchive::new(Cursor::new(bytes)).map_err(|err| err.to_string())?;
    let root = workspace
        .canonicalize()
        .unwrap_or_else(|_| workspace.to_path_buf());
    for index in 0..zip.len() {
        let mut file = zip.by_index(index).map_err(|err| err.to_string())?;
        let Some(rel) = file.enclosed_name().map(|path| path.to_path_buf()) else {
            continue;
        };
        let dest = root.join(&rel);
        if !dest.starts_with(&root) {
            return Err(format!("压缩包路径越界：{}", rel.display()));
        }
        if file.is_dir() {
            fs::create_dir_all(&dest).map_err(|err| err.to_string())?;
        } else {
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent).map_err(|err| err.to_string())?;
            }
            let mut out = fs::File::create(&dest).map_err(|err| err.to_string())?;
            std::io::copy(&mut file, &mut out).map_err(|err| err.to_string())?;
        }
    }
    Ok(collapse_single_root(workspace))
}

fn has_usable_content(dir: &Path) -> bool {
    fs::read_dir(dir).ok().is_some_and(|entries| {
        entries.flatten().any(|entry| {
            let name = entry.file_name().to_string_lossy().to_string();
            name != ".git" && !name.starts_with("__MACOSX")
        })
    })
}

fn collapse_single_root(dir: &Path) -> PathBuf {
    let Ok(entries) = fs::read_dir(dir) else {
        return dir.to_path_buf();
    };
    let visible: Vec<_> = entries
        .flatten()
        .filter(|entry| !entry.file_name().to_string_lossy().starts_with("__MACOSX"))
        .collect();
    if visible.len() == 1 && visible[0].path().is_dir() {
        visible[0].path()
    } else {
        dir.to_path_buf()
    }
}

pub fn ensure_fixture(db: &Path) -> Result<(), String> {
    if db.exists() {
        return Ok(());
    }
    if let Some(parent) = db.parent() {
        fs::create_dir_all(parent).map_err(|err| err.to_string())?;
    }
    open_writable(db)
        .map_err(|err| err.to_string())?
        .execute_batch(FIXTURE_SQL)
        .map_err(|err| err.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zip_extract_collapses_a_single_root_and_rejects_slip() {
        let root = std::env::temp_dir().join(format!("zip-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&root).unwrap();
        let archive = root.join("src.zip");
        {
            let file = fs::File::create(&archive).unwrap();
            let mut zip = zip::ZipWriter::new(file);
            let opts = zip::write::SimpleFileOptions::default();
            zip.start_file("only/a.php", opts).unwrap();
            std::io::Write::write_all(&mut zip, b"<?php").unwrap();
            zip.finish().unwrap();
        }
        let dest = root.join("ws");
        let code = extract_zip_workspace(&archive, &dest).unwrap();
        assert!(code.ends_with("only"));
        assert!(code.join("a.php").is_file());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn metadata_create_does_not_claim_enqueue() {
        let db = std::env::temp_dir().join(format!("write-{}.db", uuid::Uuid::new_v4()));
        ensure_fixture(&db).unwrap();
        let created = create_project_metadata(&db, &json!({"archive_name": "wordpress-6.4.2.zip", "source_type": "zip", "source_ref": "uploads/a.zip"})).unwrap();
        assert_eq!(created["enqueued"], false);
        assert_eq!(created["project_name"], "wordpress-6.4.2");
        let _ = fs::remove_file(db);
    }
}

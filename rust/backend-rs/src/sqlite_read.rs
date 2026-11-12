//! 只读打开现有 SQLite。不写 WAL，不跑启动回填。

use rusqlite::{Connection, OpenFlags, OptionalExtension, Row};
use serde_json::{json, Map, Value};
use std::path::Path;

pub fn open_readonly(path: &Path) -> rusqlite::Result<Connection> {
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(path, flags)?;
    conn.busy_timeout(std::time::Duration::from_secs(5))?;
    Ok(conn)
}

pub fn open_writable(path: &Path) -> rusqlite::Result<Connection> {
    let conn = Connection::open(path)?;
    conn.busy_timeout(std::time::Duration::from_secs(5))?;
    Ok(conn)
}

fn cell(row: &Row, index: usize) -> Value {
    match row.get_ref(index) {
        Ok(rusqlite::types::ValueRef::Null) => Value::Null,
        Ok(rusqlite::types::ValueRef::Integer(n)) => json!(n),
        Ok(rusqlite::types::ValueRef::Real(n)) => json!(n),
        Ok(rusqlite::types::ValueRef::Text(bytes)) => {
            Value::String(String::from_utf8_lossy(bytes).into_owned())
        }
        Ok(rusqlite::types::ValueRef::Blob(_)) => Value::Null,
        Err(_) => Value::Null,
    }
}

fn row_object(row: &Row, names: &[&str]) -> Value {
    let mut map = Map::new();
    for (index, name) in names.iter().enumerate() {
        map.insert((*name).to_string(), cell(row, index));
    }
    Value::Object(map)
}

const PROJECT_NAMES: &[&str] = &[
    "id",
    "project_name",
    "archive_name",
    "source_type",
    "source_ref",
    "source_version",
    "system_name",
    "workspace_path",
    "env_status",
    "target_url",
    "status",
    "error_message",
    "monitor_id",
    "count_critical",
    "count_high",
    "count_medium",
    "count_low",
    "count_info",
    "exploit_report",
    "verify_status",
    "verify_started_at",
    "verify_finished_at",
    "verify_error",
    "git_ref",
    "audit_duration_ms",
    "verify_duration_ms",
    "opt_auto_verify",
    "opt_verify_history",
    "opt_ai_dedup",
    "opt_ai_regrade",
    "opt_verify_runtime",
    "audit_language",
    "has_registration",
    "reg_default_open",
    "has_web",
    "frontend_rce",
    "has_history_verify",
    "created_at",
    "started_at",
    "finished_at",
];

const PROJECT_SQL: &str = r#"
SELECT id, project_name, archive_name, source_type, source_ref, source_version, system_name,
  NULL AS workspace_path, env_status, target_url, status, error_message, monitor_id,
  count_critical, count_high, count_medium, count_low, count_info,
  NULL AS exploit_report, verify_status, verify_started_at, verify_finished_at, verify_error,
  git_ref, audit_duration_ms, verify_duration_ms,
  opt_auto_verify, opt_verify_history, opt_ai_dedup, opt_ai_regrade, opt_verify_runtime, audit_language,
  has_registration, reg_default_open, has_web, frontend_rce,
  CASE WHEN (
    COALESCE(opt_verify_history, 0) <> 0
    AND (
      exploit_report LIKE '%"historical_verification":[{%'
      OR exploit_report LIKE '%"historical_verification": [{%'
    )
  ) THEN 1 ELSE 0 END AS has_history_verify,
  created_at, started_at, finished_at
FROM projects
"#;

pub fn dashboard(conn: &Connection) -> rusqlite::Result<Value> {
    let total_projects: i64 =
        conn.query_row("SELECT COUNT(*) FROM projects", [], |row| row.get(0))?;
    let sev = conn.query_row(
        "SELECT COALESCE(SUM(count_critical),0), COALESCE(SUM(count_high),0), COALESCE(SUM(count_medium),0), COALESCE(SUM(count_low),0), COALESCE(SUM(count_info),0) FROM projects",
        [],
        |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?, row.get::<_, i64>(2)?, row.get::<_, i64>(3)?, row.get::<_, i64>(4)?)),
    )?;
    let totals =
        json!({"critical": sev.0, "high": sev.1, "medium": sev.2, "low": sev.3, "info": sev.4});
    let mut by_status = Map::new();
    let mut stmt = conn.prepare("SELECT status, COUNT(*) FROM projects GROUP BY status")?;
    for row in stmt.query_map([], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
    })? {
        let (status, count) = row?;
        by_status.insert(status, json!(count));
    }
    let audit_categories = category_counts(conn, "")?;
    let verified_categories = category_counts(conn, "WHERE verified = 1")?;
    let mut verified = json!({"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0});
    let mut stmt = conn.prepare(
        "SELECT severity, COUNT(*) FROM vulnerabilities WHERE verified = 1 GROUP BY severity",
    )?;
    for row in stmt.query_map([], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
    })? {
        let (severity, count) = row?;
        if let Some(obj) = verified.as_object_mut() {
            if obj.contains_key(&severity) {
                obj.insert(severity, json!(count));
            }
        }
    }
    let verified_vulns: i64 = conn.query_row(
        "SELECT COUNT(*) FROM vulnerabilities WHERE verified = 1",
        [],
        |row| row.get(0),
    )?;
    let frontend_rce: i64 = conn.query_row(
        "SELECT COUNT(*) FROM vulnerabilities WHERE frontend_rce = 1",
        [],
        |row| row.get(0),
    )?;
    let all_done: i64 = conn.query_row(
        "SELECT COUNT(*) FROM projects WHERE verify_status = 'completed'",
        [],
        |row| row.get(0),
    )?;
    let active: i64 = conn.query_row("SELECT COUNT(*) FROM projects WHERE (status IN ('running','queued') OR verify_status IN ('running','queued'))", [], |row| row.get(0))?;
    Ok(json!({
        "totalProjects": total_projects,
        "running": active,
        "byStatus": by_status,
        "severityTotals": totals,
        "totalVulns": sev.0 + sev.1 + sev.2 + sev.3 + sev.4,
        "verifiedSeverityTotals": verified,
        "auditCategoryTotals": audit_categories,
        "verifiedCategoryTotals": verified_categories,
        "verifiedVulns": verified_vulns,
        "frontendRceVulns": frontend_rce,
        "allDoneProjects": all_done,
        "runningProjects": [],
        "verifyingProjects": []
    }))
}

fn category_counts(conn: &Connection, filter: &str) -> rusqlite::Result<Value> {
    let sql = format!(
        "SELECT COALESCE(NULLIF(TRIM(category), ''), '其他') AS category, COUNT(*) AS c FROM vulnerabilities {filter} GROUP BY COALESCE(NULLIF(TRIM(category), ''), '其他') ORDER BY c DESC LIMIT 8"
    );
    let mut stmt = conn.prepare(&sql)?;
    let mut map = Map::new();
    for row in stmt.query_map([], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
    })? {
        let (category, count) = row?;
        map.insert(category, json!(count));
    }
    Ok(Value::Object(map))
}

pub fn list_projects(conn: &Connection, search: &str) -> rusqlite::Result<Value> {
    let like = format!("%{search}%");
    let mut items = Vec::new();
    if search.is_empty() {
        let mut stmt = conn.prepare(&format!("{PROJECT_SQL} ORDER BY created_at DESC"))?;
        for row in stmt.query_map([], |row| Ok(row_object(row, PROJECT_NAMES)))? {
            items.push(row?);
        }
    } else {
        let mut stmt = conn.prepare(&format!("{PROJECT_SQL} WHERE project_name LIKE ?1 OR archive_name LIKE ?1 ORDER BY created_at DESC"))?;
        for row in stmt.query_map([&like], |row| Ok(row_object(row, PROJECT_NAMES)))? {
            items.push(row?);
        }
    }
    Ok(Value::Array(items))
}

pub fn list_vulnerabilities(
    conn: &Connection,
    page: i64,
    page_size: i64,
    severity: &str,
) -> rusqlite::Result<Value> {
    let page = page.max(1);
    let page_size = page_size.clamp(1, 200);
    let counts = conn.query_row(
        "SELECT COUNT(*), COALESCE(SUM(CASE WHEN severity='critical' THEN 1 ELSE 0 END),0), COALESCE(SUM(CASE WHEN severity='high' THEN 1 ELSE 0 END),0), COALESCE(SUM(CASE WHEN severity='medium' THEN 1 ELSE 0 END),0), COALESCE(SUM(CASE WHEN severity='low' THEN 1 ELSE 0 END),0), COALESCE(SUM(CASE WHEN severity='info' THEN 1 ELSE 0 END),0), COALESCE(SUM(CASE WHEN verified=1 THEN 1 ELSE 0 END),0), COALESCE(SUM(CASE WHEN frontend_rce=1 THEN 1 ELSE 0 END),0) FROM vulnerabilities",
        [],
        |row| Ok(json!({"all": row.get::<_, i64>(0)?, "critical": row.get::<_, i64>(1)?, "high": row.get::<_, i64>(2)?, "medium": row.get::<_, i64>(3)?, "low": row.get::<_, i64>(4)?, "info": row.get::<_, i64>(5)?, "verified": row.get::<_, i64>(6)?, "frontend_rce": row.get::<_, i64>(7)?})),
    )?;
    let total = if severity == "all" {
        counts["all"].as_i64().unwrap_or(0)
    } else {
        counts[severity].as_i64().unwrap_or(0)
    };
    let (sql, param) = if severity == "all" {
        ("SELECT v.id, v.project_id, v.title, v.severity, v.severity_original, v.regrade_value, v.category, v.file_path, v.line, v.verified, v.frontend_rce, v.frontend_rce_at, v.auth_required, v.created_at, p.project_name FROM vulnerabilities v JOIN projects p ON p.id = v.project_id ORDER BY CASE v.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, v.created_at DESC LIMIT ?1 OFFSET ?2".to_string(), None)
    } else {
        ("SELECT v.id, v.project_id, v.title, v.severity, v.severity_original, v.regrade_value, v.category, v.file_path, v.line, v.verified, v.frontend_rce, v.frontend_rce_at, v.auth_required, v.created_at, p.project_name FROM vulnerabilities v JOIN projects p ON p.id = v.project_id WHERE v.severity = ?3 ORDER BY CASE v.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, v.created_at DESC LIMIT ?1 OFFSET ?2".to_string(), Some(severity.to_string()))
    };
    let names = [
        "id",
        "project_id",
        "title",
        "severity",
        "severity_original",
        "regrade_value",
        "category",
        "file_path",
        "line",
        "verified",
        "frontend_rce",
        "frontend_rce_at",
        "auth_required",
        "created_at",
        "project_name",
    ];
    let mut stmt = conn.prepare(&sql)?;
    let offset = (page - 1) * page_size;
    let mut items = Vec::new();
    if let Some(severity) = param {
        for row in stmt.query_map(rusqlite::params![page_size, offset, severity], |row| {
            Ok(row_object(row, &names))
        })? {
            items.push(row?);
        }
    } else {
        for row in stmt.query_map(rusqlite::params![page_size, offset], |row| {
            Ok(row_object(row, &names))
        })? {
            items.push(row?);
        }
    }
    Ok(
        json!({"items": items, "total": total, "page": page, "pageSize": page_size, "counts": counts}),
    )
}

pub fn settings_document(conn: &Connection) -> rusqlite::Result<Value> {
    let mut map = default_settings();
    let mut stmt = conn.prepare("SELECT key, value FROM settings")?;
    for row in stmt.query_map([], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
    })? {
        let (key, value) = row?;
        if let Some(obj) = map.as_object_mut() {
            obj.insert(key, Value::String(value));
        }
    }
    Ok(map)
}

pub fn default_settings() -> Value {
    json!({
        "audit_prompt": "你是代码安全审计员。只做静态发现并落盘 JSON，不要去重、不要代码级验证、不要搭靶机。",
        "verify_prompt": "针对已发现的漏洞，在已搭建的本地靶机上做真实利用验证与取证。\n分步：先确认 Docker 靶机可达并登录；再逐条验证单漏洞；最后尝试无权限/低权限到 RCE 的组合利用。禁止只读源码就判成功。组合链不要从管理员权限起步。",
        "default_command": "pi --mode json --no-session --no-context-files --provider anthropic {prompt}",
        "max_concurrency": "5",
        "github_token": "",
        "poll_interval": "5",
        "claude_path": "",
        "llm_model": "deepseek-flash",
        "llm_base_url": "https://api.deepseek.com",
        "llm_api_key": "",
        "auto_verify": "1",
        "verify_runtime": "full",
        "ai_regrade": "1",
        "ai_dedup": "1",
        "dedup_keep_variants": "1",
        "verify_history": "1",
        "stage_timeout_min": "90",
        "idle_timeout_min": "25",
        "single_verify_timeout_min": "15",
        "single_verify_idle_timeout_min": "5",
        "settle_timeout_min": "2",
        "env_concurrency": "3",
        "code_verify_concurrency": "5",
        "regrade_batch_size": "10",
        "regrade_concurrency": "10",
        "remote_verify_concurrency": "5",
        "remote_verify_burst_concurrency": "5",
        "protect_web_resources": "1",
        "verify_command": "",
        "merge_verify_regrade": "0",
        "lean_verify_prompt": "0",
        "ai_dedup_min_candidates": "0",
        "classify_concurrency": "20",
        "cross_language_fusion": "0",
        "auto_resume_orphans_on_startup": "0",
        "claude_jobs_enabled": "1",
        "mcp_ledger_enabled": "0",
        "run_log_keep_days": "3",
        "run_log_keep_runs_per_project": "2",
        "run_log_max_rows_per_run": "20000"
    })
}

const HISTORY_SQL: &str = r#"(COALESCE(opt_verify_history, 0) <> 0 AND (exploit_report LIKE '%"historical_verification":[{%' OR exploit_report LIKE '%"historical_verification": [{%'))"#;

fn status_sql(status: &str) -> &'static str {
    match status {
        "active" => "(status IN ('running','queued') OR verify_status IN ('running','queued'))",
        "verify_running" => "verify_status = 'running'",
        "verify_queued" => "status = 'completed' AND verify_status = 'queued'",
        "audit_queued" => "status = 'queued'",
        "audit_running" => "status = 'running'",
        "all_done" => "((status = 'completed' AND verify_status = 'none') OR verify_status = 'completed')",
        "audit_done" => "status = 'completed' AND verify_status = 'none'",
        "remote_done" => "verify_status = 'completed'",
        "paused" => "(status = 'paused' OR verify_status = 'paused')",
        "audit_paused" => "status = 'paused'",
        "verify_paused" => "verify_status = 'paused'",
        "failed" => "(status = 'failed' OR verify_status = 'failed')",
        _ => "1 = 1",
    }
}

pub fn projects_page(
    conn: &Connection,
    search: &str,
    status: &str,
    page: i64,
    page_size: i64,
    group_by: &str,
    include_counts: bool,
) -> rusqlite::Result<Value> {
    let page_size = page_size.clamp(1, 200);
    let like = format!("%{search}%");
    let search_sql = if search.is_empty() {
        "1 = 1".to_string()
    } else {
        "(project_name LIKE ?1 OR archive_name LIKE ?1)".to_string()
    };
    let status_filter = if status == "verify_done" {
        format!("verify_status = 'completed' AND NOT {HISTORY_SQL}")
    } else if status == "verify_done_history" {
        format!("verify_status = 'completed' AND {HISTORY_SQL}")
    } else {
        status_sql(status).to_string()
    };
    let order = match group_by {
        "system" => "LOWER(COALESCE(NULLIF(TRIM(system_name), ''), project_name)) ASC, created_at DESC",
        "date" => "COALESCE(finished_at, started_at, created_at) DESC",
        _ => "created_at DESC",
    };
    let count_keys = [
        "active", "verify_running", "verify_queued", "audit_queued", "audit_running", "all_done",
        "audit_done", "remote_done", "paused", "audit_paused", "verify_paused", "failed",
    ];
    let mut counts = Map::new();
    let total = if include_counts {
        let mut select = String::from("SELECT COUNT(*)");
        for key in count_keys {
            select.push_str(&format!(", SUM(CASE WHEN {} THEN 1 ELSE 0 END)", status_sql(key)));
        }
        select.push_str(&format!(
            ", SUM(CASE WHEN verify_status = 'completed' AND NOT {HISTORY_SQL} THEN 1 ELSE 0 END), SUM(CASE WHEN verify_status = 'completed' AND {HISTORY_SQL} THEN 1 ELSE 0 END) FROM projects WHERE {search_sql}"
        ));
        let mut stmt = conn.prepare(&select)?;
        let row = if search.is_empty() {
            stmt.query_row([], |row| {
                let mut values = Vec::new();
                for index in 0..count_keys.len() + 3 {
                    values.push(row.get::<_, i64>(index).unwrap_or(0));
                }
                Ok(values)
            })?
        } else {
            stmt.query_row([&like], |row| {
                let mut values = Vec::new();
                for index in 0..count_keys.len() + 3 {
                    values.push(row.get::<_, i64>(index).unwrap_or(0));
                }
                Ok(values)
            })?
        };
        counts.insert("all".into(), json!(row[0]));
        for (index, key) in count_keys.iter().enumerate() {
            counts.insert((*key).into(), json!(row[index + 1]));
        }
        counts.insert("verify_done".into(), json!(row[count_keys.len() + 1]));
        counts.insert("verify_done_history".into(), json!(row[count_keys.len() + 2]));
        counts.get(status).and_then(Value::as_i64).unwrap_or(row[0])
    } else {
        let sql = format!("SELECT COUNT(*) FROM projects WHERE {search_sql} AND ({status_filter})");
        if search.is_empty() {
            conn.query_row(&sql, [], |row| row.get(0))?
        } else {
            conn.query_row(&sql, [&like], |row| row.get(0))?
        }
    };
    let total_pages = ((total.max(0) + page_size - 1) / page_size).max(1);
    let page = page.clamp(1, total_pages);
    let sql = format!("{PROJECT_SQL} WHERE {search_sql} AND ({status_filter}) ORDER BY {order} LIMIT ?2 OFFSET ?3");
    let mut stmt = conn.prepare(&sql)?;
    let offset = (page - 1) * page_size;
    let mut items = Vec::new();
    let map_row = |row: &Row| Ok(row_object(row, PROJECT_NAMES));
    if search.is_empty() {
        for row in stmt.query_map(rusqlite::params!["", page_size, offset], map_row)? {
            items.push(row?);
        }
    } else {
        for row in stmt.query_map(rusqlite::params![like, page_size, offset], map_row)? {
            items.push(row?);
        }
    }
    let mut body = json!({"items": items, "total": total, "page": page, "pageSize": page_size});
    if include_counts {
        body["counts"] = Value::Object(counts);
    }
    Ok(body)
}

pub fn project_by_id(conn: &Connection, id: &str) -> rusqlite::Result<Option<Value>> {
    let sql = format!("{PROJECT_SQL} WHERE id = ?1");
    conn.query_row(&sql, [id], |row| Ok(row_object(row, PROJECT_NAMES))).optional()
}

pub fn setting_value(conn: &Connection, key: &str) -> rusqlite::Result<String> {
    let stored = conn
        .query_row("SELECT value FROM settings WHERE key = ?1", [key], |row| {
            row.get::<_, String>(0)
        })
        .optional()?;
    if let Some(value) = stored {
        return Ok(value);
    }
    Ok(default_settings()
        .get(key)
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string())
}

pub const FIXTURE_SQL: &str = r#"
CREATE TABLE projects (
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
CREATE TABLE vulnerabilities (
  id TEXT PRIMARY KEY, project_id TEXT, title TEXT, severity TEXT, severity_original TEXT,
  regrade_value TEXT, category TEXT, file_path TEXT, line INTEGER, verified INTEGER DEFAULT 0,
  frontend_rce INTEGER DEFAULT 0, frontend_rce_at INTEGER, auth_required TEXT, created_at INTEGER,
  description TEXT DEFAULT ''
);
CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE deleted_projects (
  id TEXT PRIMARY KEY, project_name TEXT, source_type TEXT, source_ref TEXT, archive_name TEXT,
  source_link TEXT, has_web INTEGER, vuln_count INTEGER, reason TEXT, detail TEXT, deleted_at INTEGER
);
"#;

#[cfg(test)]
mod tests {
    use super::*;

    struct TempDb(std::path::PathBuf);
    impl Drop for TempDb {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    #[test]
    fn readonly_queries_match_between_connections() {
        let path = std::env::temp_dir().join(format!("code-rs-{}.db", uuid::Uuid::new_v4()));
        let _guard = TempDb(path.clone());
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(FIXTURE_SQL).unwrap();
        conn.execute("INSERT INTO projects (id, project_name, archive_name, source_type, source_ref, status, verify_status, count_high, created_at) VALUES ('p1','demo','demo.zip','zip','up','completed','none',1,1)", []).unwrap();
        conn.execute("INSERT INTO vulnerabilities (id, project_id, title, severity, category, file_path, verified, created_at) VALUES ('v1','p1','命令执行','high','RCE','a.php',1,1)", []).unwrap();
        conn.execute(
            "INSERT INTO settings (key, value) VALUES ('max_concurrency','5')",
            [],
        )
        .unwrap();
        let dash = dashboard(&conn).unwrap();
        assert_eq!(dash["totalProjects"], 1);
        assert_eq!(dash["totalVulns"], 1);
        assert_eq!(dash["verifiedVulns"], 1);
        assert_eq!(dash["severityTotals"]["high"], 1);
        let ro = open_readonly(&path).unwrap();
        assert_eq!(dashboard(&ro).unwrap()["auditCategoryTotals"]["RCE"], 1);
        assert_eq!(list_projects(&ro, "").unwrap()[0]["project_name"], "demo");
        assert_eq!(
            list_projects(&ro, "").unwrap()[0]["workspace_path"],
            Value::Null
        );
        assert_eq!(
            list_vulnerabilities(&ro, 1, 50, "all").unwrap()["items"][0]["title"],
            "命令执行"
        );
        assert_eq!(settings_document(&ro).unwrap()["max_concurrency"], "5");
        assert_eq!(settings_document(&ro).unwrap()["auto_verify"], "1");
        assert!(ro
            .execute("INSERT INTO settings (key, value) VALUES ('x','y')", [])
            .is_err());
    }
}

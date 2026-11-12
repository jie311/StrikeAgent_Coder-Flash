//! 审计队列。替代 Node `runner.ts`：解压或克隆、按语言拉 Pi、去重、代码验证、评级。

use crate::pi_process::{build_agent_cli_args, resolve_pi_executable, StageWatchdog};
use crate::schema_prompts::{
    build_code_verify_prompt, build_dedup_prompt, build_regrade_prompt, build_specialty_agent_prompt,
    subagents_for_language, FindingBrief,
};
use crate::sqlite_read::{open_writable, setting_value};
use crate::stream_parser::{extract_assistant_text, parse_stream_object};
use rusqlite::params;
use serde_json::Value;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub fn spawn(db_path: PathBuf) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(4));
        loop {
            tick.tick().await;
            let db_path = db_path.clone();
            let _ = tokio::task::spawn_blocking(move || {
                if let Err(err) = tick_once(&db_path) {
                    eprintln!("审计引擎：{err}");
                }
            })
            .await;
        }
    });
}

fn tick_once(db_path: &Path) -> Result<(), String> {
    let conn = open_writable(db_path).map_err(|err| err.to_string())?;
    if setting_value(&conn, "claude_jobs_enabled").unwrap_or_else(|_| "1".into()) == "0" {
        return Ok(());
    }
    let id: Option<String> = conn
        .query_row(
            "SELECT id FROM projects WHERE status IN ('queued','running') ORDER BY CASE status WHEN 'running' THEN 0 ELSE 1 END, created_at ASC LIMIT 1",
            [],
            |row| row.get(0),
        )
        .ok();
    let Some(id) = id else { return Ok(()) };
    if recently_active(&conn, &id) {
        return Ok(());
    }
    drive_project(&conn, db_path, &id)
}

fn recently_active(conn: &rusqlite::Connection, id: &str) -> bool {
    let latest: i64 = conn
        .query_row(
            "SELECT COALESCE(MAX(ts),0) FROM agent_events WHERE project_id = ?1 AND kind != 'system'",
            [id],
            |row| row.get(0),
        )
        .unwrap_or(0);
    latest > 0 && now_ms() - latest < 20_000
}

fn drive_project(conn: &rusqlite::Connection, db_path: &Path, id: &str) -> Result<(), String> {
    let (source_type, source_ref, workspace, language, auto_verify): (String, String, String, String, i64) = conn
        .query_row(
            "SELECT source_type, source_ref, COALESCE(workspace_path,''), COALESCE(audit_language,'php'), COALESCE(opt_auto_verify,0) FROM projects WHERE id = ?1",
            [id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?)),
        )
        .map_err(|err| err.to_string())?;
    set_status(conn, id, "running", None)?;
    event(conn, id, "system", "主控", "", "正在准备审计目标（解压/克隆源码）…");
    let code_dir = match ensure_workspace(db_path, id, &source_type, &source_ref, &workspace) {
        Ok(dir) => dir,
        Err(err) => {
            event(conn, id, "error", "主控", "", format!("源码准备失败：{err}"));
            set_status(conn, id, "failed", Some(&err))?;
            return Ok(());
        }
    };
    conn.execute("UPDATE projects SET workspace_path = ?1 WHERE id = ?2", params![code_dir.display().to_string(), id]).ok();
    let language = if language.trim().is_empty() { "php" } else { language.trim() };
    let agents = subagents_for_language(language);
    event(conn, id, "system", "主控", "", format!("▶ 多智能体审计：{} 路专项", agents.len()));
    for agent in agents {
        let json_path = code_dir.join("JSON").join(format!("{agent}.json"));
        if json_path.is_file() && std::fs::metadata(&json_path).map(|meta| meta.len() > 2).unwrap_or(false) {
            event(conn, id, "system", agent, "", format!("已有产物，跳过 {agent}"));
            continue;
        }
        event(conn, id, "agent_start", agent, "", crate::schema_prompts::subagent_mission(agent));
        let prompt = build_specialty_agent_prompt(&code_dir.display().to_string(), agent);
        if let Err(err) = run_pi(conn, id, &code_dir, &prompt, agent) {
            event(conn, id, "error", agent, "", err);
        }
    }
    event(conn, id, "system", "主控", "", "✓ 子智能体阶段已结束");
    let findings = load_findings(&code_dir);
    event(conn, id, "system", "主控", "", format!("读取子智能体原始发现 {} 条，进入 AI 智能去重", findings.len()));
    run_stage(conn, id, &code_dir, "dedup", &build_dedup_prompt(&code_dir.display().to_string(), &findings))?;
    let verified = load_pipeline(&code_dir, "dedup").unwrap_or(findings);
    event(conn, id, "system", "主控", "", "▶ 代码级验证");
    run_stage(conn, id, &code_dir, "codeverify", &build_code_verify_prompt(&code_dir.display().to_string(), &verified))?;
    let graded_input = load_pipeline(&code_dir, "codeverify").unwrap_or(verified);
    event(conn, id, "system", "主控", "", "▶ 红队二次评级");
    run_stage(conn, id, &code_dir, "regrade", &build_regrade_prompt(&code_dir.display().to_string(), &graded_input))?;
    let final_findings = load_pipeline(&code_dir, "regrade").unwrap_or(graded_input);
    save_vulnerabilities(conn, id, &final_findings);
    event(conn, id, "result", "主控", "", "审计完成");
    set_status(conn, id, "completed", None)?;
    if auto_verify == 1 {
        conn.execute("UPDATE projects SET verify_status = 'running', verify_started_at = ?1 WHERE id = ?2", params![now_ms(), id]).ok();
        event(conn, id, "system", "主控", "", "▶ 漏洞验证：按设置进入远程验证");
        let prompt = setting_value(conn, "verify_prompt").unwrap_or_default();
        let _ = run_pi(conn, id, &code_dir, &prompt, "主控");
        conn.execute("UPDATE projects SET verify_status = 'completed', verify_finished_at = ?1 WHERE id = ?2", params![now_ms(), id]).ok();
        event(conn, id, "result", "主控", "", "验证完成");
    }
    Ok(())
}

fn run_stage(conn: &rusqlite::Connection, id: &str, code_dir: &Path, name: &str, prompt: &str) -> Result<(), String> {
    let marker = code_dir.join("_pipeline").join(format!("{name}.json"));
    if marker.is_file() {
        event(conn, id, "system", "主控", "", format!("{name} 已有产物，跳过"));
        return Ok(());
    }
    let text = run_pi(conn, id, code_dir, prompt, "主控")?;
    if let Some(findings) = findings_from_text(&text) {
        let _ = std::fs::create_dir_all(code_dir.join("_pipeline"));
        let _ = std::fs::write(&marker, serde_json::to_string_pretty(&findings_json(&findings)).unwrap_or_else(|_| "[]".into()));
    }
    Ok(())
}

fn run_pi(conn: &rusqlite::Connection, id: &str, code_dir: &Path, prompt: &str, agent: &str) -> Result<String, String> {
    let template = setting_value(conn, "default_command").unwrap_or_else(|_| "pi --mode json --no-session --no-context-files {prompt}".into());
    let configured = setting_value(conn, "claude_path").unwrap_or_default();
    let program = resolve_pi_executable(&configured);
    let cli = build_agent_cli_args(&template, prompt, r#"{"type":"object"}"#, &program, cfg!(windows));
    let model = setting_value(conn, "llm_model").unwrap_or_else(|_| "deepseek-flash".into());
    let model = if model.trim().is_empty() { "deepseek-flash".into() } else { model };
    let key = setting_value(conn, "llm_api_key").unwrap_or_default();
    let args = apply_model(cli.args, &model, &key);
    event(conn, id, "system", agent, "", "审计会话已启动，主控智能体就绪");
    let mut command = Command::new(&cli.program);
    command.args(&args).current_dir(code_dir).stdout(Stdio::piped()).stderr(Stdio::piped());
    if !key.is_empty() {
        command.env("DEEPSEEK_API_KEY", &key);
    }
    let mut child = command.spawn().map_err(|err| format!("无法启动 Pi：{err}"))?;
    let stdout = child.stdout.take().ok_or_else(|| "Pi 没有标准输出".to_string())?;
    let (tx, rx) = mpsc::channel::<String>();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            let Ok(line) = line else { break };
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    let hard_min: u64 = setting_value(conn, "stage_timeout_min").ok().and_then(|v| v.parse().ok()).unwrap_or(90);
    let idle_min: u64 = setting_value(conn, "idle_timeout_min").ok().and_then(|v| v.parse().ok()).unwrap_or(20);
    let mut dog = StageWatchdog::new(Duration::from_secs(hard_min * 60), Duration::from_secs(idle_min * 60));
    let mut last_text = String::new();
    loop {
        match rx.recv_timeout(Duration::from_secs(2)) {
            Ok(line) => {
                dog.poke();
                ingest_line(conn, id, agent, &line, &mut last_text);
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if let Some(reason) = dog.timeout_reason() {
                    let _ = child.kill();
                    event(conn, id, "error", agent, "", reason.clone());
                    let _ = child.wait();
                    return Err(reason);
                }
                if child.try_wait().map_err(|err| err.to_string())?.is_some() {
                    while let Ok(line) = rx.try_recv() {
                        ingest_line(conn, id, agent, &line, &mut last_text);
                    }
                    break;
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                let _ = child.wait();
                break;
            }
        }
    }
    if let Some(path) = cli.prompt_file {
        let _ = std::fs::remove_file(path);
    }
    Ok(last_text)
}

fn ingest_line(conn: &rusqlite::Connection, id: &str, agent: &str, line: &str, last_text: &mut String) {
    let Ok(value) = serde_json::from_str::<Value>(line) else {
        if !line.trim().is_empty() {
            event(conn, id, "text", agent, "", line.trim());
            *last_text = line.trim().to_string();
        }
        return;
    };
    if let Some(text) = value.get("text").and_then(Value::as_str) {
        *last_text = text.to_string();
    }
    let assistant = extract_assistant_text(&value);
    if !assistant.is_empty() {
        *last_text = assistant;
    }
    for item in parse_stream_object(&value, Some(agent)) {
        if item.text.trim().is_empty() && item.kind != "agent_start" {
            continue;
        }
        event(conn, id, &item.kind, if item.agent.is_empty() { agent } else { &item.agent }, &item.tool, item.text);
    }
}

fn apply_model(args: Vec<String>, model: &str, key: &str) -> Vec<String> {
    let mut stripped = Vec::new();
    let mut skip = false;
    for arg in args {
        if skip {
            skip = false;
            continue;
        }
        if arg == "--provider" || arg == "--model" || arg == "--api-key" {
            skip = true;
            continue;
        }
        if arg.starts_with("--provider=") || arg.starts_with("--model=") || arg.starts_with("--api-key=") {
            continue;
        }
        stripped.push(arg);
    }
    let mut out = vec!["--provider".into(), "deepseek".into(), "--model".into(), model.into()];
    if !key.is_empty() {
        out.push("--api-key".into());
        out.push(key.into());
    }
    out.extend(stripped);
    out
}

fn ensure_workspace(db_path: &Path, id: &str, source_type: &str, source_ref: &str, workspace: &str) -> Result<PathBuf, String> {
    if !workspace.is_empty() && Path::new(workspace).exists() {
        return Ok(PathBuf::from(workspace));
    }
    let repo = db_path.parent().and_then(|path| path.parent()).and_then(|path| path.parent()).unwrap_or_else(|| Path::new("."));
    let dest = repo.join("backend").join("workspace").join(id);
    if dest.exists() {
        let _ = std::fs::remove_dir_all(&dest);
    }
    std::fs::create_dir_all(&dest).map_err(|err| err.to_string())?;
    if source_type == "github" {
        let status = Command::new("git").args(["clone", "--depth", "1", source_ref]).current_dir(&dest).status().map_err(|err| err.to_string())?;
        if !status.success() {
            return Err("git clone 失败".into());
        }
    } else {
        let zip_path = if Path::new(source_ref).is_absolute() { PathBuf::from(source_ref) } else { repo.join(source_ref) };
        unzip(&zip_path, &dest)?;
    }
    Ok(collapse_single_root(&dest))
}

fn unzip(zip_path: &Path, dest: &Path) -> Result<(), String> {
    let file = File::open(zip_path).map_err(|err| format!("找不到上传包 {}：{err}", zip_path.display()))?;
    let mut archive = zip::ZipArchive::new(file).map_err(|err| err.to_string())?;
    for index in 0..archive.len() {
        let mut entry = archive.by_index(index).map_err(|err| err.to_string())?;
        let name = entry.name().to_string();
        if name.contains("..") {
            continue;
        }
        let out = dest.join(&name);
        if entry.is_dir() {
            std::fs::create_dir_all(&out).map_err(|err| err.to_string())?;
        } else {
            if let Some(parent) = out.parent() {
                std::fs::create_dir_all(parent).map_err(|err| err.to_string())?;
            }
            let mut file = File::create(&out).map_err(|err| err.to_string())?;
            std::io::copy(&mut entry, &mut file).map_err(|err| err.to_string())?;
        }
    }
    Ok(())
}

fn collapse_single_root(dir: &Path) -> PathBuf {
    let Ok(entries) = std::fs::read_dir(dir) else { return dir.to_path_buf() };
    let visible: Vec<_> = entries.filter_map(Result::ok).filter(|entry| {
        entry.file_name().to_string_lossy() != "__MACOSX" && !entry.file_name().to_string_lossy().starts_with('.')
    }).collect();
    if visible.len() == 1 && visible[0].path().is_dir() {
        visible[0].path()
    } else {
        dir.to_path_buf()
    }
}

fn load_findings(dir: &Path) -> Vec<FindingBrief> {
    let mut out = Vec::new();
    let json_dir = dir.join("JSON");
    let Ok(entries) = std::fs::read_dir(&json_dir) else { return out };
    for entry in entries.filter_map(Result::ok) {
        let Ok(text) = std::fs::read_to_string(entry.path()) else { continue };
        out.extend(findings_from_text(&text).unwrap_or_default());
    }
    out
}

fn load_pipeline(dir: &Path, name: &str) -> Option<Vec<FindingBrief>> {
    let text = std::fs::read_to_string(dir.join("_pipeline").join(format!("{name}.json"))).ok()?;
    findings_from_text(&text)
}

fn findings_from_text(text: &str) -> Option<Vec<FindingBrief>> {
    let value: Value = serde_json::from_str(text).ok()?;
    let items = value.as_array().cloned().or_else(|| value.get("vulnerabilities").and_then(Value::as_array).cloned()).or_else(|| value.get("findings").and_then(Value::as_array).cloned())?;
    Some(items.iter().filter_map(brief_of).collect())
}

fn brief_of(value: &Value) -> Option<FindingBrief> {
    Some(FindingBrief {
        title: value.get("title").and_then(Value::as_str).unwrap_or("未命名").to_string(),
        severity: value.get("severity").and_then(Value::as_str).unwrap_or("info").to_string(),
        category: value.get("category").and_then(Value::as_str).unwrap_or("").to_string(),
        file_path: value.get("file_path").or_else(|| value.get("file")).and_then(Value::as_str).unwrap_or("").to_string(),
        line: value.get("line").and_then(Value::as_i64),
        description: value.get("description").and_then(Value::as_str).unwrap_or("").to_string(),
    })
}

fn findings_json(items: &[FindingBrief]) -> Value {
    Value::Array(items.iter().map(|item| serde_json::json!({
        "title": item.title, "severity": item.severity, "category": item.category,
        "file_path": item.file_path, "line": item.line, "description": item.description
    })).collect())
}

fn save_vulnerabilities(conn: &rusqlite::Connection, id: &str, items: &[FindingBrief]) {
    for item in items {
        let vid = format!("v_{}", uuid::Uuid::new_v4().simple());
        conn.execute(
            "INSERT INTO vulnerabilities (id, project_id, title, severity, category, file_path, line, description, recommendation, created_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,'',?9)",
            params![vid, id, item.title, item.severity.to_lowercase(), item.category, item.file_path, item.line.unwrap_or(0), item.description, now_ms()],
        ).ok();
    }
    let _ = conn.execute(
        "UPDATE projects SET count_critical=(SELECT COUNT(*) FROM vulnerabilities WHERE project_id=?1 AND severity='critical'), count_high=(SELECT COUNT(*) FROM vulnerabilities WHERE project_id=?1 AND severity='high'), count_medium=(SELECT COUNT(*) FROM vulnerabilities WHERE project_id=?1 AND severity='medium'), count_low=(SELECT COUNT(*) FROM vulnerabilities WHERE project_id=?1 AND severity='low'), count_info=(SELECT COUNT(*) FROM vulnerabilities WHERE project_id=?1 AND severity='info') WHERE id=?1",
        [id],
    );
}

fn set_status(conn: &rusqlite::Connection, id: &str, status: &str, error: Option<&str>) -> Result<(), String> {
    conn.execute(
        "UPDATE projects SET status = ?1, error_message = ?2, started_at = COALESCE(started_at, ?3), finished_at = CASE WHEN ?1 IN ('completed','failed','paused') THEN ?3 ELSE finished_at END WHERE id = ?4",
        params![status, error, now_ms(), id],
    )
    .map_err(|err| err.to_string())?;
    Ok(())
}

fn event(conn: &rusqlite::Connection, id: &str, kind: &str, agent: &str, tool: &str, text: impl AsRef<str>) {
    let text = text.as_ref();
    if text.is_empty() {
        return;
    }
    conn.execute(
        "INSERT INTO agent_events (id, project_id, ts, kind, agent, tool, text, raw, phase) VALUES (?1,?2,?3,?4,?5,?6,?7,'{}','audit')",
        params![format!("e_{}", uuid::Uuid::new_v4().simple()), id, now_ms(), kind, agent, tool, text],
    )
    .ok();
}

fn now_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}


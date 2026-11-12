//! Pi 命令拼装、超时看门狗，以及健康检查。审计阶段由 Node runner 启动。

use std::path::PathBuf;
use std::time::{Duration, Instant};

pub const PI_INSTALL_HINT: &str = "npm install -g --ignore-scripts @earendil-works/pi-coding-agent";

pub fn pi_health_enabled() -> bool {
    std::env::var("CODE_RS_PI_HEALTH").ok().as_deref() == Some("1")
}

pub fn append_schema_to_prompt(prompt: &str, schema: &str) -> String {
    let schema = schema.trim();
    if schema.is_empty() {
        return prompt.to_string();
    }
    format!("{prompt}\n\n# 输出约束\n会话结束前必须输出符合下列 JSON Schema 的最终对象（可同时把结果写入磁盘 JSON；后端也会解析最后一条助手消息）：\n```json\n{schema}\n```\n")
}

pub fn is_agent_bin_token(token: &str) -> bool {
    token == "pi" || token == "claude"
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentCli {
    pub program: String,
    pub args: Vec<String>,
    pub prompt_file: Option<PathBuf>,
    pub full_prompt: String,
}

pub fn build_agent_cli_args(
    template: &str,
    prompt: &str,
    schema: &str,
    program_for_agent: &str,
    windows: bool,
) -> AgentCli {
    let full_prompt = append_schema_to_prompt(prompt, schema);
    let tokens: Vec<&str> = template
        .split_whitespace()
        .filter(|token| !token.is_empty())
        .collect();
    let mut args = Vec::new();
    let mut needs_prompt = false;
    for token in tokens.iter().skip(1) {
        match *token {
            "{prompt}" => needs_prompt = true,
            "{dir}" | "{schema}" => {}
            other => args.push(other.to_string()),
        }
    }
    let mut prompt_file = None;
    if needs_prompt {
        let cmd_est = args.iter().map(|arg| arg.len() + 1).sum::<usize>()
            + full_prompt.len()
            + tokens.first().map(|token| token.len()).unwrap_or(0);
        let use_file = if windows {
            full_prompt.len() > 1500 || cmd_est > 6500
        } else {
            cmd_est > 120_000
        };
        if use_file {
            let path =
                std::env::temp_dir().join(format!("code-pi-prompt-{}.md", uuid::Uuid::new_v4()));
            let _ = std::fs::write(&path, &full_prompt);
            args.push(format!("@{}", path.display()));
            prompt_file = Some(path);
        } else {
            args.push(full_prompt.clone());
        }
    }
    let token = tokens.first().copied().unwrap_or("pi");
    let program = if is_agent_bin_token(token) {
        program_for_agent.to_string()
    } else {
        token.to_string()
    };
    AgentCli {
        program,
        args,
        prompt_file,
        full_prompt,
    }
}

#[derive(Debug, Clone)]
pub struct StageWatchdog {
    started: Instant,
    last_output: Instant,
    hard: Duration,
    idle: Duration,
}

impl StageWatchdog {
    pub fn new(hard: Duration, idle: Duration) -> Self {
        let now = Instant::now();
        Self {
            started: now,
            last_output: now,
            hard,
            idle,
        }
    }

    pub fn poke(&mut self) {
        self.last_output = Instant::now();
    }

    pub fn timeout_reason(&self) -> Option<String> {
        if !self.hard.is_zero() && self.started.elapsed() > self.hard {
            return Some(format!(
                "运行超过 {} 分钟硬上限，已自动终止",
                self.hard.as_secs() / 60
            ));
        }
        if !self.idle.is_zero() && self.last_output.elapsed() > self.idle {
            return Some(format!(
                "连续 {} 分钟无任何输出（疑似卡死），已自动终止",
                self.idle.as_secs() / 60
            ));
        }
        None
    }
}

/// 审计与靶机仍由 Node `runner.ts` 执行。本函数固定拒绝，避免影子进程再拉 Pi。
pub fn refuse_audit_spawn() -> &'static str {
    "审计、靶机和远程验证仍由 Node runner 执行；Rust 侧默认不 spawn"
}

pub fn pi_health(enabled: bool, program: &str) -> serde_json::Value {
    if !enabled {
        return serde_json::json!({
            "ok": false,
            "delegated": "node",
            "error": format!("Pi 健康检查仍由 Node 执行。未检测到 Pi 时请安装：{PI_INSTALL_HINT}")
        });
    }
    match std::process::Command::new(program)
        .arg("--version")
        .output()
    {
        Ok(output) if output.status.success() => {
            let text = String::from_utf8_lossy(&output.stdout);
            let version = text.lines().next().unwrap_or("").trim();
            serde_json::json!({"ok": true, "path": program, "version": version, "spawned": "health-only"})
        }
        Ok(output) => {
            serde_json::json!({"ok": false, "path": program, "error": String::from_utf8_lossy(&output.stderr).chars().take(220).collect::<String>()})
        }
        Err(err) => {
            serde_json::json!({"ok": false, "path": program, "error": format!("{err}。未检测到 Pi，请安装：{PI_INSTALL_HINT}")})
        }
    }
}

fn home_dir() -> PathBuf {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

fn read_env_block(path: &std::path::Path) -> serde_json::Map<String, serde_json::Value> {
    let mut out = serde_json::Map::new();
    let Ok(text) = std::fs::read_to_string(path) else { return out };
    let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) else { return out };
    let Some(block) = value.get("env").and_then(|item| item.as_object()) else { return out };
    for (key, item) in block {
        if let Some(text) = item.as_str().map(str::trim).filter(|text| !text.is_empty()) {
            out.insert(key.clone(), serde_json::Value::String(text.to_string()));
        }
    }
    out
}

fn parse_key_list(raw: &str) -> Vec<String> {
    raw.split([',', ';', '\n', '\r']).map(str::trim).filter(|item| !item.is_empty()).map(str::to_string).collect()
}

/// 在调用方传入的环境上叠 Claude / Pi 设置和一把 API Key。不启动 Pi。
pub fn pi_spawn_env(base: serde_json::Map<String, serde_json::Value>) -> serde_json::Value {
    let mut env = base;
    let claude = read_env_block(&home_dir().join(".claude").join("settings.json"));
    for (key, value) in claude {
        env.insert(key, value);
    }
    let agent_dir = std::env::var("PI_CODING_AGENT_DIR").map(PathBuf::from).unwrap_or_else(|_| home_dir().join(".pi").join("agent"));
    let pi_env = read_env_block(&agent_dir.join("settings.json"));
    for (key, value) in &pi_env {
        let empty = env.get(key).and_then(|item| item.as_str()).unwrap_or("").is_empty();
        if empty {
            env.insert(key.clone(), value.clone());
        }
    }
    let pi_has = pi_env.contains_key("ANTHROPIC_API_KEY") || pi_env.contains_key("ANTHROPIC_AUTH_TOKEN");
    let mut deleted = Vec::new();
    if !pi_has {
        let mut keys = parse_key_list(env.get("ANTHROPIC_AUTH_TOKENS").and_then(|item| item.as_str()).unwrap_or(""));
        if keys.is_empty() {
            if let Ok(text) = std::fs::read_to_string(home_dir().join(".claude").join("auth_tokens.txt")) {
                keys = text.lines().map(str::trim).filter(|line| !line.is_empty() && !line.starts_with('#')).map(str::to_string).collect();
            }
        }
        if keys.is_empty() {
            if let Some(single) = env.get("ANTHROPIC_AUTH_TOKEN").and_then(|item| item.as_str()).filter(|text| !text.is_empty()).map(str::to_string)
                .or_else(|| env.get("ANTHROPIC_API_KEY").and_then(|item| item.as_str()).filter(|text| !text.is_empty()).map(str::to_string))
            {
                keys.push(single);
            }
        }
        if !keys.is_empty() {
            let index = (uuid::Uuid::new_v4().as_u128() as usize) % keys.len();
            env.insert("ANTHROPIC_AUTH_TOKEN".into(), serde_json::Value::String(keys[index].clone()));
            env.remove("ANTHROPIC_API_KEY");
            deleted.push("ANTHROPIC_API_KEY");
        }
    }
    serde_json::json!({"env": env, "deleted": deleted})
}

fn command_first_line(program: &str, args: &[&str]) -> Option<String> {
    let output = std::process::Command::new(program).args(args).output().ok()?;
    if !output.status.success() { return None; }
    let text = String::from_utf8_lossy(&output.stdout);
    let line = text.lines().next().unwrap_or("").trim();
    if line.is_empty() { None } else { Some(line.to_string()) }
}

static PI_CACHE: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

pub fn resolve_pi_executable(configured: &str) -> String {
    if !configured.trim().is_empty() && std::path::Path::new(configured.trim()).exists() {
        return configured.trim().to_string();
    }
    if let Ok(guard) = PI_CACHE.lock() {
        if let Some(cached) = guard.clone() {
            return cached;
        }
    }
    let found = (|| {
        let root = command_first_line("npm", &["root", "-g"])?;
        let pkg = PathBuf::from(root).join("@earendil-works").join("pi-coding-agent");
        let names = if cfg!(windows) { vec!["pi.exe", "pi.cmd", "pi"] } else { vec!["pi"] };
        names.into_iter().map(|name| pkg.join("bin").join(name)).find(|path| path.exists()).map(|path| path.display().to_string())
    })().or_else(|| {
        if cfg!(windows) { command_first_line("where", &["pi"]) } else { command_first_line("sh", &["-c", "command -v pi"]) }
    }).filter(|path| std::path::Path::new(path).exists());
    if let Some(path) = found {
        if let Ok(mut guard) = PI_CACHE.lock() { *guard = Some(path.clone()); }
        return path;
    }
    "pi".into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_prompt_and_agent_token_match_node() {
        let out = append_schema_to_prompt("hello", "{\"type\":\"object\"}");
        assert!(out.starts_with("hello"));
        assert!(out.contains("JSON Schema"));
        assert!(out.contains("{\"type\":\"object\"}"));
        assert_eq!(append_schema_to_prompt("hello", ""), "hello");
        assert_eq!(append_schema_to_prompt("hello", "   "), "hello");
        assert!(is_agent_bin_token("pi") && is_agent_bin_token("claude"));
        assert!(!is_agent_bin_token("/usr/bin/custom"));
        let cli = build_agent_cli_args("pi --mode json {prompt}", "ping", "", "pi", false);
        assert_eq!(cli.program, "pi");
        assert_eq!(cli.args.last().map(String::as_str), Some("ping"));
        assert!(refuse_audit_spawn().contains("Node runner"));
    }

    #[test]
    fn watchdog_reports_idle_and_health_stays_off_by_default() {
        let mut dog = StageWatchdog::new(Duration::from_secs(3600), Duration::from_millis(20));
        assert!(dog.timeout_reason().is_none());
        std::thread::sleep(Duration::from_millis(30));
        assert!(dog.timeout_reason().unwrap().contains("无任何输出"));
        dog.poke();
        assert!(dog.timeout_reason().is_none());
        let health = pi_health(false, "pi");
        assert_eq!(health["delegated"], "node");
        assert_eq!(health["ok"], false);
    }
}

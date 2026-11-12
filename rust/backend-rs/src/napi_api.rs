//! Node 调用入口。JSON 形状与原来的 TypeScript 导出一致。
//! 不监听端口，不启动审计或靶机 Pi。

use crate::audit_io::{collect_audit_findings, collect_from_disk, conservative_dedup_json, drop_combination_chains_json, has_subagent_artifacts, inspect_subagent_artifact, read_directly_exploitable, read_subagent_findings, reconcile_subagent_artifacts};
use crate::audit_path_guard::{self, audit_guard_spawn_env, forbidden_audit_shell_reason};
use crate::chain_artifacts::normalize_chain_artifact;
use crate::chain_rce::filter_combo_chains_for_policy;
use crate::project_kind::detect_project_kind;
use crate::project_shape::{self, detect_project_shape, read_target_env, read_target_env_mode};
use crate::schema_extra::{self, dispatch as schema_dispatch};
use crate::schema_prompts::{audit_language_label, build_audit_orchestrator_prompt, build_dedup_worker_prompt, build_specialty_agent_prompt, subagent_mission, subagents_for_language, AUDIT_LANGUAGES};
use crate::schema_verify_prompts::{build_chain_prompt, build_chain_retry, build_code_verify_worker, build_harness_env, build_harness_verify_batch, build_harness_verify_master, build_regrade_worker, build_remote_master, build_verify_batch};
use crate::pi_process::{self, append_schema_to_prompt, build_agent_cli_args, is_agent_bin_token};
use crate::provenance::judge_provenance;
use crate::severity_policy::{apply_severity_policy, normalize_severity, real_team_label, SeverityPolicyInput};
use crate::version_match::{normalize_version_token, versions_match};
use crate::stream_parser::{self, extract_assistant_text, extract_vulnerabilities, parse_stream_object, try_extract_structured};
use crate::text_encoding::{decode_json_artifact, parse_json_artifact, read_json_artifact_text};
use crate::util::{content_disposition_attachment, new_id, normalize_taint_chain, now_ms, placeholder_label, repo_name_from_url, system_name_from_name, version_from_name};
use crate::verification_status::{self, derive_minimum_auth, derive_remote_status, normalize_exploit_status, normalize_privilege_results, PrivilegeStatus};
use crate::verify_mode::{parse_verify_runtime, resolve_verify_runtime, VerifyRuntimeInput};
use napi::bindgen_prelude::*;
use napi_derive::napi;
use serde_json::{json, Map, Value};
use std::time::Duration;

fn json_string(value: Option<&Value>) -> String {
    match value {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(text)) => text.clone(),
        Some(Value::Number(number)) => number.to_string(),
        Some(Value::Bool(flag)) => flag.to_string(),
        Some(other) => other.to_string(),
    }
}

fn severity_input(input: &Value) -> SeverityPolicyInput {
    SeverityPolicyInput {
        title: json_string(input.get("title")),
        category: json_string(input.get("category")),
        description: json_string(input.get("description")),
        recommendation: json_string(input.get("recommendation")),
        code_snippet: json_string(input.get("code_snippet")),
        snippet: json_string(input.get("snippet")),
        taint_chain: json_string(input.get("taint_chain")),
        auth_required: json_string(input.get("auth_required")),
        severity: json_string(input.get("severity")),
        severity_original: json_string(input.get("severity_original")),
        regrade_reason: json_string(input.get("regrade_reason")),
    }
}

#[napi]
pub async fn within_budget(task: Promise<serde_json::Value>, budget_ms: i64) -> Result<serde_json::Value> {
    if budget_ms <= 0 {
        return Ok(json!({ "timedOut": true }));
    }
    match tokio::time::timeout(Duration::from_millis(budget_ms as u64), task).await {
        Ok(Ok(value)) => Ok(json!({ "timedOut": false, "value": value })),
        Ok(Err(err)) => Err(err),
        Err(_) => Ok(json!({ "timedOut": true })),
    }
}

#[napi]
pub fn decode_json_artifact_bytes(buffer: Buffer) -> String {
    decode_json_artifact(buffer.as_ref())
}

#[napi]
pub fn parse_json_artifact_text(text: String) -> Result<serde_json::Value> {
    parse_json_artifact(&text).map_err(Error::from_reason)
}

#[napi]
pub fn read_json_artifact_text_file(file: String) -> Result<String> {
    read_json_artifact_text(file).map_err(|err| Error::from_reason(err.to_string()))
}

#[napi]
pub fn apply_severity_policy_json(input: serde_json::Value) -> serde_json::Value {
    let result = apply_severity_policy(&severity_input(&input));
    json!({
        "severity": result.severity,
        "severityOriginal": result.severity_original,
        "regradeReason": result.regrade_reason,
        "changed": result.changed,
        "ruleId": result.rule_id,
        "reason": result.reason,
        "protected": result.protected,
    })
}

#[napi]
pub fn real_team_label_json(severity: String) -> String {
    real_team_label(&severity).to_string()
}

#[napi]
pub fn normalize_severity_json(value: String) -> String {
    normalize_severity(&value)
}

#[napi]
pub fn parse_stream_object_json(obj: serde_json::Value, context_agent: Option<String>) -> serde_json::Value {
    let events = parse_stream_object(&obj, context_agent.as_deref());
    Value::Array(events.into_iter().map(|event| json!({
        "kind": event.kind,
        "agent": event.agent,
        "tool": event.tool,
        "text": event.text,
    })).collect())
}

#[napi]
pub fn try_extract_structured_json(text: String) -> Option<serde_json::Value> {
    try_extract_structured(&text)
}

#[napi]
pub fn extract_assistant_text_json(message: serde_json::Value) -> String {
    extract_assistant_text(&message)
}

#[napi]
pub fn extract_vulnerabilities_json(result_text: String) -> serde_json::Value {
    extract_vulnerabilities(&result_text)
}

#[napi]
pub fn subagent_label_json(input: serde_json::Value) -> String {
    stream_parser::subagent_label(&input)
}

#[napi]
pub fn normalize_chain_artifact_json(raw: serde_json::Value) -> Option<serde_json::Value> {
    normalize_chain_artifact(&raw)
}

#[napi]
pub fn derive_remote_status_json(entry: serde_json::Value) -> String {
    derive_remote_status(&entry).as_str().to_string()
}

#[napi]
pub fn normalize_exploit_status_json(raw: String) -> String {
    normalize_exploit_status(&raw).as_str().to_string()
}

fn privilege_object(results: Option<Vec<(&'static str, verification_status::PrivilegeCell)>>) -> Value {
    let Some(results) = results else { return Value::Null };
    let mut map = Map::new();
    for (tier, cell) in results {
        let status = match cell.status {
            PrivilegeStatus::Skipped => "skipped".to_string(),
            PrivilegeStatus::Exploit(status) => status.as_str().to_string(),
        };
        let mut item = Map::new();
        item.insert("status".into(), Value::String(status));
        if let Some(evidence) = cell.evidence {
            item.insert("evidence".into(), Value::String(evidence));
        }
        map.insert(tier.to_string(), Value::Object(item));
    }
    Value::Object(map)
}

#[napi]
pub fn normalize_privilege_results_json(raw: serde_json::Value) -> serde_json::Value {
    privilege_object(normalize_privilege_results(&raw))
}

#[napi]
pub fn derive_minimum_auth_json(results: serde_json::Value, fallback: String) -> String {
    let parsed = normalize_privilege_results(&results);
    derive_minimum_auth(parsed.as_deref(), &fallback)
}

#[napi]
pub fn forbidden_audit_shell_reason_json(command: String, root: String) -> Option<String> {
    forbidden_audit_shell_reason(&command, &root)
}

#[napi]
pub fn audit_guard_spawn_env_json(root: String) -> serde_json::Value {
    let env = audit_guard_spawn_env(&root);
    let mut map = Map::new();
    for (key, value) in env {
        map.insert(key, Value::String(value));
    }
    Value::Object(map)
}

#[napi]
pub fn audit_guard_channels_json() -> Vec<String> {
    audit_path_guard::audit_guard_channels().iter().map(|item| (*item).to_string()).collect()
}

#[napi]
pub fn filter_combo_chains_json(chains: serde_json::Value) -> serde_json::Value {
    let list = chains.as_array().cloned().unwrap_or_default();
    Value::Array(filter_combo_chains_for_policy(&list))
}

#[napi]
pub fn new_id_json(prefix: Option<String>) -> String {
    new_id(prefix.as_deref().unwrap_or(""))
}

#[napi]
pub fn now_json() -> i64 {
    now_ms()
}

#[napi]
pub fn placeholder_label_json(prefix: Option<String>) -> String {
    placeholder_label(prefix.as_deref().unwrap_or("待定"))
}

#[napi]
pub fn version_from_name_json(name: String) -> Option<String> {
    version_from_name(&name)
}

#[napi]
pub fn system_name_from_name_json(name: String) -> Option<String> {
    system_name_from_name(&name)
}

#[napi]
pub fn repo_name_from_url_json(url: String) -> String {
    repo_name_from_url(&url)
}

#[napi]
pub fn normalize_taint_chain_json(raw: serde_json::Value) -> String {
    normalize_taint_chain(&raw)
}

#[napi]
pub fn content_disposition_attachment_json(name: String, ext: String) -> String {
    content_disposition_attachment(&name, &ext)
}

#[napi]
pub fn parse_verify_runtime_json(raw: String) -> Option<String> {
    parse_verify_runtime(&raw).map(|value| value.as_str().to_string())
}

#[napi]
pub fn resolve_verify_runtime_json(opts: serde_json::Value) -> String {
    let auto = opts.get("opt_auto_verify").and_then(Value::as_i64);
    let runtime = resolve_verify_runtime(VerifyRuntimeInput {
        opt_verify_runtime: opts.get("opt_verify_runtime").and_then(Value::as_str),
        opt_auto_verify: auto,
        global_runtime: opts.get("globalRuntime").and_then(Value::as_str).unwrap_or(""),
        global_auto_verify: opts.get("globalAutoVerify").and_then(Value::as_str).unwrap_or(""),
    });
    runtime.as_str().to_string()
}

#[napi]
pub fn detect_project_shape_json(code_dir: String) -> String {
    detect_project_shape(std::path::Path::new(&code_dir)).to_string()
}

#[napi]
pub fn read_target_env_json(code_dir: String) -> Option<serde_json::Value> {
    read_target_env(std::path::Path::new(&code_dir))
}

#[napi]
pub fn read_target_env_mode_json(code_dir: String) -> String {
    read_target_env_mode(std::path::Path::new(&code_dir)).to_string()
}

#[napi]
pub fn is_harness_target_url_json(url: String) -> bool {
    project_shape::is_harness_target_url(&url)
}

#[napi]
pub fn harness_target_url_json() -> String {
    project_shape::harness_target_url().to_string()
}

#[napi]
pub fn is_externally_managed_target_json(code_dir: String) -> bool {
    project_shape::is_externally_managed_target(std::path::Path::new(&code_dir))
}

#[napi]
pub fn has_local_compose_contract_json(code_dir: String) -> bool {
    project_shape::has_local_compose_contract(std::path::Path::new(&code_dir))
}

#[napi]
pub fn should_preserve_external_containers_json(code_dir: String) -> bool {
    project_shape::should_preserve_external_containers(std::path::Path::new(&code_dir))
}

#[napi]
pub fn mini_verify_dir_json(code_dir: String) -> String {
    std::path::Path::new(&code_dir).join("_mini_verify").to_string_lossy().to_string()
}

#[napi]
pub fn has_typical_web_root_json(code_dir: String) -> bool {
    project_shape::has_typical_web_root(std::path::Path::new(&code_dir))
}

fn kind_json(info: crate::project_kind::ProjectKindInfo) -> Value {
    json!({
        "kind": info.kind,
        "kind_label": info.kind_label,
        "has_web": info.has_web,
        "web_label": info.web_label,
    })
}

#[napi]
pub fn detect_project_kind_json(code_dir: String) -> serde_json::Value {
    kind_json(detect_project_kind(std::path::Path::new(&code_dir)))
}

#[napi]
pub fn codegraph_signals_web_json(code_dir: String) -> Option<bool> {
    codegraph_signals_web_path(std::path::Path::new(&code_dir))
}

fn codegraph_signals_web_path(code_dir: &std::path::Path) -> Option<bool> {
    let db_path = code_dir.join(".codegraph").join("codegraph.db");
    if !db_path.is_file() {
        return None;
    }
    let conn = rusqlite::Connection::open_with_flags(
        &db_path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    ).ok()?;
    let mut stmt = conn.prepare(
        "SELECT path FROM files WHERE
            lower(path) GLOB '*/index.php' OR lower(path) GLOB 'index.php' OR
            lower(path) GLOB '*/public/*' OR lower(path) GLOB '*/static/*' OR
            lower(path) GLOB '*/templates/*' OR lower(path) GLOB '*/views/*' OR
            lower(path) GLOB '*/pages/*' OR lower(path) GLOB '*/routes/*' OR
            lower(path) GLOB '*/controllers/*' OR lower(path) GLOB '*/middleware/*' OR
            lower(path) LIKE '%docker-compose%' OR lower(path) LIKE '%nginx.conf%' OR
            lower(path) LIKE '%httpd.conf%' OR lower(path) LIKE '%web.config%' OR
            lower(path) LIKE '%web.xml%' OR lower(path) LIKE '%.blade.php' OR
            lower(path) LIKE '%.cshtml' OR lower(path) LIKE '%application.yml' OR
            lower(path) LIKE '%application.yaml' OR lower(path) LIKE '%next.config%' OR
            lower(path) LIKE '%nuxt.config%' OR lower(path) LIKE '%vite.config%' OR
            lower(path) LIKE '%angular.json' LIMIT 1000",
    ).ok()?;
    let rows = stmt.query_map([], |row| row.get::<_, String>(0)).ok()?;
    let excluded = [
        "payload", "payloads", "web-shell", "web-shells", "webshell", "webshells", "shell", "shells",
        "wordlist", "wordlists", "seclists", "fuzz", "fuzzing", "fuzzdb", "exploit", "exploits", "poc",
        "pocs", "cve", "cves", "cheatsheet", "cheatsheets", "cheat-sheet", "cheat-sheets",
        "nuclei-templates", "node_modules", "vendor", "third_party", "third-party",
    ];
    for row in rows.flatten() {
        let blocked = row.to_lowercase().split(['\\', '/']).filter(|seg| !seg.is_empty()).any(|seg| excluded.contains(&seg));
        if !blocked {
            return Some(true);
        }
    }
    let node_hit: rusqlite::Result<i64> = conn.query_row(
        "SELECT 1 FROM nodes WHERE
            lower(decorators) LIKE '%route%' OR lower(decorators) LIKE '%mapping%' OR
            lower(decorators) LIKE '%controller%' OR lower(decorators) LIKE '%httpget%' OR
            lower(decorators) LIKE '%httppost%' OR lower(decorators) LIKE '%app.get%' OR
            lower(decorators) LIKE '%app.post%' OR lower(qualified_name) LIKE '%controller%' OR
            lower(qualified_name) LIKE '%.routes.%' OR
            lower(name) IN ('app', 'router', 'application', 'server') LIMIT 1",
        [],
        |row| row.get(0),
    );
    match node_hit {
        Ok(_) => Some(true),
        Err(rusqlite::Error::QueryReturnedNoRows) => Some(false),
        Err(_) => None,
    }
}

#[napi]
pub fn inspect_subagent_artifact_json(file: String, repair: Option<bool>) -> serde_json::Value {
    inspect_subagent_artifact(&file, repair.unwrap_or(true))
}

#[napi]
pub fn reconcile_subagent_artifacts_json(code_dir: String, expected: Vec<String>, repair: Option<bool>) -> serde_json::Value {
    reconcile_subagent_artifacts(&code_dir, &expected, repair.unwrap_or(true))
}

#[napi]
pub fn read_directly_exploitable_json(code_dir: String) -> serde_json::Value {
    Value::Array(read_directly_exploitable(&code_dir))
}

#[napi]
pub fn has_subagent_artifacts_json(code_dir: String) -> bool {
    has_subagent_artifacts(&code_dir)
}

#[napi]
pub fn read_subagent_findings_json(code_dir: String) -> serde_json::Value {
    Value::Array(read_subagent_findings(&code_dir))
}

#[napi]
pub fn conservative_dedup_json_api(vulns: serde_json::Value) -> serde_json::Value {
    Value::Array(conservative_dedup_json(vulns.as_array().cloned().unwrap_or_default()))
}

#[napi]
pub fn drop_combination_chains_json_api(vulns: serde_json::Value) -> serde_json::Value {
    Value::Array(drop_combination_chains_json(vulns.as_array().cloned().unwrap_or_default()))
}

#[napi]
pub fn collect_audit_findings_json(code_dir: String, structured: serde_json::Value) -> serde_json::Value {
    Value::Array(collect_audit_findings(&code_dir, structured.as_array().map(|items| items.as_slice()).unwrap_or(&[])))
}

#[napi]
pub fn collect_from_disk_json(code_dir: String) -> serde_json::Value {
    Value::Array(collect_from_disk(&code_dir))
}

#[napi]
pub fn resolve_project_kind_json(code_dir: String) -> serde_json::Value {
    let path = std::path::Path::new(&code_dir);
    let mut info = detect_project_kind(path);
    if info.has_web != Some(true) {
        if codegraph_signals_web_path(path) == Some(true) {
            if info.kind == "unknown" {
                info.kind = "web".into();
                info.kind_label = "Web 应用".into();
            }
            info.has_web = Some(true);
            info.web_label = "含 Web 端".into();
        }
    }
    kind_json(info)
}

fn arg_str(args: &Value, key: &str) -> String {
    args.get(key).and_then(Value::as_str).unwrap_or("").to_string()
}
fn arg_usize(args: &Value, key: &str) -> usize {
    args.get(key).and_then(Value::as_u64).unwrap_or(0) as usize
}

#[napi]
pub fn schema_call_json(name: String, args: serde_json::Value) -> Result<serde_json::Value> {
    let args = if args.is_null() { json!({}) } else { args };
    if let Ok(value) = schema_dispatch(&name, &args) {
        return Ok(value);
    }
    let dir = arg_str(&args, "dir");
    let value = match name.as_str() {
        "buildHarnessEnvPrompt" => Value::String(build_harness_env(&dir, args.get("spec").unwrap_or(&json!({})))),
        "buildCodeVerifyWorkerPrompt" => Value::String(build_code_verify_worker(&dir, &arg_str(&args, "groupFile"), &arg_str(&args, "outFile"), arg_usize(&args, "count"), arg_usize(&args, "groupNo"), arg_usize(&args, "groupTotal"), args.get("opts").unwrap_or(&json!({})))),
        "buildDedupWorkerPrompt" => Value::String(build_dedup_worker_prompt(&dir, &arg_str(&args, "groupFile"), &arg_str(&args, "outFile"), arg_usize(&args, "count"), arg_usize(&args, "groupNo"), arg_usize(&args, "groupTotal"), args.get("opts").and_then(|v| v.get("lean")).and_then(Value::as_bool).unwrap_or(false))),
        "buildRegradeWorkerPrompt" => Value::String(build_regrade_worker(&dir, &arg_str(&args, "groupFile"), &arg_str(&args, "outFile"), arg_usize(&args, "count"), arg_usize(&args, "groupNo"), arg_usize(&args, "groupTotal"))),
        "buildVerifyBatchPrompt" => {
            let batch = args.get("batch").and_then(Value::as_array).cloned().unwrap_or_default();
            Value::String(build_verify_batch(&arg_str(&args, "corePrompt"), &dir, &batch, &arg_str(&args, "envInfo"), args.get("spec").filter(|v| !v.is_null()), arg_usize(&args, "batchNo"), arg_usize(&args, "totalBatches"), args.get("includeHistory").and_then(Value::as_bool).unwrap_or(true), args.get("remoteWeb").and_then(Value::as_bool).unwrap_or(false)))
        }
        "buildChainRetryPrompt" => Value::String(build_chain_retry(&arg_str(&args, "corePrompt"), &dir, args.get("target").unwrap_or(&json!({})), &arg_str(&args, "envInfo"), args.get("spec").filter(|v| !v.is_null()), &arg_str(&args, "artifactPath"))),
        "buildChainPrompt" => {
            let verified = args.get("verified").and_then(Value::as_array).cloned().unwrap_or_default();
            let pool: Vec<String> = args.get("pool").and_then(Value::as_array).map(|items| items.iter().filter_map(|v| v.as_str().map(str::to_string)).collect()).unwrap_or_default();
            let cross: Vec<String> = args.get("cross").and_then(Value::as_array).map(|items| items.iter().filter_map(|v| v.as_str().map(str::to_string)).collect()).unwrap_or_default();
            let results = arg_str(&args, "resultsDir");
            Value::String(build_chain_prompt(&arg_str(&args, "corePrompt"), &dir, &verified, &arg_str(&args, "envInfo"), args.get("spec").filter(|v| !v.is_null()), args.get("includeHistory").and_then(Value::as_bool).unwrap_or(true), &pool, &cross, if results.is_empty() { None } else { Some(results.as_str()) }))
        }
        "buildHarnessVerifyMasterPrompt" => {
            let vulns = args.get("vulns").and_then(Value::as_array).cloned().unwrap_or_default();
            let done: Vec<String> = args.get("doneTitles").and_then(Value::as_array).map(|items| items.iter().filter_map(|v| v.as_str().map(str::to_string)).collect()).unwrap_or_default();
            Value::String(build_harness_verify_master(&arg_str(&args, "corePrompt"), &dir, &vulns, &arg_str(&args, "envInfo"), &arg_str(&args, "resultsDir"), arg_usize(&args, "concurrency"), &done))
        }
        "buildHarnessVerifyBatchPrompt" => {
            let batch = args.get("batch").and_then(Value::as_array).cloned().unwrap_or_default();
            Value::String(build_harness_verify_batch(&arg_str(&args, "corePrompt"), &dir, &batch, &arg_str(&args, "envInfo"), arg_usize(&args, "batchNo"), arg_usize(&args, "totalBatches")))
        }
        "buildRemoteVerifyMasterPrompt" => {
            let vulns = args.get("vulns").and_then(Value::as_array).cloned().unwrap_or_default();
            let pool: Vec<String> = args.get("poolBrief").and_then(Value::as_array).map(|items| items.iter().filter_map(|v| v.as_str().map(str::to_string)).collect()).unwrap_or_default();
            let done: Vec<String> = args.get("doneTitles").and_then(Value::as_array).map(|items| items.iter().filter_map(|v| v.as_str().map(str::to_string)).collect()).unwrap_or_default();
            Value::String(build_remote_master(&arg_str(&args, "corePrompt"), &dir, &vulns, &pool, &arg_str(&args, "envInfo"), args.get("spec").filter(|v| !v.is_null()), args.get("includeHistory").and_then(Value::as_bool).unwrap_or(true), &arg_str(&args, "resultsDir"), arg_usize(&args, "concurrency"), &done))
        }
        "buildSpecialtyAgentPrompt" => Value::String(build_specialty_agent_prompt(&dir, &arg_str(&args, "agent"))),
        "buildAuditOrchestratorPrompt" => {
            let owned: Vec<String> = args.get("agents").and_then(Value::as_array).map(|items| items.iter().filter_map(|item| item.as_str().map(str::to_string)).collect()).unwrap_or_default();
            let refs: Vec<&str> = owned.iter().map(String::as_str).collect();
            Value::String(build_audit_orchestrator_prompt(&dir, &arg_str(&args, "language"), &refs))
        }
        "isAuditLanguage" => Value::Bool(AUDIT_LANGUAGES.contains(&arg_str(&args, "value").as_str())),
        "subagentsForLanguage" => Value::Array(subagents_for_language(&arg_str(&args, "language")).iter().map(|item| Value::String((*item).to_string())).collect()),
        "subagentMission" => Value::String(subagent_mission(&arg_str(&args, "agent")).to_string()),
        "auditLanguageLabels" => Value::Object(AUDIT_LANGUAGES.iter().map(|lang| ((*lang).to_string(), Value::String(audit_language_label(lang).to_string()))).collect()),
        "subagentsByLang" => Value::Object(AUDIT_LANGUAGES.iter().map(|lang| ((*lang).to_string(), Value::Array(subagents_for_language(lang).iter().map(|item| Value::String((*item).to_string())).collect()))).collect()),
        other => return Err(Error::from_reason(format!("未实现的 schema 调用: {other}"))),
    };
    let _ = schema_extra::VERIFY_HIGH;
    Ok(value)
}

#[napi]
pub fn judge_provenance_json(input: serde_json::Value) -> serde_json::Value {
    judge_provenance(&input)
}

#[napi]
pub fn versions_match_json(left: String, right: String) -> bool {
    versions_match(&left, &right)
}

#[napi]
pub fn normalize_version_token_json(raw: String) -> String {
    normalize_version_token(&raw)
}

#[napi]
pub fn append_schema_to_prompt_json(prompt: String, schema: String) -> String {
    append_schema_to_prompt(&prompt, &schema)
}

#[napi]
pub fn is_agent_bin_token_json(token: String) -> bool {
    is_agent_bin_token(&token)
}

#[napi]
pub fn build_agent_cli_args_json(template: String, prompt: String, schema: String, program: String, windows: bool) -> serde_json::Value {
    let cli = build_agent_cli_args(&template, &prompt, &schema, &program, windows);
    json!({
        "program": cli.program,
        "args": cli.args,
        "promptFile": cli.prompt_file.map(|path| path.display().to_string()),
        "fullPrompt": cli.full_prompt,
    })
}

#[napi]
pub fn pi_spawn_env_json(env: serde_json::Value) -> serde_json::Value {
    let map = env.as_object().cloned().unwrap_or_default();
    pi_process::pi_spawn_env(map)
}

#[napi]
pub fn resolve_pi_executable_json(configured: String) -> String {
    pi_process::resolve_pi_executable(&configured)
}


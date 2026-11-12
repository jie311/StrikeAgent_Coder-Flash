//! 靶机来源判定。Git / Docker / curl 的结果由 Node 传入，这里只做只读核对。

use crate::version_match::versions_match;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};

const COMPOSE_CANDIDATES: &[&str] = &[
    "docker-compose.code.yml",
    "docker-compose.code.yaml",
    "docker-compose.strikeagent.yml",
    "docker-compose.strikeagent.yaml",
    "docker-compose.yml",
    "docker-compose.yaml",
    "compose.yml",
    "compose.yaml",
];

fn text_opt(value: &Value, key: &str) -> Option<String> {
    match value.get(key) {
        Some(Value::String(text)) => Some(text.clone()),
        Some(Value::Null) | None => None,
        Some(other) => Some(other.to_string()),
    }
}

fn label_value(labels: &Value, key: &str) -> Option<String> {
    let (current, legacy) = match key {
        "provenance" => ("com.code.build-provenance", "com.strikeagent.build-provenance"),
        "sourceVersion" => ("com.code.source-version", "com.strikeagent.source-version"),
        "sourceCommit" => ("com.code.source-commit", "com.strikeagent.source-commit"),
        "sourceFingerprint" => ("com.code.source-fingerprint", "com.strikeagent.source-fingerprint"),
        _ => return None,
    };
    labels.get(current).or_else(|| labels.get(legacy)).and_then(Value::as_str).map(str::to_string)
}

fn compose_project_name(project_id: &str) -> String {
    project_id.to_lowercase().chars().filter(|ch| ch.is_ascii_alphanumeric() || *ch == '_' || *ch == '-').collect()
}

fn within(root: &Path, relative: &str) -> Option<PathBuf> {
    let candidate = root.join(relative);
    let root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let candidate = fs::canonicalize(&candidate).unwrap_or(candidate);
    if candidate == root || candidate.starts_with(&root) { Some(candidate) } else { None }
}

fn compose_path(code_dir: &Path, contract: &Value) -> Option<PathBuf> {
    let declared = contract.get("compose_file").and_then(Value::as_str).unwrap_or("").trim().to_string();
    if !declared.is_empty() {
        return within(code_dir, &declared).filter(|path| path.is_file());
    }
    COMPOSE_CANDIDATES.iter().map(|name| code_dir.join(name)).find(|path| path.is_file())
}

fn source_fingerprint(code_dir: &Path) -> Result<String, ()> {
    let excluded_dirs = [
        ".git", "node_modules", "vendor", "target", "build", "dist", ".gradle", "_remote_verify",
        "_harness_verify", "_mini_verify", "docker-target", "storage", "runtime", ".codegraph",
        "_ai_dedup", "_mcp", "_pipeline", "_regrade", "_code_verify", "_strikeagent", "JSON", "POC",
        "MD漏洞复现", "MD-Vulnerability",
    ];
    let excluded_files = [
        "TARGET_ENV.json", "docker-compose.yml", "docker-compose.yaml", "docker-compose.code.yml",
        "docker-compose.code.yaml", "docker-compose.strikeagent.yml", "docker-compose.strikeagent.yaml",
        "Dockerfile", "Dockerfile.strikeagent", "Dockerfile.strikeagent-api", "Dockerfile.strikeagent-ws",
        ".dockerignore", ".env", "Audit_Summary.md", "directly_exploitable_vulns.json",
        "final_output_ready.json", "_summary.txt", "_summary_text.txt", "_so_summary.txt",
    ];
    let mut files = Vec::new();
    fn walk(dir: &Path, root: &Path, excluded_dirs: &[&str], excluded_files: &[&str], files: &mut Vec<PathBuf>) {
        let Ok(entries) = fs::read_dir(dir) else { return };
        for entry in entries.flatten() {
            let path = entry.path();
            let rel = path.strip_prefix(root).unwrap_or(&path).to_string_lossy().replace('\\', "/");
            let name = entry.file_name().to_string_lossy().to_string();
            if path.is_dir() {
                if excluded_dirs.contains(&name.as_str()) || rel == "bootstrap/cache" || rel.ends_with("/bootstrap/cache") {
                    continue;
                }
                walk(&path, root, excluded_dirs, excluded_files, files);
            } else if path.is_file() {
                if excluded_files.contains(&name.as_str()) { continue; }
                if !rel.contains('/') && name.starts_with("全局漏洞总结报告") { continue; }
                files.push(path);
            }
        }
    }
    walk(code_dir, code_dir, &excluded_dirs, &excluded_files, &mut files);
    files.sort_by(|a, b| {
        let left: Vec<u16> = a.strip_prefix(code_dir).unwrap_or(a).to_string_lossy().replace('\\', "/").encode_utf16().collect();
        let right: Vec<u16> = b.strip_prefix(code_dir).unwrap_or(b).to_string_lossy().replace('\\', "/").encode_utf16().collect();
        left.cmp(&right)
    });
    let mut hasher = Sha256::new();
    for file in files {
        let rel = file.strip_prefix(code_dir).unwrap_or(&file).to_string_lossy().replace('\\', "/");
        hasher.update(rel.as_bytes());
        hasher.update([0]);
        hasher.update(fs::read(&file).map_err(|_| ())?);
        hasher.update([0]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

pub fn judge_provenance(input: &Value) -> Value {
    let project_id = input.get("projectId").and_then(Value::as_str).unwrap_or("");
    let source_version = input.get("sourceVersion").and_then(Value::as_str).unwrap_or("");
    let git_ref = input.get("gitRef").and_then(Value::as_str).unwrap_or("");
    let code_dir = PathBuf::from(input.get("codeDir").and_then(Value::as_str).unwrap_or(""));
    let require_live = input.get("requireLiveTarget").and_then(Value::as_bool).unwrap_or(true);
    let contract = crate::project_shape::read_target_env(&code_dir);
    let mut errors = Vec::new();
    let mut evidence = json!({
        "dbVersion": source_version,
        "gitRef": git_ref,
        "workspaceHead": Value::Null,
        "workspaceTags": [],
        "trackedChanges": [],
        "sourceFingerprint": Value::Null,
        "contract": contract.clone().unwrap_or(Value::Null),
        "composeFile": Value::Null,
        "runningContainers": [],
        "matchingImageId": Value::Null,
        "runtimeProofObserved": Value::Null,
    });
    let Some(contract) = contract else {
        errors.push("缺少或无法解析 TARGET_ENV.json".to_string());
        return json!({"ok": false, "errors": errors, "evidence": evidence});
    };
    let mode = contract.get("mode").and_then(Value::as_str).unwrap_or("").to_lowercase();
    if mode != "external" && mode != "harness" && mode != "mini" {
        errors.push("TARGET_ENV.mode 必须为 external、harness 或 mini".into());
    }
    if contract.get("build_provenance").and_then(Value::as_str) != Some("local-source") {
        errors.push("build_provenance 必须为 local-source".into());
    }
    let db_version = if !source_version.trim().is_empty() { source_version.trim() } else { git_ref.trim() };
    let contract_version = contract.get("source_version").and_then(Value::as_str).unwrap_or("").trim().to_string();
    let runtime_version = contract.get("runtime_version").and_then(Value::as_str).filter(|text| !text.trim().is_empty()).map(|text| text.trim().to_string()).unwrap_or_else(|| contract.get("version").and_then(Value::as_str).unwrap_or("").trim().to_string());
    if db_version.is_empty() { errors.push("projects.source_version/git_ref 缺失".into()); }
    if contract_version.is_empty() { errors.push("TARGET_ENV.source_version 缺失".into()); }
    if runtime_version.is_empty() { errors.push("TARGET_ENV.runtime_version/version 缺失".into()); }
    if !db_version.is_empty() && !contract_version.is_empty() && !versions_match(db_version, &contract_version) {
        errors.push(format!("DB 审计版本 {db_version} 与 TARGET_ENV.source_version {contract_version} 不一致"));
    }
    if !contract_version.is_empty() && !runtime_version.is_empty() && !versions_match(&contract_version, &runtime_version) {
        errors.push(format!("源码版本 {contract_version} 与运行版本 {runtime_version} 不一致"));
    }
    let head = text_opt(input, "gitHead");
    let mut head_owned = None;
    if let Some(head) = head {
        let head_l = head.to_lowercase();
        evidence["workspaceHead"] = json!(head_l);
        let tags = text_opt(input, "gitTags").unwrap_or_default();
        let tag_list: Vec<String> = tags.split(['\n', '\r']).map(str::trim).filter(|tag| !tag.is_empty()).map(str::to_string).collect();
        evidence["workspaceTags"] = json!(tag_list);
        match text_opt(input, "gitStatus") {
            None => errors.push("无法读取 Git 工作区状态".into()),
            Some(status) if !status.is_empty() => {
                let changes: Vec<&str> = status.split(['\n', '\r']).filter(|line| !line.is_empty()).collect();
                evidence["trackedChanges"] = json!(changes);
                errors.push("工作区存在已跟踪源码修改，拒绝将修改后源码冒充审计版本".into());
            }
            Some(_) => {}
        }
        let expected = if !git_ref.trim().is_empty() { git_ref.trim() } else { source_version.trim() };
        let ref_ok = versions_match(expected, &head) || tag_list.iter().any(|tag| versions_match(expected, tag));
        if expected.is_empty() || !ref_ok {
            errors.push(format!("DB 审计版本/引用 {} 无法解析到工作区 HEAD {head}", if expected.is_empty() { "(空)" } else { expected }));
        }
        let declared = contract.get("source_commit").and_then(Value::as_str).unwrap_or("").trim().to_string();
        if declared.is_empty() || declared.to_lowercase() != head_l {
            errors.push("TARGET_ENV.source_commit 与工作区 HEAD 不一致".into());
        }
        head_owned = Some(head_l);
    } else {
        match source_fingerprint(&code_dir) {
            Ok(fingerprint) => {
                evidence["sourceFingerprint"] = json!(fingerprint);
                let declared = contract.get("source_fingerprint").and_then(Value::as_str).unwrap_or("").trim().to_lowercase();
                if declared.is_empty() || declared != fingerprint.to_lowercase() {
                    errors.push("TARGET_ENV.source_fingerprint 与当前非 Git 源码不一致".into());
                }
            }
            Err(_) => errors.push("非 Git 源码指纹计算失败".into()),
        }
    }
    let proof = contract.get("runtime_version_proof").cloned().filter(|value| value.is_object());
    if proof.is_none() { errors.push("缺少 runtime_version_proof".into()); }
    if mode == "external" {
        let expected_project = compose_project_name(project_id);
        if contract.get("compose_project").and_then(Value::as_str).unwrap_or("") != expected_project {
            errors.push(format!("compose_project 必须为 {expected_project}"));
        }
        match compose_path(&code_dir, &contract) {
            None => errors.push("缺少有效的本地 Compose 文件".into()),
            Some(path) => {
                evidence["composeFile"] = json!(path.display().to_string());
                match fs::read_to_string(&path) {
                    Ok(text) => {
                        if !regex::Regex::new(r"(?m)(?:^|\n)\s*build\s*:").unwrap().is_match(&text) {
                            errors.push("Compose 未声明本地 build:".into());
                        }
                    }
                    Err(_) => errors.push("Compose 文件无法读取".into()),
                }
            }
        }
        if require_live {
            let ids: Vec<String> = text_opt(input, "dockerPs").unwrap_or_default().split_whitespace().map(str::to_string).filter(|id| !id.is_empty()).collect();
            if ids.is_empty() { errors.push("未找到该 Compose 项目的运行中容器".into()); }
            let inspects = input.get("inspects").and_then(Value::as_array).cloned().unwrap_or_default();
            let mut names = Vec::new();
            for item in inspects {
                let raw = item.get("containerJson").and_then(Value::as_str).unwrap_or("");
                let Ok(container) = serde_json::from_str::<Value>(raw) else { continue };
                let id = item.get("id").and_then(Value::as_str).unwrap_or("");
                let name = container.get("Name").and_then(Value::as_str).unwrap_or("").trim_start_matches('/').to_string();
                let name = if name.is_empty() { id.to_string() } else { name };
                names.push(name);
                let image_id = container.get("Image").and_then(Value::as_str).unwrap_or("");
                let labels = item.get("labelsJson").and_then(Value::as_str).and_then(|text| serde_json::from_str::<Value>(text).ok());
                let Some(labels) = labels else { continue };
                let commit_ok = if let Some(head) = &head_owned {
                    label_value(&labels, "sourceCommit").map(|value| value.to_lowercase()) == Some(head.clone())
                } else {
                    label_value(&labels, "sourceFingerprint").map(|value| value.to_lowercase()) == evidence.get("sourceFingerprint").and_then(Value::as_str).map(|value| value.to_lowercase())
                };
                if label_value(&labels, "provenance").as_deref() == Some("local-source")
                    && versions_match(&label_value(&labels, "sourceVersion").unwrap_or_default(), &contract_version)
                    && commit_ok
                {
                    evidence["matchingImageId"] = json!(image_id);
                }
            }
            evidence["runningContainers"] = json!(names);
            if evidence.get("matchingImageId").and_then(Value::as_str).unwrap_or("").is_empty() {
                errors.push("运行应用镜像缺少与工作区一致的 Code 来源标签".into());
            }
        }
    }
    if let Some(proof) = proof {
        if require_live {
            let kind = proof.get("type").and_then(Value::as_str).unwrap_or("");
            let observed = if kind == "file" {
                proof.get("target").and_then(Value::as_str).and_then(|target| within(&code_dir, target)).and_then(|path| fs::read_to_string(path).ok())
            } else if kind == "http" {
                let bodies = input.get("httpBodies").and_then(Value::as_array).cloned().unwrap_or_default();
                let contains = proof.get("contains").and_then(Value::as_str).unwrap_or("");
                let mut first = None;
                let mut hit = None;
                for body in bodies {
                    let text = body.as_str().map(str::to_string);
                    if first.is_none() { first = text.clone(); }
                    if text.as_ref().is_some_and(|text| text.contains(contains)) { hit = text; break; }
                }
                hit.or(first)
            } else if kind == "container-log" {
                text_opt(input, "containerLog")
            } else { None };
            evidence["runtimeProofObserved"] = observed.clone().map(Value::String).unwrap_or(Value::Null);
            let contains = proof.get("contains").and_then(Value::as_str).unwrap_or("");
            if observed.as_ref().is_none_or(|text| !text.contains(contains)) {
                errors.push("运行时版本证明不可读取或未包含预期内容".into());
            }
        }
        let contains = proof.get("contains").and_then(Value::as_str).unwrap_or("");
        let commit = contract.get("source_commit").and_then(Value::as_str).unwrap_or("");
        if !contains.is_empty() && !runtime_version.is_empty() && !contains.contains(&runtime_version) && !contains.contains(commit) {
            errors.push("runtime_version_proof.contains 未绑定运行版本或源码提交".into());
        }
    }
    json!({"ok": errors.is_empty(), "errors": errors, "evidence": evidence})
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    const COMMIT: &str = "1234567890abcdef1234567890abcdef12345678";

    fn fixture(extra: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("prov-{}-{}", std::process::id(), SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("docker-compose.code.yml"), "services:\n  app:\n    build: .\n").unwrap();
        fs::write(dir.join("VERSION_PROOF.txt"), format!("version=1.2.3 commit={COMMIT}")).unwrap();
        let contract = format!(r#"{{"mode":"external","url":"http://127.0.0.1:18001","compose_project":"p_test","compose_file":"docker-compose.code.yml","version":"1.2.3","source_version":"1.2.3","source_commit":"{COMMIT}","build_provenance":"local-source","runtime_version":"1.2.3","runtime_version_proof":{{"type":"file","target":"VERSION_PROOF.txt","contains":"version=1.2.3"}}{extra}}}"#);
        fs::write(dir.join("TARGET_ENV.json"), contract).unwrap();
        dir
    }

    fn input(dir: &Path, source: &str, dirty: bool, labels: &str, live: bool) -> Value {
        json!({
            "projectId": "p_test",
            "sourceVersion": source,
            "gitRef": "",
            "codeDir": dir.display().to_string(),
            "requireLiveTarget": live,
            "gitHead": COMMIT,
            "gitTags": "v1.2.3",
            "gitStatus": if dirty { " M src/app.ts" } else { "" },
            "dockerPs": "container-id",
            "inspects": [{
                "id": "container-id",
                "containerJson": "{\"Name\":\"/p_test-app-1\",\"Image\":\"sha256:image\"}",
                "labelsJson": labels,
            }],
        })
    }

    #[test]
    fn accepts_clean_workspace_labeled_image_and_file_proof() {
        let dir = fixture("");
        let labels = r#"{"com.code.build-provenance":"local-source","com.code.source-version":"1.2.3","com.code.source-commit":"1234567890abcdef1234567890abcdef12345678"}"#;
        let result = judge_provenance(&input(&dir, "v1.2.3", false, labels, true));
        assert_eq!(result["ok"], true, "{result}");
        assert_eq!(result["evidence"]["matchingImageId"], "sha256:image");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn rejects_dirty_tree_version_mismatch_and_stopped_target() {
        let dir = fixture("");
        let labels = r#"{"com.code.build-provenance":"local-source","com.code.source-version":"1.2.3","com.code.source-commit":"1234567890abcdef1234567890abcdef12345678"}"#;
        let dirty = judge_provenance(&input(&dir, "1.2.3", true, labels, true));
        assert_eq!(dirty["ok"], false);
        assert!(dirty["errors"].to_string().contains("已跟踪源码修改"));
        let stopped = judge_provenance(&json!({
            "projectId": "p_test", "sourceVersion": "1.2.3", "gitRef": "",
            "codeDir": dir.display().to_string(), "requireLiveTarget": false,
            "gitHead": COMMIT, "gitTags": "v1.2.3", "gitStatus": "",
        }));
        assert_eq!(stopped["ok"], true, "{stopped}");
        let _ = fs::remove_dir_all(dir);
    }
}

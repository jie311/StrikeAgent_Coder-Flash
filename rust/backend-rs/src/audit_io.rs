//! 磁盘审计产物读取，对齐 `auditArtifacts.ts` 被 runner 调用的导出。

use crate::text_encoding::{parse_json_artifact, read_json_artifact_text};
use crate::util::normalize_taint_chain;
use regex::Regex;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

static NORM_TITLE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[\s\p{P}\p{S}]+").unwrap());
static CHAIN_WORD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)利用链|组合利用|攻击链|漏洞链|组合漏洞|exploit\s*chain|kill\s*chain").unwrap());
static FILE_LOC: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(.*?):(\d+)(?:\s*-\s*\d+)?$").unwrap());

const FINDING_KEYS: &[&str] = &["vulnerabilities", "findings", "vulns", "results", "issues", "items"];
const KNOWN_FIELDS: &[&str] = &[
    "id", "category", "name", "title", "vulnerability", "severity", "ref_ids", "endpoint", "payload",
    "root_cause", "exploitation", "file", "file_path", "location", "line", "description", "remediation",
    "recommendation", "fix", "snippet", "impact",
];
const RESERVED: &[&str] = &[
    "master_coverage_ledger.json",
    "cross_language_chain_candidates.json",
    "cross-language-fusion-auditor.json",
    "master_supplement.json",
    "project_profile.json",
];
const GENERIC: &[&str] = &[
    "security", "auditor", "audit", "expert", "guard", "protection", "specialist", "findings", "finding",
    "results", "result", "report", "output", "json",
];

fn norm_title(value: &str) -> String {
    NORM_TITLE.replace_all(&value.to_lowercase(), "").into_owned()
}

fn norm_severity(raw: &str) -> String {
    let value = raw.trim().to_lowercase();
    match value.as_str() {
        "critical" => "critical",
        "high" => "high",
        "medium" | "moderate" => "medium",
        "low" => "low",
        "info" | "informational" => "info",
        _ if value.contains("crit") => "critical",
        _ if value.contains("high") => "high",
        _ if value.contains("med") => "medium",
        _ => "info",
    }
    .into()
}

fn split_file_loc(raw: &str) -> (String, i64) {
    let text = raw.trim();
    if text.is_empty() {
        return (String::new(), 0);
    }
    if let Some(caps) = FILE_LOC.captures(text) {
        let line = caps.get(2).and_then(|item| item.as_str().parse().ok()).unwrap_or(0);
        return (caps.get(1).map(|item| item.as_str().to_string()).unwrap_or_default(), line);
    }
    (text.to_string(), 0)
}

fn read_raw(file: &Path) -> String {
    read_json_artifact_text(file).unwrap_or_default()
}

fn tolerant_parse(text: &str) -> Option<Value> {
    if text.is_empty() {
        return None;
    }
    if let Ok(value) = parse_json_artifact(text) {
        return Some(value);
    }
    let cleaned = text
        .trim_start_matches('\u{feff}')
        .replace('\u{201c}', "\"")
        .replace('\u{201d}', "\"")
        .replace('\u{2018}', "'")
        .replace('\u{2019}', "'");
    let cleaned = Regex::new(r",\s*([}\]])").unwrap().replace_all(&cleaned, "$1");
    parse_json_artifact(&cleaned).ok()
}

fn field_val(seg: &str, keys: &[&str]) -> String {
    let others = KNOWN_FIELDS.join("|");
    for key in keys {
        let patterns = [
            format!(r#""{key}"\s*:\s*"([\s\S]*?)"\s*,\s*"(?:{others})"\s*:"#),
            format!(r#""{key}"\s*:\s*"([\s\S]*?)"\s*[}}\]]"#),
            format!(r#""{key}"\s*:\s*"([^"]*)""#),
        ];
        for pattern in patterns {
            if let Ok(re) = Regex::new(&pattern) {
                if let Some(caps) = re.captures(seg) {
                    return caps
                        .get(1)
                        .map(|item| item.as_str().replace("\\\"", "\"").replace("\\n", "\n").trim().to_string())
                        .unwrap_or_default();
                }
            }
        }
    }
    String::new()
}

fn salvage_vuln_array(text: &str) -> Vec<Value> {
    if text.is_empty() {
        return Vec::new();
    }
    let re = Regex::new(r#""(?:name|title|vulnerability)"\s*:"#).unwrap();
    let idxs: Vec<usize> = re.find_iter(text).map(|item| item.start()).collect();
    let mut out = Vec::new();
    for (index, start) in idxs.iter().enumerate() {
        let end = idxs.get(index + 1).copied().unwrap_or(text.len());
        let seg = &text[*start..end];
        let title = field_val(seg, &["name", "title", "vulnerability"]);
        if title.is_empty() {
            continue;
        }
        out.push(json!({
            "title": title,
            "severity": field_val(seg, &["severity"]),
            "category": field_val(seg, &["category"]),
            "file": field_val(seg, &["file", "file_path", "location"]),
            "endpoint": field_val(seg, &["endpoint"]),
            "payload": field_val(seg, &["payload"]),
            "root_cause": field_val(seg, &["root_cause"]),
            "description": field_val(seg, &["description"]),
            "recommendation": field_val(seg, &["remediation", "recommendation", "fix"]),
            "snippet": field_val(seg, &["snippet"]),
        }));
    }
    out
}

fn extract_array(value: &Value) -> Vec<Value> {
    if let Value::Array(items) = value {
        return items.clone();
    }
    if let Value::Object(obj) = value {
        for key in FINDING_KEYS {
            if let Some(Value::Array(items)) = obj.get(*key) {
                return items.clone();
            }
        }
    }
    Vec::new()
}

fn parse_vuln_file(file: &Path) -> Vec<Value> {
    let text = read_raw(file);
    if text.is_empty() {
        return Vec::new();
    }
    if let Some(parsed) = tolerant_parse(&text) {
        let items = extract_array(&parsed);
        if !items.is_empty() {
            return items;
        }
    }
    salvage_vuln_array(&text)
}

fn json_str(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Number(number) => number.to_string(),
        Value::Bool(flag) => flag.to_string(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

fn normalize_item(item: &Value) -> Option<Value> {
    let obj = item.as_object()?;
    let title = json_str(obj.get("title").unwrap_or(&Value::Null));
    let title = if title.trim().is_empty() { json_str(obj.get("name").unwrap_or(&Value::Null)) } else { title };
    let title = if title.trim().is_empty() { json_str(obj.get("vulnerability").unwrap_or(&Value::Null)) } else { title };
    let title = title.trim().to_string();
    if title.is_empty() {
        return None;
    }
    let mut file = String::new();
    let mut line = 0_i64;
    let mut snippet = ["snippet", "code_snippet", "code", "payload"].iter().find_map(|key| obj.get(*key).map(json_str)).unwrap_or_default();
    if let Some(Value::Array(files)) = obj.get("affected_files") {
        if let Some(first) = files.first().and_then(Value::as_object) {
            file = json_str(first.get("file").or(first.get("path")).unwrap_or(&Value::Null));
            line = first.get("line").and_then(Value::as_i64).unwrap_or(0);
            if snippet.is_empty() {
                snippet = json_str(first.get("code").unwrap_or(&Value::Null));
            }
        }
    } else if obj.get("file").is_some() || obj.get("file_path").is_some() || obj.get("location").is_some() {
        let loc = split_file_loc(&json_str(obj.get("file").or(obj.get("file_path")).or(obj.get("location")).unwrap_or(&Value::Null)));
        file = loc.0;
        line = obj.get("line").and_then(Value::as_i64).unwrap_or(loc.1);
    }
    let mut parts = Vec::new();
    if let Some(text) = obj.get("description").map(json_str).filter(|text| !text.is_empty()) { parts.push(text); }
    if let Some(text) = obj.get("root_cause").map(json_str).filter(|text| !text.is_empty()) { parts.push(format!("成因：{text}")); }
    if let Some(text) = obj.get("endpoint").map(json_str).filter(|text| !text.is_empty()) { parts.push(format!("入口：{text}")); }
    if let Some(text) = obj.get("exploitation").map(json_str).filter(|text| !text.is_empty()) { parts.push(format!("利用：{text}")); }
    if let Some(text) = obj.get("payload").map(json_str).filter(|text| !text.is_empty()) { parts.push(format!("Payload：{text}")); }
    let description = if parts.is_empty() { title.clone() } else { parts.join("\n") };
    let taint_raw = obj.get("taint_chain").or(obj.get("taintChain")).or(obj.get("taint_flow")).or(obj.get("source_sink")).or(obj.get("dataflow")).cloned().unwrap_or(Value::String(String::new()));
    let taint = normalize_taint_chain(&taint_raw).trim().to_string();
    Some(json!({
        "title": title,
        "severity": norm_severity(&json_str(obj.get("severity").unwrap_or(&Value::Null))),
        "category": json_str(obj.get("category").unwrap_or(&Value::Null)).trim(),
        "file": file,
        "line": line,
        "description": description,
        "recommendation": json_str(obj.get("remediation").or(obj.get("recommendation")).or(obj.get("fix")).unwrap_or(&Value::Null)).trim(),
        "snippet": snippet,
        "taint_chain": taint,
    }))
}

pub fn inspect_subagent_artifact(file: &str, repair: bool) -> Value {
    let path = Path::new(file);
    if !path.exists() {
        return json!({"valid": false, "repaired": false, "findingCount": 0, "reason": "missing"});
    }
    let raw = read_raw(path);
    if raw.is_empty() {
        return json!({"valid": false, "repaired": false, "findingCount": 0, "reason": "empty"});
    }
    let strict = serde_json::from_str::<Value>(raw.trim_start_matches('\u{feff}')).ok();
    let parsed = strict.clone().or_else(|| tolerant_parse(&raw));
    let has_array = parsed.as_ref().is_some_and(|value| value.is_array() || value.as_object().is_some_and(|obj| FINDING_KEYS.iter().any(|key| obj.get(*key).is_some_and(Value::is_array))));
    if has_array {
        let findings = extract_array(parsed.as_ref().unwrap_or(&Value::Null));
        let mut repaired = false;
        if strict.is_none() && repair {
            let _ = fs::write(path, serde_json::to_string_pretty(parsed.as_ref().unwrap_or(&Value::Null)).unwrap_or_default());
            repaired = true;
        }
        return json!({"valid": true, "repaired": repaired, "findingCount": findings.len(), "reason": "ok"});
    }
    if parsed.as_ref().and_then(|value| value.get("total_findings")).and_then(Value::as_i64) == Some(0)
        || parsed.as_ref().and_then(|value| value.get("total_vulnerabilities_found")).and_then(Value::as_i64) == Some(0)
    {
        let mut repaired = false;
        if repair {
            let mut obj = parsed.clone().unwrap_or(json!({}));
            if let Some(map) = obj.as_object_mut() {
                map.insert("findings".into(), Value::Array(vec![]));
            }
            let _ = fs::write(path, serde_json::to_string_pretty(&obj).unwrap_or_default());
            repaired = true;
        }
        return json!({"valid": true, "repaired": repaired, "findingCount": 0, "reason": "ok"});
    }
    let salvaged = salvage_vuln_array(&raw);
    if !salvaged.is_empty() {
        let mut repaired = false;
        if repair {
            let _ = fs::write(path, serde_json::to_string_pretty(&json!({"findings": salvaged, "meta": {"recovered_from_malformed_json": true}})).unwrap_or_default());
            repaired = true;
        }
        return json!({"valid": true, "repaired": repaired, "findingCount": salvaged.len(), "reason": "ok"});
    }
    json!({"valid": false, "repaired": false, "findingCount": 0, "reason": if parsed.is_none() { "malformed" } else { "nonstandard" }})
}

fn agent_tokens(name: &str) -> Vec<String> {
    Regex::new(r"[^a-z0-9]+").unwrap().split(&name.to_lowercase().trim_end_matches(".json")).filter(|token| !token.is_empty() && !GENERIC.contains(token)).map(str::to_string).collect()
}

fn alias_score(candidate: &str, expected: &str) -> f64 {
    let left: HashSet<_> = agent_tokens(candidate).into_iter().collect();
    let right: HashSet<_> = agent_tokens(expected).into_iter().collect();
    if left.is_empty() || right.is_empty() {
        return 0.0;
    }
    if let Some(language) = agent_tokens(expected).first() {
        if !left.contains(language) {
            return 0.0;
        }
    }
    let common = right.iter().filter(|token| left.contains(*token)).count() as f64;
    common / (left.len().max(right.len()) as f64)
}

fn artifact_hints(file: &Path) -> Vec<String> {
    let Some(parsed) = tolerant_parse(&read_raw(file)).filter(|value| value.is_object()) else { return Vec::new() };
    ["agent", "auditor", "tool", "type", "agent_type"].iter().filter_map(|key| parsed.get(*key).and_then(Value::as_str).map(str::trim).filter(|text| !text.is_empty()).map(str::to_string)).collect()
}

pub fn reconcile_subagent_artifacts(code_dir: &str, expected: &[String], repair: bool) -> Value {
    let json_dir = Path::new(code_dir).join("JSON");
    let mut relinked = Vec::new();
    let mut normalized = Vec::new();
    let files = match fs::read_dir(&json_dir) {
        Ok(entries) => entries.flatten().filter_map(|entry| {
            let name = entry.file_name().to_string_lossy().to_string();
            name.to_lowercase().ends_with(".json").then_some(name)
        }).collect::<Vec<_>>(),
        Err(_) => {
            let _ = fs::create_dir_all(&json_dir);
            return json!({"relinked": [], "normalized": []});
        }
    };
    let expected_names: HashSet<_> = expected.iter().map(|agent| format!("{agent}.json").to_lowercase()).collect();
    for agent in expected {
        let canonical = json_dir.join(format!("{agent}.json"));
        if inspect_subagent_artifact(&canonical.to_string_lossy(), repair)["repaired"] == true {
            normalized.push(format!("{agent}.json"));
        }
    }
    let mut candidates: Vec<_> = files.into_iter().filter(|name| {
        let lower = name.to_lowercase();
        !expected_names.contains(&lower) && !lower.ends_with(".enum.json") && !RESERVED.contains(&lower.as_str())
    }).collect();
    for agent in expected {
        let canonical = json_dir.join(format!("{agent}.json"));
        if inspect_subagent_artifact(&canonical.to_string_lossy(), repair)["valid"] == true {
            continue;
        }
        let mut ranked: Vec<(String, f64)> = candidates.iter().map(|name| {
            let hint_score = artifact_hints(&json_dir.join(name)).iter().map(|hint| alias_score(hint, agent)).fold(0.0, f64::max);
            (name.clone(), alias_score(name, agent).max(hint_score))
        }).filter(|(_, score)| *score >= 0.6).collect();
        ranked.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
        if ranked.is_empty() || ranked.get(1).is_some_and(|next| next.1 == ranked[0].1) {
            continue;
        }
        let source_name = ranked[0].0.clone();
        let source = json_dir.join(&source_name);
        if inspect_subagent_artifact(&source.to_string_lossy(), repair)["valid"] != true {
            continue;
        }
        if !repair {
            relinked.push(json!({"from": source_name, "to": format!("{agent}.json")}));
            candidates.retain(|name| name != &source_name);
            continue;
        }
        if canonical.exists() {
            let _ = fs::rename(&canonical, format!("{}.invalid-{}", canonical.display(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or(0)));
        }
        if fs::rename(&source, &canonical).is_ok() {
            relinked.push(json!({"from": source_name, "to": format!("{agent}.json")}));
            candidates.retain(|name| name != &ranked[0].0);
        }
    }
    json!({"relinked": relinked, "normalized": normalized})
}

pub fn read_directly_exploitable(code_dir: &str) -> Vec<Value> {
    parse_vuln_file(&PathBuf::from(code_dir).join("directly_exploitable_vulns.json")).iter().filter_map(normalize_item).collect()
}

pub fn has_subagent_artifacts(code_dir: &str) -> bool {
    let dir = Path::new(code_dir).join("JSON");
    fs::read_dir(dir).ok().is_some_and(|entries| entries.flatten().any(|entry| {
        let name = entry.file_name().to_string_lossy().to_lowercase();
        name.ends_with(".json") && !name.ends_with(".enum.json") && name != "master_coverage_ledger.json"
    }))
}

pub fn read_subagent_findings(code_dir: &str) -> Vec<Value> {
    let dir = Path::new(code_dir).join("JSON");
    let Ok(entries) = fs::read_dir(dir) else { return Vec::new() };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_lowercase();
        if !name.ends_with(".json") || name.ends_with(".enum.json") || name == "master_coverage_ledger.json" || name == "cross_language_chain_candidates.json" {
            continue;
        }
        for item in parse_vuln_file(&entry.path()) {
            if let Some(vuln) = normalize_item(&item) {
                out.push(vuln);
            }
        }
    }
    out
}

fn is_combination(vuln: &Value) -> bool {
    let title = vuln.get("title").and_then(Value::as_str).unwrap_or("");
    let arrows = ["→", "➜", "⇒", "->", "=>"].iter().map(|token| title.matches(token).count()).sum::<usize>();
    arrows >= 2 || CHAIN_WORD.is_match(title)
}

pub fn drop_combination_chains_json(vulns: Vec<Value>) -> Vec<Value> {
    vulns.into_iter().filter(|vuln| !is_combination(vuln)).collect()
}

pub fn conservative_dedup_json(vulns: Vec<Value>) -> Vec<Value> {
    let mut seen: HashMap<String, usize> = HashMap::new();
    let mut out: Vec<Value> = Vec::new();
    for vuln in vulns {
        let title = norm_title(vuln.get("title").and_then(Value::as_str).unwrap_or(""));
        if title.is_empty() {
            out.push(vuln);
            continue;
        }
        let key = format!("{title}|{}|{}", vuln.get("file").and_then(Value::as_str).unwrap_or("").to_lowercase(), vuln.get("line").and_then(Value::as_i64).unwrap_or(0));
        if let Some(index) = seen.get(&key).copied() {
            let current = out[index].get("description").and_then(Value::as_str).unwrap_or("").len();
            let next = vuln.get("description").and_then(Value::as_str).unwrap_or("").len();
            if next > current {
                out[index] = vuln;
            }
        } else {
            seen.insert(key, out.len());
            out.push(vuln);
        }
    }
    out
}

fn file_base(path: &str) -> String {
    Path::new(path).file_name().and_then(|name| name.to_str()).unwrap_or(path).to_lowercase()
}

fn better(candidate: &Value, current: &Value) -> bool {
    let rank = |value: &Value| match value.get("severity").and_then(Value::as_str).unwrap_or("") {
        "critical" => 0, "high" => 1, "medium" => 2, "low" => 3, "info" => 4, _ => 9,
    };
    let left = rank(candidate);
    let right = rank(current);
    if left != right { return left < right; }
    candidate.get("description").and_then(Value::as_str).unwrap_or("").len() > current.get("description").and_then(Value::as_str).unwrap_or("").len()
}

fn reduce_by_key(items: Vec<Value>, key_fn: impl Fn(&Value) -> String) -> Vec<Value> {
    let mut map = HashMap::new();
    let mut order = Vec::new();
    let mut no_key = Vec::new();
    for item in items {
        let key = key_fn(&item);
        if key.is_empty() { no_key.push(item); continue; }
        if let Some(prev) = map.get(&key) {
            if better(&item, prev) { map.insert(key, item); }
        } else {
            order.push(key.clone());
            map.insert(key, item);
        }
    }
    order.into_iter().filter_map(|key| map.remove(&key)).chain(no_key).collect()
}

pub fn dedup_vulns_json(vulns: Vec<Value>) -> Vec<Value> {
    let first = reduce_by_key(vulns, |vuln| {
        let title = norm_title(vuln.get("title").and_then(Value::as_str).unwrap_or(""));
        if title.is_empty() { String::new() } else { format!("{title}|{}", file_base(vuln.get("file").and_then(Value::as_str).unwrap_or(""))) }
    });
    reduce_by_key(first, |vuln| {
        let file = vuln.get("file").and_then(Value::as_str).unwrap_or("");
        let line = vuln.get("line").and_then(Value::as_i64).unwrap_or(0);
        if !file.is_empty() && line > 0 {
            format!("{}:{line}|{}", file_base(file), vuln.get("category").and_then(Value::as_str).unwrap_or("").to_lowercase())
        } else { String::new() }
    })
}

pub fn collect_audit_findings(code_dir: &str, structured: &[Value]) -> Vec<Value> {
    let mut items = read_directly_exploitable(code_dir);
    items.extend(structured.iter().filter_map(normalize_item));
    let verified = drop_combination_chains_json(dedup_vulns_json(items));
    if !verified.is_empty() { return verified; }
    drop_combination_chains_json(dedup_vulns_json(read_subagent_findings(code_dir)))
}

pub fn collect_from_disk(code_dir: &str) -> Vec<Value> {
    let exploitable = read_directly_exploitable(code_dir);
    if !exploitable.is_empty() { return drop_combination_chains_json(dedup_vulns_json(exploitable)); }
    drop_combination_chains_json(dedup_vulns_json(read_subagent_findings(code_dir)))
}

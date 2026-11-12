//! 与 `backend/src/chainArtifacts.ts` 对齐。

use crate::verification_status::{normalize_exploit_status, ExploitStatus};
use regex::Regex;
use serde_json::{Map, Value};

pub fn normalize_chain_artifact(raw: &Value) -> Option<Value> {
    let Value::Object(original) = raw else {
        return None;
    };
    let mut obj = original.clone();
    if let Some(Value::Object(nested)) = obj.get("chain").cloned() {
        for (key, value) in nested {
            obj.insert(key, value);
        }
        obj.remove("chain");
    }
    let string_chain = obj.get("chain").and_then(Value::as_str).map(str::to_string);
    let name = obj
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .or_else(|| obj.get("chain_name").and_then(Value::as_str).map(str::trim))
        .map(str::to_string)
        .or(string_chain.clone())
        .or_else(|| {
            obj.get("title")
                .and_then(Value::as_str)
                .map(|text| text.trim().to_string())
        })
        .unwrap_or_default();
    if name.trim().is_empty() {
        return None;
    }
    let has_vuln_id = obj
        .get("vulnerability_id")
        .is_some_and(|value| !value.is_null())
        || obj.get("vuln_id").is_some_and(|value| !value.is_null());
    let has_vuln_title = obj
        .get("vulnerability")
        .and_then(Value::as_str)
        .is_some_and(|text| !text.trim().is_empty());
    let looks_like_exploit = (has_vuln_id || has_vuln_title)
        && obj.get("steps").is_none()
        && obj.get("chain_steps").is_none()
        && obj.get("impact").is_none()
        && obj.get("chain_name").is_none();
    if looks_like_exploit {
        return None;
    }
    let steps = obj
        .get("steps")
        .cloned()
        .or_else(|| obj.get("chain_steps").cloned());
    obj.insert("name".into(), Value::String(name));
    if obj.get("chain_id").is_none() || obj.get("chain_id").is_some_and(Value::is_null) {
        if let Some(raw_id) = obj
            .get("chainId")
            .cloned()
            .or_else(|| obj.get("candidate_id").cloned())
        {
            let text = match raw_id {
                Value::String(text) => text,
                other => other.to_string(),
            };
            if !text.trim().is_empty() {
                obj.insert("chain_id".into(), Value::String(text.trim().to_string()));
            }
        }
    }
    obj.remove("chain_name");
    if let Some(steps) = steps {
        obj.insert("steps".into(), steps);
        obj.remove("chain_steps");
    }
    if obj
        .get("impact")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .is_empty()
    {
        if let Some(summary) = obj.get("summary").cloned() {
            let summary = coerce_text(&summary);
            if !summary.trim().is_empty() {
                obj.insert(
                    "impact".into(),
                    Value::String(summary.trim().chars().take(500).collect()),
                );
            }
        }
    }
    let status = derive_chain_status(&obj);
    obj.insert("status".into(), Value::String(status.as_str().into()));
    Some(Value::Object(obj))
}

pub fn looks_like_chain_artifact(raw: &Value) -> bool {
    normalize_chain_artifact(raw).is_some()
}

fn coerce_text(value: &Value) -> String {
    match value {
        Value::Null => String::new(),
        Value::String(text) => text.clone(),
        other => serde_json::to_string(other).unwrap_or_else(|_| other.to_string()),
    }
}

fn normalized_field_status(value: &Value) -> ExploitStatus {
    let text = coerce_text(value);
    let normalized = normalize_exploit_status(&text);
    if normalized != ExploitStatus::Unknown {
        return normalized;
    }
    let lower = text.to_lowercase();
    let restricted = Regex::new(r"(?i)(?:source[_\s-]*code[_\s-]*(?:confirmed|verified).{0,80}(?:blocked|environment)|code[_\s-]*confirmed[_\s-]*env[_\s-]*blocked|partial[_\s-]*(?:failure|success)|partially[_\s-]*(?:working|verified|confirmed)|blocking[_\s-]*issue|inconclusive)").unwrap();
    if restricted.is_match(&lower) {
        return ExploitStatus::Restricted;
    }
    if Regex::new(r"(?i)(?:rce[_\s-]*confirmed|exploitable|fully[_\s-]*verified|confirmed[_\s-]*(?:accessible|reachable)|\bpass(?:ed)?\b)").unwrap().is_match(&lower) {
        return ExploitStatus::Success;
    }
    if Regex::new(r"(?i)(?:not[_\s-]*(?:achieved|reachable|possible)|unverified|\bnot achieved\b)")
        .unwrap()
        .is_match(&lower)
    {
        return ExploitStatus::Failed;
    }
    ExploitStatus::Unknown
}

fn step_status(entry: &Map<String, Value>) -> Option<ExploitStatus> {
    let nested = entry.get("exploit_chain").and_then(Value::as_object);
    let steps = entry
        .get("steps")
        .or_else(|| entry.get("chain_steps"))
        .or_else(|| nested.and_then(|item| item.get("steps")));
    let Value::Array(steps) = steps? else {
        return None;
    };
    let statuses: Vec<_> = steps
        .iter()
        .filter_map(Value::as_object)
        .map(|step| {
            normalized_field_status(
                step.get("status")
                    .or_else(|| step.get("result"))
                    .or_else(|| step.get("verdict"))
                    .unwrap_or(&Value::Null),
            )
        })
        .filter(|status| *status != ExploitStatus::Unknown)
        .collect();
    if statuses.is_empty() {
        return None;
    }
    if statuses
        .iter()
        .any(|status| *status == ExploitStatus::Failed)
    {
        return Some(ExploitStatus::Failed);
    }
    if statuses
        .iter()
        .any(|status| *status == ExploitStatus::Restricted)
    {
        return Some(ExploitStatus::Restricted);
    }
    if statuses
        .iter()
        .all(|status| *status == ExploitStatus::Success)
    {
        Some(ExploitStatus::Success)
    } else {
        None
    }
}

fn derive_chain_status(entry: &Map<String, Value>) -> ExploitStatus {
    if entry.get("rce_confirmed") == Some(&Value::Bool(true))
        || entry.get("rce_confirmed").and_then(Value::as_str) == Some("true")
    {
        return ExploitStatus::Success;
    }
    if let Some(proof) = entry.get("rce_proof").filter(|value| value.is_object()) {
        let text = coerce_text(proof).to_lowercase();
        if Regex::new(r"(?i)(?:uid=\d+|www-data|root\b|command[_\s-]*executed|whoami)")
            .unwrap()
            .is_match(&text)
            && Regex::new(r"(?i)(?:id\b|whoami|cmd|command|output|shell)")
                .unwrap()
                .is_match(&text)
        {
            return ExploitStatus::Success;
        }
    }
    for key in [
        "status",
        "remote_status",
        "result",
        "verdict",
        "verification_result",
        "verification_status",
        "final_status",
        "overall_status",
        "overall_verdict",
    ] {
        if let Some(value) = entry.get(key) {
            if coerce_text(value).trim().is_empty() {
                continue;
            }
            let normalized = normalized_field_status(value);
            if normalized != ExploitStatus::Unknown {
                return normalized;
            }
        }
    }
    if let Some(Value::Object(privs)) = entry.get("privilege_results") {
        let cells: Vec<_> = privs
            .values()
            .filter_map(Value::as_object)
            .filter(|cell| cell.get("status").is_some())
            .collect();
        if cells.iter().any(|cell| {
            normalize_exploit_status(&coerce_text(cell.get("status").unwrap()))
                == ExploitStatus::Success
        }) {
            return ExploitStatus::Success;
        }
        if cells.iter().any(|cell| {
            normalize_exploit_status(&coerce_text(cell.get("status").unwrap()))
                == ExploitStatus::Restricted
        }) {
            return ExploitStatus::Restricted;
        }
        if !cells.is_empty()
            && cells.iter().all(|cell| {
                normalize_exploit_status(&coerce_text(cell.get("status").unwrap()))
                    == ExploitStatus::Failed
            })
        {
            return ExploitStatus::Failed;
        }
    }
    if let Some(from_steps) = step_status(entry) {
        if from_steps != ExploitStatus::Success {
            return from_steps;
        }
    }
    let text = [
        entry.get("detail"),
        entry.get("local_result"),
        entry.get("rce_proof"),
        entry.get("summary"),
    ]
    .into_iter()
    .flatten()
    .map(coerce_text)
    .collect::<Vec<_>>()
    .join(" ")
    .to_lowercase();
    if Regex::new(r"(?i)source[_\s-]*code[_\s-]*(?:confirmed|verified).{0,80}(?:blocked|environment)|环境(?:受限|阻断)|partial[_\s-]*(?:failure|success)").unwrap().is_match(&text) {
        return ExploitStatus::Restricted;
    }
    if Regex::new(r"验证失败|无法成立|不可利用|不可行|阻断|blocked|failed|false\s*positive|not[_\s-]*achieved").unwrap().is_match(&text) {
        return ExploitStatus::Failed;
    }
    if Regex::new(r"部分|受限|restricted|partial|环境限制|sandbox|沙箱|inconclusive")
        .unwrap()
        .is_match(&text)
    {
        return ExploitStatus::Restricted;
    }
    if Regex::new(r"(?i)true\s*positive|验证成功|链验证成功|完全打通|rce\s*(confirmed|success)|成功达成|exploitable").unwrap().is_match(&text) {
        return ExploitStatus::Success;
    }
    step_status(entry).unwrap_or(ExploitStatus::Unknown)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn normalizes_the_node_chain_artifact_cases() {
        let named = normalize_chain_artifact(&json!({"chain_name": "路径穿越写 webshell → RCE", "chain_steps": [{"name": "path traversal", "status": "success"}], "status": "partial", "auth_required": "none"})).unwrap();
        assert_eq!(named["name"], "路径穿越写 webshell → RCE");
        assert_eq!(named["steps"][0]["name"], "path traversal");
        assert_eq!(named["status"], "restricted");
        assert!(named.get("chain_name").is_none());

        let nested = normalize_chain_artifact(&json!({"chain": {"name": "stored-xss-csrf-expression-rce", "status": "success", "steps": [{"description": "xss"}], "impact": "RCE"}})).unwrap();
        assert_eq!(nested["name"], "stored-xss-csrf-expression-rce");
        assert_eq!(nested["status"], "success");
        assert_eq!(nested["impact"], "RCE");

        let named_success = normalize_chain_artifact(&json!({"chain": "advertiser-xss-to-plugin-upload-rce", "status": "verified", "summary": "存储型 XSS"})).unwrap();
        assert_eq!(named_success["name"], "advertiser-xss-to-plugin-upload-rce");
        assert_eq!(named_success["status"], "success");
        assert_eq!(normalize_chain_artifact(&json!({"chain_name": "limited-user-chain", "overall_status": "confirmed_with_limitations"})).unwrap()["status"], "restricted");
        assert_eq!(
            normalize_exploit_status("source_code_verified"),
            ExploitStatus::Restricted
        );
        assert_eq!(normalize_exploit_status("blocked"), ExploitStatus::Failed);
        assert_eq!(
            normalize_exploit_status("confirmed_with_evidence"),
            ExploitStatus::Success
        );
        assert_eq!(
            normalize_chain_artifact(
                &json!({"name": "admin-only-chain", "detail": "验证失败：当前版本无法成立该组合链"})
            )
            .unwrap()["status"],
            "failed"
        );
        assert_eq!(normalize_chain_artifact(&json!({"name": "proof", "rce_confirmed": true, "rce_proof": {"output": "uid=33(www-data)"}})).unwrap()["status"], "success");
        assert_eq!(normalize_chain_artifact(&json!({"name": "nested", "exploit_chain": {"steps": [{"status": "PASS"}, {"status": "BLOCKED"}, {"status": "NOT_ACHIEVED"}]}})).unwrap()["status"], "failed");
        assert_eq!(normalize_chain_artifact(&json!({"name": "command", "rce_proof": {"command_executed": "id", "output": "uid=33(www-data)"}})).unwrap()["status"], "success");
        assert_eq!(
            normalize_chain_artifact(&json!({"name": "failed chain", "result": "failed"})).unwrap()
                ["status"],
            "failed"
        );
        assert_eq!(
            normalize_chain_artifact(
                &json!({"name": "limited", "verification_result": "PARTIAL_SUCCESS"})
            )
            .unwrap()["status"],
            "restricted"
        );
        assert_eq!(normalize_chain_artifact(&json!({"name": "code-only", "overall_verdict": "SOURCE_CODE_CONFIRMED - ENVIRONMENT_BLOCKED"})).unwrap()["status"], "restricted");
        assert_eq!(normalize_chain_artifact(&json!({"name": "blocked steps", "steps": [{"status": "success"}, {"status": "restricted"}, {"status": "success"}]})).unwrap()["status"], "restricted");
        assert!(normalize_chain_artifact(&json!({"vulnerability_id": "v_abc", "vulnerability": "SQLi in foo", "name": "SQLi in foo"})).is_none());
    }
}

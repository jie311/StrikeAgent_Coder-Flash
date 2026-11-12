//! 与 `backend/src/verificationStatus.ts` 对齐。只根据传入记录推导，不读库。

use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExploitStatus {
    Success,
    Failed,
    Restricted,
    Unknown,
}

impl ExploitStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Failed => "failed",
            Self::Restricted => "restricted",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivilegeStatus {
    Exploit(ExploitStatus),
    Skipped,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivilegeCell {
    pub status: PrivilegeStatus,
    pub evidence: Option<String>,
}

const SUCCESS_VALUES: &[&str] = &[
    "success",
    "true",
    "true_positive",
    "verified_true_positive",
    "hit",
    "confirmed",
    "verified",
    "verified_rce",
    "rce_confirmed",
    "confirmed_with_evidence",
    "exploited",
    "exploitable",
    "confirmed_accessible",
    "confirmed_reachable",
    "pass",
    "passed",
    "pwned",
];
const RESTRICTED_VALUES: &[&str] = &[
    "restricted",
    "conditional",
    "partial",
    "partially_verified",
    "confirmed_with_limitations",
    "confirmed_theoretically",
    "partially_exploitable",
    "partial_success",
    "limited",
    "partially confirmed",
    "partially verified",
    "partially_confirmed",
    "code-verified",
    "verified_by_code_analysis",
    "verified by code analysis",
    "verified-nottriggerable",
    "codeconfirmed_remoteendpointnotexposed",
    "confirmed (code-level)",
    "source_code_verified",
    "verified_source_code",
    "source-code-verified",
    "code_verified",
    "partially_working",
    "code_confirmed_env_blocked",
    "confirmed_accessible_but_blocked",
    "blocking_issue",
];
const FAILED_VALUES: &[&str] = &[
    "failed",
    "false",
    "false_positive",
    "falsepositive",
    "fail",
    "miss",
    "blocked",
    "not_achieved",
    "not achieved",
    "not_exploitable",
    "unexploitable",
];

pub fn normalize_exploit_status(raw: &str) -> ExploitStatus {
    let value = raw.to_lowercase().trim().to_string();
    if SUCCESS_VALUES.contains(&value.as_str()) {
        ExploitStatus::Success
    } else if RESTRICTED_VALUES.contains(&value.as_str()) {
        ExploitStatus::Restricted
    } else if FAILED_VALUES.contains(&value.as_str()) {
        ExploitStatus::Failed
    } else {
        ExploitStatus::Unknown
    }
}

pub fn normalize_privilege_status(raw: &str) -> PrivilegeStatus {
    let value = raw.to_lowercase().trim().to_string();
    if matches!(
        value.as_str(),
        "skipped" | "not_tested" | "untested" | "n/a" | "na"
    ) {
        PrivilegeStatus::Skipped
    } else {
        PrivilegeStatus::Exploit(normalize_exploit_status(raw))
    }
}

pub fn normalize_privilege_results(raw: &Value) -> Option<Vec<(&'static str, PrivilegeCell)>> {
    let Value::Object(obj) = raw else { return None };
    let mut found = Vec::new();
    for tier in ["none", "user", "admin"] {
        let Some(Value::Object(cell)) = obj.get(tier) else {
            continue;
        };
        let status = cell.get("status").map(value_text).unwrap_or_default();
        let evidence = cell.get("evidence").and_then(|value| {
            if value.is_null() {
                None
            } else {
                let text = value_text(value);
                let clipped: String = text.chars().take(1200).collect();
                if clipped.is_empty() {
                    None
                } else {
                    Some(clipped)
                }
            }
        });
        found.push((
            tier,
            PrivilegeCell {
                status: normalize_privilege_status(&status),
                evidence,
            },
        ));
    }
    if found.is_empty() {
        None
    } else {
        Some(found)
    }
}

fn value_text(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Null => String::new(),
        other => other.to_string().trim_matches('"').to_string(),
    }
}

pub fn derive_minimum_auth(
    results: Option<&[(&'static str, PrivilegeCell)]>,
    fallback: &str,
) -> String {
    if let Some(results) = results {
        for tier in ["none", "user", "admin"] {
            if results.iter().any(|(name, cell)| {
                *name == tier
                    && matches!(
                        cell.status,
                        PrivilegeStatus::Exploit(ExploitStatus::Success)
                    )
            }) {
                return tier.to_string();
            }
        }
        return "unknown".into();
    }
    let value = fallback.to_lowercase().trim().to_string();
    if matches!(value.as_str(), "none" | "user" | "admin") {
        value
    } else {
        "unknown".into()
    }
}

pub fn derive_remote_status(entry: &Value) -> ExploitStatus {
    if let Some(results) = entry
        .get("privilege_results")
        .and_then(normalize_privilege_results)
    {
        let tested: Vec<_> = results
            .into_iter()
            .filter(|(_, cell)| cell.status != PrivilegeStatus::Skipped)
            .collect();
        if tested
            .iter()
            .any(|(_, cell)| cell.status == PrivilegeStatus::Exploit(ExploitStatus::Success))
        {
            return ExploitStatus::Success;
        }
        if tested
            .iter()
            .any(|(_, cell)| cell.status == PrivilegeStatus::Exploit(ExploitStatus::Restricted))
        {
            return ExploitStatus::Restricted;
        }
        if !tested.is_empty()
            && tested
                .iter()
                .all(|(_, cell)| cell.status == PrivilegeStatus::Exploit(ExploitStatus::Failed))
        {
            return ExploitStatus::Failed;
        }
        return ExploitStatus::Unknown;
    }
    let explicit = entry
        .get("remote_status")
        .or_else(|| entry.get("remote_exploitable"));
    if let Some(explicit) = explicit {
        let text = value_text(explicit);
        if !text.trim().is_empty() {
            return normalize_exploit_status(&text);
        }
    }
    let raw_status = entry
        .get("local_exploitable")
        .or_else(|| entry.get("status"))
        .map(value_text)
        .unwrap_or_default();
    let local_status = normalize_exploit_status(&raw_status);
    if local_status != ExploitStatus::Success {
        return local_status;
    }
    let text = [
        "local_exploitable",
        "status",
        "local_result",
        "detail",
        "evidence",
    ]
    .into_iter()
    .filter_map(|key| entry.get(key).map(value_text))
    .collect::<Vec<_>>()
    .join(" ");
    let code_only = regex::Regex::new(r"(?i)code[-_\s]?(?:level|verified|confirmed|analysis)|源码|代码(?:层|分析|确认)|无(?:路由|入口)|未暴露|not\s*triggerable|endpoint\s*not\s*exposed").unwrap();
    let remote_ok = regex::Regex::new(r"(?i)(?:http|接口|端点|远程|靶机|请求|响应|回显|payload|poc|curl|浏览器)[\s\S]{0,120}(?:成功|命中|触发|利用|200|201|302|回显)|(?:成功|命中|触发|利用)[\s\S]{0,80}(?:http|接口|端点|远程|靶机|请求|响应|回显|payload|poc)").unwrap();
    if code_only.is_match(&text) && !remote_ok.is_match(&text) {
        return ExploitStatus::Restricted;
    }
    if remote_ok.is_match(&text) {
        ExploitStatus::Success
    } else {
        ExploitStatus::Restricted
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn restricted_tiers_are_not_remote_success() {
        let entry = json!({
            "local_exploitable": "success",
            "local_result": "源码确认存在，但当前应用无路由入口",
            "privilege_results": {
                "none": {"status": "restricted", "evidence": "无入口点"},
                "user": {"status": "restricted"},
                "admin": {"status": "restricted"}
            }
        });
        assert_eq!(derive_remote_status(&entry), ExploitStatus::Restricted);
        let results = normalize_privilege_results(&entry["privilege_results"]).unwrap();
        assert_eq!(derive_minimum_auth(Some(&results), "none"), "unknown");
    }

    #[test]
    fn one_successful_tier_defines_minimum_auth() {
        let results = normalize_privilege_results(&json!({
            "none": {"status": "failed"},
            "user": {"status": "success"},
            "admin": {"status": "success"}
        }))
        .unwrap();
        assert_eq!(
            derive_remote_status(
                &json!({"privilege_results": {"none": {"status": "failed"}, "user": {"status": "success"}, "admin": {"status": "success"}}})
            ),
            ExploitStatus::Success
        );
        assert_eq!(derive_minimum_auth(Some(&results), "admin"), "user");
    }

    #[test]
    fn legacy_statuses_follow_the_node_rules() {
        assert_eq!(
            derive_remote_status(&json!({"local_exploitable": "Verified_By_Code_Analysis"})),
            ExploitStatus::Restricted
        );
        assert_eq!(
            derive_remote_status(
                &json!({"local_exploitable": "Verified", "local_result": "代码层确认漏洞存在，无远程 HTTP 入口"})
            ),
            ExploitStatus::Restricted
        );
        assert_eq!(
            derive_remote_status(
                &json!({"local_exploitable": "Verified", "local_result": "向 HTTP 接口发送 payload 后成功触发并获得命令回显"})
            ),
            ExploitStatus::Success
        );
        assert_eq!(
            normalize_exploit_status("Partially Confirmed"),
            ExploitStatus::Restricted
        );
        assert_eq!(
            normalize_exploit_status("partially_working"),
            ExploitStatus::Restricted
        );
        assert_eq!(
            normalize_exploit_status("code_confirmed_env_blocked"),
            ExploitStatus::Restricted
        );
        assert_eq!(
            normalize_exploit_status("blocking_issue"),
            ExploitStatus::Restricted
        );
        assert_eq!(
            normalize_exploit_status("FalsePositive"),
            ExploitStatus::Failed
        );
        assert_eq!(
            normalize_exploit_status("NOT_ACHIEVED"),
            ExploitStatus::Failed
        );
        assert_eq!(normalize_exploit_status("PASS"), ExploitStatus::Success);
        assert_eq!(
            normalize_exploit_status("CodeConfirmed_RemoteEndpointNotExposed"),
            ExploitStatus::Restricted
        );
    }
}

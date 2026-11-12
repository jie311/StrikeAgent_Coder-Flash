//! 与 `backend/src/chainRceFilter.ts` 对齐：组合链只留 none/user 到真实 RCE。

use serde_json::Value;

const NON_RCE: &[&str] = &[
    "破坏可追溯",
    "掩盖审计",
    "杀作业",
    "终止作业",
    "拒绝服务",
    "denial of service",
    "调度破坏",
    "断开合法",
    "监控面污染",
    "情报收集",
    "未授权读",
    "信息泄露",
    "越权读",
    "dos",
];

const RCE_POSITIVE: &[&str] = &[
    "远程代码执行",
    "代码执行",
    "命令执行",
    "getshell",
    "get shell",
    "webshell",
    "web shell",
    "完全接管",
    "接管服务器",
    "服务器接管",
    "任意代码执行",
    "任意命令",
    "反弹shell",
    "反弹 shell",
    "写入并执行",
    "植入后门",
    "remote code execution",
    "code execution",
    "command execution",
    "arbitrary code",
    "供应链 rce",
    "class.forname",
    "恶意 jar",
];

fn chain_label(value: &Value) -> String {
    ["name", "chain_name", "chain"]
        .iter()
        .find_map(|key| value.get(*key).and_then(Value::as_str))
        .unwrap_or("")
        .trim()
        .to_string()
}

fn impact_negates_rce(text: &str) -> bool {
    regex::Regex::new(r"(?i)未达成|未实现|无法构成|不构成|没有达成|无.*真阳性|未组成.{0,12}(rce|代码执行|命令执行)")
        .unwrap()
        .is_match(text)
}

pub fn is_rce_terminal_chain(value: &Value) -> bool {
    let Value::Object(_) = value else {
        return false;
    };
    let impact = value
        .get("impact")
        .or_else(|| value.get("final_impact"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let name = chain_label(value);
    let path_hint = value
        .get("chain_path")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let focus = format!("{impact} {name} {path_hint}").to_lowercase();
    if focus.trim().is_empty() || impact_negates_rce(&focus) {
        return false;
    }
    let has_positive = RCE_POSITIVE
        .iter()
        .any(|needle| focus.contains(&needle.to_lowercase()))
        || regex::Regex::new(r"(?i)\brce\b").unwrap().is_match(impact)
        || regex::Regex::new(r"(?i)\brce\b").unwrap().is_match(&name)
        || regex::Regex::new(r"(?i)(实现|达成|获得).{0,16}(rce|代码执行|命令执行|getshell)")
            .unwrap()
            .is_match(&focus);
    if !has_positive {
        return false;
    }
    let looks_non_rce = NON_RCE
        .iter()
        .any(|needle| focus.contains(&needle.to_lowercase()));
    if looks_non_rce {
        return regex::Regex::new(
            r"(?i)(实现|达成|获得|验证成功).{0,20}(rce|代码执行|命令执行|getshell|接管)",
        )
        .unwrap()
        .is_match(&focus);
    }
    true
}

pub fn is_allowed_chain_auth(value: &Value) -> bool {
    let auth = value
        .get("auth_required")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_lowercase();
    if auth == "admin" {
        return false;
    }
    if auth == "user" || auth == "none" {
        return true;
    }
    let text = format!(
        "{} {}",
        chain_label(value),
        value.get("impact").and_then(Value::as_str).unwrap_or("")
    )
    .to_lowercase();
    !regex::Regex::new(r"管理员|admin\s*起点|需.*admin|后台登录")
        .unwrap()
        .is_match(&text)
}

pub fn filter_combo_chains_for_policy(chains: &[Value]) -> Vec<Value> {
    chains
        .iter()
        .filter(|chain| is_rce_terminal_chain(chain) && is_allowed_chain_auth(chain))
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn keeps_unauth_rce_and_drops_admin_or_dos() {
        let chains = vec![
            json!({"name": "匿名 getshell", "impact": "远程代码执行", "auth_required": "none"}),
            json!({"name": "后台链", "impact": "代码执行", "auth_required": "admin"}),
            json!({"name": "只是拒绝服务", "impact": "拒绝服务", "auth_required": "none"}),
            json!({"name": "未达成 RCE", "impact": "未达成远程代码执行", "auth_required": "user"}),
        ];
        let kept = filter_combo_chains_for_policy(&chains);
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0]["name"], "匿名 getshell");
    }
}

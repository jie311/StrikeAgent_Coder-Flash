//! 与 `backend/src/auditArtifacts.ts` 的去重和组合链剔除对齐。不读真实工作区。

use regex::Regex;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::LazyLock;

#[derive(Debug, Clone, PartialEq)]
pub struct RawVuln {
    pub title: String,
    pub severity: String,
    pub category: String,
    pub file: String,
    pub line: i64,
    pub description: String,
}

static NORM_TITLE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[\s\p{P}\p{S}]+").unwrap());
static CHAIN_WORD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)利用链|组合利用|攻击链|漏洞链|组合漏洞|exploit\s*chain|kill\s*chain").unwrap()
});

fn norm_title(value: &str) -> String {
    NORM_TITLE
        .replace_all(&value.to_lowercase(), "")
        .to_string()
}

fn is_combination_chain(vuln: &RawVuln) -> bool {
    let arrows = ["→", "➜", "⇒", "->", "=>"]
        .iter()
        .map(|token| vuln.title.matches(token).count())
        .sum::<usize>();
    arrows >= 2 || CHAIN_WORD.is_match(&vuln.title)
}

pub fn drop_combination_chains(vulns: Vec<RawVuln>) -> Vec<RawVuln> {
    vulns
        .into_iter()
        .filter(|vuln| !is_combination_chain(vuln))
        .collect()
}

pub fn conservative_dedup(vulns: Vec<RawVuln>) -> Vec<RawVuln> {
    let mut seen: HashMap<String, usize> = HashMap::new();
    let mut out = Vec::new();
    for vuln in vulns {
        let title = norm_title(&vuln.title);
        if title.is_empty() {
            out.push(vuln);
            continue;
        }
        let key = format!("{title}|{}|{}", vuln.file.to_lowercase(), vuln.line);
        if let Some(index) = seen.get(&key).copied() {
            if vuln.description.len() > out[index].description.len() {
                out[index] = vuln;
            }
        } else {
            seen.insert(key, out.len());
            out.push(vuln);
        }
    }
    out
}

fn severity_rank(severity: &str) -> i32 {
    match severity {
        "critical" => 0,
        "high" => 1,
        "medium" => 2,
        "low" => 3,
        "info" => 4,
        _ => 9,
    }
}

fn better(candidate: &RawVuln, current: &RawVuln) -> bool {
    let left = severity_rank(&candidate.severity);
    let right = severity_rank(&current.severity);
    if left != right {
        return left < right;
    }
    candidate.description.len() > current.description.len()
}

fn file_base(path: &str) -> String {
    std::path::Path::new(path)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or(path)
        .to_lowercase()
}

fn reduce_by_key(items: Vec<RawVuln>, key_fn: impl Fn(&RawVuln) -> String) -> Vec<RawVuln> {
    let mut map: HashMap<String, RawVuln> = HashMap::new();
    let mut order = Vec::new();
    let mut no_key = Vec::new();
    for vuln in items {
        let key = key_fn(&vuln);
        if key.is_empty() {
            no_key.push(vuln);
            continue;
        }
        if let Some(prev) = map.get(&key) {
            if better(&vuln, prev) {
                map.insert(key, vuln);
            }
        } else {
            order.push(key.clone());
            map.insert(key, vuln);
        }
    }
    order
        .into_iter()
        .filter_map(|key| map.remove(&key))
        .chain(no_key)
        .collect()
}

pub fn dedup_vulns(vulns: Vec<RawVuln>) -> Vec<RawVuln> {
    let first = reduce_by_key(vulns, |vuln| {
        let title = norm_title(&vuln.title);
        if title.is_empty() {
            String::new()
        } else {
            format!("{title}|{}", file_base(&vuln.file))
        }
    });
    reduce_by_key(first, |vuln| {
        if !vuln.file.is_empty() && vuln.line > 0 {
            format!(
                "{}:{}|{}",
                file_base(&vuln.file),
                vuln.line,
                vuln.category.to_lowercase()
            )
        } else {
            String::new()
        }
    })
}

pub fn vuln_from_json(value: &Value) -> Option<RawVuln> {
    let title = value
        .get("title")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if title.trim().is_empty() {
        return None;
    }
    Some(RawVuln {
        title,
        severity: value
            .get("severity")
            .and_then(Value::as_str)
            .unwrap_or("info")
            .to_string(),
        category: value
            .get("category")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        file: value
            .get("file")
            .or_else(|| value.get("file_path"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        line: value.get("line").and_then(Value::as_i64).unwrap_or(0),
        description: value
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(title: &str, file: &str, line: i64, description: &str) -> RawVuln {
        RawVuln {
            title: title.into(),
            severity: "high".into(),
            category: "rce".into(),
            file: file.into(),
            line,
            description: description.into(),
        }
    }

    #[test]
    fn drops_multi_arrow_chains_and_keeps_single_findings() {
        let kept = drop_combination_chains(vec![
            sample("A → B → RCE", "a.php", 1, "chain"),
            sample("命令执行 Source→Sink", "a.php", 2, "single"),
            sample("组合利用链", "b.php", 3, "word"),
        ]);
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].title, "命令执行 Source→Sink");
    }

    #[test]
    fn conservative_dedup_only_merges_identical_location() {
        let kept = conservative_dedup(vec![
            sample("SQL 注入", "a.php", 10, "short"),
            sample("SQL注入", "a.php", 10, "a longer description"),
            sample("SQL 注入", "a.php", 11, "other line"),
        ]);
        assert_eq!(kept.len(), 2);
        assert_eq!(kept[0].description, "a longer description");
    }
}

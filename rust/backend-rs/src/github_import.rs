//! GitHub 导入去重。替代 `backend/src/githubImportDedup.ts`。

use rusqlite::Connection;
use serde_json::{json, Value};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedRepo {
    pub owner: String,
    pub repo: String,
    pub canonical_url: String,
    pub git_ref: Option<String>,
}

pub fn parse_github_repo_url(raw: &str) -> Option<ParsedRepo> {
    let mut text = raw.trim().trim_matches(|ch| matches!(ch, '"' | '\'' | '`')).to_string();
    if text.is_empty() {
        return None;
    }
    if !text.to_ascii_lowercase().starts_with("http://") && !text.to_ascii_lowercase().starts_with("https://") {
        if text.to_ascii_lowercase().starts_with("github.com/") {
            text = format!("https://{text}");
        } else {
            return None;
        }
    }
    if text.to_ascii_lowercase().starts_with("http://") {
        text = format!("https://{}", &text[7..]);
    }
    while text.ends_with(|ch: char| matches!(ch, ')' | ']' | '>' | ',' | ';' | '\'' | '"' | '`')) {
        text.pop();
    }
    let lower = text.to_ascii_lowercase();
    let rest = lower.split("github.com/").nth(1)?;
    let parts: Vec<&str> = rest.split('/').filter(|part| !part.is_empty()).collect();
    if parts.len() < 2 {
        return None;
    }
    let owner = parts[0].to_string();
    let repo = parts[1].trim_end_matches(".git").to_string();
    if owner.is_empty() || repo.is_empty() {
        return None;
    }
    let repo = repo.split('@').next().unwrap_or(&repo).trim_end_matches(".git").to_string();
    let git_ref = extract_ref(&text);
    Some(ParsedRepo {
        canonical_url: format!("https://github.com/{owner}/{repo}"),
        owner,
        repo,
        git_ref,
    })
}

fn extract_ref(url: &str) -> Option<String> {
    let body = url.split("github.com/").nth(1)?;
    let segs: Vec<&str> = body.split('/').filter(|part| !part.is_empty()).collect();
    if segs.len() >= 4 && (segs[2].eq_ignore_ascii_case("tree") || segs[2].eq_ignore_ascii_case("blob")) {
        return Some(urlencoding_lossy(segs[3].split(['?', '#']).next().unwrap_or(segs[3])));
    }
    if segs.len() >= 5 && segs[2].eq_ignore_ascii_case("releases") && segs[3].eq_ignore_ascii_case("tag") {
        return Some(urlencoding_lossy(segs[4].split(['?', '#']).next().unwrap_or(segs[4])));
    }
    if let Some((_, git_ref)) = segs.get(1).and_then(|name| name.split_once('@')) {
        return Some(urlencoding_lossy(git_ref.split(['?', '#']).next().unwrap_or(git_ref)));
    }
    None
}

fn urlencoding_lossy(raw: &str) -> String {
    let raw = raw.trim_end_matches(".git");
    percent_decode(raw)
}

fn percent_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(v) = u8::from_str_radix(std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or(""), 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn norm_ver(value: &str) -> String {
    value.trim().trim_start_matches(['v', 'V']).to_ascii_lowercase()
}

fn versions_match(incoming: &str, source_version: &str, git_ref: &str) -> bool {
    let incoming = norm_ver(incoming);
    !incoming.is_empty() && ((!source_version.is_empty() && norm_ver(source_version) == incoming) || (!git_ref.is_empty() && norm_ver(git_ref) == incoming))
}

fn kind_label(kind: &str, git_ref: Option<&str>) -> String {
    match kind {
        "none" => "新项目（库中无同仓库记录）".into(),
        "project" if git_ref.is_some() => "项目重复（同仓库已存在，指定版本与已有记录不同或未命中）".into(),
        "project" => "项目重复（同仓库已存在，导入后将解析为默认/最新版本）".into(),
        "version" => "版本重复（同仓库且同版本已审计）".into(),
        "batch" => "本批重复（同一地址在本列表中已出现）".into(),
        other => other.into(),
    }
}

struct Existing {
    id: String,
    name: String,
    source_version: String,
    git_ref: String,
    created_at: i64,
    repo_key: String,
}

fn load_existing(conn: &Connection) -> Vec<Existing> {
    let mut stmt = match conn.prepare("SELECT id, project_name, COALESCE(source_version,''), COALESCE(git_ref,''), COALESCE(created_at,0), source_ref FROM projects WHERE source_type = 'github'") {
        Ok(stmt) => stmt,
        Err(_) => return Vec::new(),
    };
    stmt.query_map([], |row| {
        let source_ref: String = row.get(5)?;
        Ok(Existing {
            id: row.get(0)?,
            name: row.get(1)?,
            source_version: row.get(2)?,
            git_ref: row.get(3)?,
            created_at: row.get(4)?,
            repo_key: parse_github_repo_url(&source_ref).map(|parsed| format!("gh:{}/{}", parsed.owner.to_ascii_lowercase(), parsed.repo.to_ascii_lowercase())).unwrap_or_default(),
        })
    })
    .map(|rows| rows.filter_map(Result::ok).filter(|item| !item.repo_key.is_empty()).collect())
    .unwrap_or_default()
}

pub fn analyze_github_import(conn: &Connection, repos: &[Value]) -> Value {
    let existing = load_existing(conn);
    let mut items = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for (index, repo) in repos.iter().enumerate() {
        let url = repo.get("url").and_then(Value::as_str).unwrap_or("").trim().to_string();
        let project_name = repo.get("projectName").cloned().unwrap_or(Value::Null);
        let Some(parsed) = parse_github_repo_url(&url) else {
            items.push(json!({
                "index": index, "url": url, "projectName": project_name, "owner": "", "repo": "",
                "gitRef": Value::Null, "kind": "none", "kindLabel": "无法解析的 GitHub 地址（提交时将跳过）", "existingMatches": []
            }));
            continue;
        };
        let repo_key = format!("gh:{}/{}", parsed.owner.to_ascii_lowercase(), parsed.repo.to_ascii_lowercase());
        let batch_key = format!("{repo_key}|{}", parsed.git_ref.as_deref().map(norm_ver).unwrap_or_default());
        let matches: Vec<Value> = existing.iter().filter(|item| item.repo_key == repo_key).map(|item| json!({
            "projectId": item.id, "projectName": item.name, "sourceVersion": item.source_version, "gitRef": item.git_ref, "createdAt": item.created_at
        })).collect();
        let kind = if seen.contains(&batch_key) {
            "batch"
        } else {
            seen.insert(batch_key);
            if matches.is_empty() {
                "none"
            } else if parsed.git_ref.as_ref().is_some_and(|git_ref| matches.iter().any(|item| versions_match(git_ref, item.get("sourceVersion").and_then(Value::as_str).unwrap_or(""), item.get("gitRef").and_then(Value::as_str).unwrap_or("")))) {
                "version"
            } else {
                "project"
            }
        };
        items.push(json!({
            "index": index,
            "url": parsed.canonical_url,
            "projectName": project_name,
            "owner": parsed.owner,
            "repo": parsed.repo,
            "gitRef": parsed.git_ref,
            "kind": kind,
            "kindLabel": kind_label(kind, parsed.git_ref.as_deref()),
            "existingMatches": matches
        }));
    }
    let count = |kind: &str| items.iter().filter(|item| item.get("kind").and_then(Value::as_str) == Some(kind)).count();
    let include = |kind: &str, scope: &str| match scope {
        "all" => kind != "batch" && kind != "无法解析",
        "new_projects_only" => kind == "none",
        "new_versions_only" => kind == "none" || kind == "project",
        _ => false,
    };
    let will = |scope: &str| items.iter().filter(|item| include(item.get("kind").and_then(Value::as_str).unwrap_or(""), scope)).count();
    json!({
        "items": items,
        "summary": {
            "total": items.len(),
            "newProjects": count("none"),
            "projectDuplicates": count("project"),
            "versionDuplicates": count("version"),
            "batchDuplicates": count("batch"),
            "willAudit": {"all": will("all"), "new_projects_only": will("new_projects_only"), "new_versions_only": will("new_versions_only")}
        }
    })
}

pub fn should_create(kind: &str, scope: &str) -> bool {
    match scope {
        "new_projects_only" => kind == "none",
        "new_versions_only" => kind == "none" || kind == "project",
        _ => kind != "batch" && kind != "none" || kind == "none" || kind == "project",
    }
}

pub fn repos_for_scope(preview: &Value, scope: &str) -> Vec<Value> {
    preview.get("items").and_then(Value::as_array).map(|items| {
        items.iter().filter(|item| {
            let kind = item.get("kind").and_then(Value::as_str).unwrap_or("");
            let url = item.get("url").and_then(Value::as_str).unwrap_or("");
            parse_github_repo_url(url).is_some() && match scope {
                "new_projects_only" => kind == "none",
                "new_versions_only" => kind == "none" || kind == "project",
                _ => kind != "batch",
            }
        }).cloned().collect()
    }).unwrap_or_default()
}

pub fn insert_params(url: &str) -> Option<(String, String, Option<String>)> {
    let parsed = parse_github_repo_url(url)?;
    Some((parsed.canonical_url, parsed.repo, parsed.git_ref))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_tree_and_plain_repo() {
        let plain = parse_github_repo_url("https://github.com/acme/demo.git").unwrap();
        assert_eq!(plain.canonical_url, "https://github.com/acme/demo");
        assert!(plain.git_ref.is_none());
        let tree = parse_github_repo_url("https://github.com/acme/demo/tree/v1.2.3").unwrap();
        assert_eq!(tree.git_ref.as_deref(), Some("v1.2.3"));
    }
}

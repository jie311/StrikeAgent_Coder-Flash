//! 与 `backend/src/projectKind.ts` 的目录特征识别对齐。不调用 CodeGraph。

use crate::project_shape::has_typical_web_root;
use serde_json::Value;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectKindInfo {
    pub kind: String,
    pub kind_label: String,
    pub has_web: Option<bool>,
    pub web_label: String,
}

fn label(kind: &str) -> &'static str {
    match kind {
        "web" => "Web 应用",
        "mobile_app" => "移动 App",
        "desktop" => "桌面应用",
        "miniprogram" => "小程序",
        "cli" => "CLI 工具",
        "middleware" => "中间件",
        "plugin" => "插件/扩展",
        "library" => "库/组件",
        _ => "待识别",
    }
}

fn finish(kind: &str, has_web: bool) -> ProjectKindInfo {
    ProjectKindInfo {
        kind: kind.into(),
        kind_label: label(kind).into(),
        has_web: Some(has_web),
        web_label: if has_web {
            "含 Web 端"
        } else {
            "无 Web 端"
        }
        .into(),
    }
}

fn read_json(path: &Path) -> Option<Value> {
    let value: Value = serde_json::from_str(&fs::read_to_string(path).ok()?).ok()?;
    if value.as_object().is_some() {
        Some(value)
    } else {
        None
    }
}

pub fn find_project_profile(code_dir: &Path) -> Option<Value> {
    if !code_dir.exists() {
        return None;
    }
    let mut candidates = vec![
        code_dir.join("JSON/project_profile.json"),
        code_dir.join("project_profile.json"),
    ];
    if let Ok(entries) = fs::read_dir(code_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if entry.path().is_dir() && !name.starts_with('.') && name != "node_modules" {
                candidates.push(entry.path().join("JSON/project_profile.json"));
                candidates.push(entry.path().join("project_profile.json"));
            }
        }
    }
    candidates.into_iter().find_map(|path| read_json(&path))
}

fn file_exists(base: &Path, rel: &str) -> bool {
    base.join(rel).is_file()
}

fn blob(profile: &Value, keys: &[&str]) -> String {
    keys.iter()
        .filter_map(|key| profile.get(*key))
        .map(|value| match value {
            Value::String(text) => text.clone(),
            other => other.to_string(),
        })
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

fn profile_has_web(profile: Option<&Value>) -> bool {
    let Some(profile) = profile else { return false };
    if profile.get("has_frontend") == Some(&Value::Bool(true))
        || profile.get("has_backend_admin") == Some(&Value::Bool(true))
    {
        return true;
    }
    regex::Regex::new(r"web application|web app|web站点|网站|http service|php.*site|nginx|apache")
        .unwrap()
        .is_match(&blob(
            profile,
            &["type", "project_type", "description", "deployment"],
        ))
}

fn profile_kind_hint(profile: Option<&Value>) -> Option<&'static str> {
    let profile = profile?;
    let text = blob(
        profile,
        &[
            "type",
            "project_type",
            "description",
            "primary_language",
            "language",
        ],
    );
    let pairs = [
        (r"web application|web app|web站点|网站", "web"),
        (
            r"android|apk|ios|mobile app|移动端|手机应用|kotlin.*app",
            "mobile_app",
        ),
        (r"desktop|electron|桌面|wpf|winforms|qt app", "desktop"),
        (r"小程序|miniprogram|wechat", "miniprogram"),
        (r"cli|command line|命令行", "cli"),
        (r"middleware|中间件", "middleware"),
        (r"plugin|插件|extension|扩展", "plugin"),
        (r"library|sdk|组件|依赖包|framework library", "library"),
    ];
    for (pattern, kind) in pairs {
        if regex::Regex::new(pattern).unwrap().is_match(&text) {
            return Some(kind);
        }
    }
    None
}

fn find_manifest(code_dir: &Path) -> bool {
    let skip = ["node_modules", ".git", "build", ".gradle", ".codegraph"];
    let mut stack = vec![code_dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let Ok(entries) = fs::read_dir(&cur) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name == "AndroidManifest.xml" && entry.path().is_file() {
                return true;
            }
            if entry.path().is_dir() && !skip.contains(&name.as_str()) {
                stack.push(entry.path());
            }
        }
    }
    false
}

fn read_pkg(code_dir: &Path) -> Option<Value> {
    read_json(&code_dir.join("package.json"))
}

fn deps_of(pkg: &Value) -> Value {
    let mut merged = serde_json::Map::new();
    for key in ["dependencies", "devDependencies"] {
        if let Some(Value::Object(obj)) = pkg.get(key) {
            for (name, value) in obj {
                merged.insert(name.clone(), value.clone());
            }
        }
    }
    Value::Object(merged)
}

pub fn detect_project_kind(code_dir: &Path) -> ProjectKindInfo {
    if code_dir.as_os_str().is_empty() || !code_dir.exists() {
        return ProjectKindInfo {
            kind: "unknown".into(),
            kind_label: label("unknown").into(),
            has_web: None,
            web_label: "Web 端待识别".into(),
        };
    }
    let profile = find_project_profile(code_dir);
    let web_root = has_typical_web_root(code_dir);
    let has_web = web_root || profile_has_web(profile.as_ref());
    if web_root || profile_kind_hint(profile.as_ref()) == Some("web") {
        return finish("web", true);
    }
    if find_manifest(code_dir) || profile_kind_hint(profile.as_ref()) == Some("mobile_app") {
        return finish("mobile_app", has_web);
    }
    if is_miniprogram(code_dir) || profile_kind_hint(profile.as_ref()) == Some("miniprogram") {
        return finish("miniprogram", has_web);
    }
    if is_electron(code_dir) || profile_kind_hint(profile.as_ref()) == Some("desktop") {
        return finish("desktop", has_web);
    }
    if is_wordpress_plugin(code_dir) || profile_kind_hint(profile.as_ref()) == Some("plugin") {
        return finish("plugin", has_web);
    }
    if is_middleware(profile.as_ref()) || profile_kind_hint(profile.as_ref()) == Some("middleware")
    {
        return finish("middleware", has_web);
    }
    if is_cli(code_dir, profile.as_ref()) || profile_kind_hint(profile.as_ref()) == Some("cli") {
        return finish("cli", has_web);
    }
    if is_library(code_dir, profile.as_ref())
        || profile_kind_hint(profile.as_ref()) == Some("library")
    {
        return finish("library", has_web);
    }
    if has_web {
        return finish("web", true);
    }
    if let Some(hint) = profile_kind_hint(profile.as_ref()) {
        return finish(hint, has_web);
    }
    ProjectKindInfo {
        kind: "unknown".into(),
        kind_label: label("unknown").into(),
        has_web: Some(has_web),
        web_label: if has_web {
            "含 Web 端"
        } else {
            "无 Web 端"
        }
        .into(),
    }
}

fn is_miniprogram(code_dir: &Path) -> bool {
    file_exists(code_dir, "project.config.json")
        && read_json(&code_dir.join("app.json"))
            .and_then(|app| app.get("pages").cloned())
            .is_some_and(|pages| pages.is_array())
}

fn is_electron(code_dir: &Path) -> bool {
    let Some(pkg) = read_pkg(code_dir) else {
        return false;
    };
    let deps = deps_of(&pkg);
    deps.get("electron").is_some() || deps.get("electron-builder").is_some()
}

fn is_cli(code_dir: &Path, profile: Option<&Value>) -> bool {
    if let Some(profile) = profile {
        let kind = blob(profile, &["type", "project_type"]);
        if regex::Regex::new(r"cli|command.?line|命令行|控制台工具")
            .unwrap()
            .is_match(&kind)
        {
            return true;
        }
    }
    if (file_exists(code_dir, "cmd/main.go") || file_exists(code_dir, "main.go"))
        && !has_typical_web_root(code_dir)
    {
        return true;
    }
    if file_exists(code_dir, "setup.py") {
        let text = fs::read_to_string(code_dir.join("setup.py")).unwrap_or_default();
        if regex::Regex::new(r"console_scripts|entry_points")
            .unwrap()
            .is_match(&text)
            && !has_typical_web_root(code_dir)
        {
            return true;
        }
    }
    if let Some(pkg) = read_pkg(code_dir) {
        if pkg.get("bin").is_some() && !has_typical_web_root(code_dir) {
            let deps = deps_of(&pkg);
            if deps.get("express").is_none()
                && deps.get("next").is_none()
                && deps.get("koa").is_none()
            {
                return true;
            }
        }
    }
    false
}

fn is_wordpress_plugin(code_dir: &Path) -> bool {
    let try_file = |rel: &str| {
        fs::read_to_string(code_dir.join(rel))
            .map(|text| text.chars().take(4000).collect::<String>())
            .ok()
            .is_some_and(|head| {
                regex::Regex::new(r"(?i)Plugin Name:")
                    .unwrap()
                    .is_match(&head)
            })
    };
    try_file("index.php")
        || try_file(&format!(
            "{}.php",
            code_dir
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("")
        ))
}

fn is_library(code_dir: &Path, profile: Option<&Value>) -> bool {
    if let Some(profile) = profile {
        if regex::Regex::new(r"library|component|依赖包|sdk|framework library")
            .unwrap()
            .is_match(&blob(profile, &["type"]))
        {
            return true;
        }
    }
    if let Some(pkg) = read_pkg(code_dir) {
        if pkg.get("bin").is_none() && !has_typical_web_root(code_dir) {
            let deps = deps_of(&pkg);
            if ["express", "next", "koa", "electron"]
                .iter()
                .all(|name| deps.get(*name).is_none())
                && (pkg
                    .get("main")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .is_empty()
                    .not()
                    || file_exists(code_dir, "src/index.ts"))
            {
                return true;
            }
        }
    }
    if file_exists(code_dir, "pom.xml") && !has_typical_web_root(code_dir) {
        let pom = fs::read_to_string(code_dir.join("pom.xml")).unwrap_or_default();
        if regex::Regex::new(r"packaging>\s*jar\s*<")
            .unwrap()
            .is_match(&pom)
            && !pom.contains("spring-boot-starter-web")
        {
            return true;
        }
    }
    false
}

trait NotExt {
    fn not(self) -> bool;
}
impl NotExt for bool {
    fn not(self) -> bool {
        !self
    }
}

fn is_middleware(profile: Option<&Value>) -> bool {
    profile.is_some_and(|profile| {
        regex::Regex::new(r"middleware|中间件|nginx module|redis module|tomcat valve|filter plugin")
            .unwrap()
            .is_match(&blob(profile, &["type", "description"]))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_web_cli_and_missing_directories() {
        let root = std::env::temp_dir().join(format!("kind-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("web")).unwrap();
        fs::write(root.join("web/index.php"), "<?php").unwrap();
        let web = detect_project_kind(&root.join("web"));
        assert_eq!(web.kind, "web");
        assert_eq!(web.has_web, Some(true));

        fs::create_dir_all(root.join("cli")).unwrap();
        fs::write(root.join("cli/main.go"), "package main\nfunc main() {}\n").unwrap();
        let cli = detect_project_kind(&root.join("cli"));
        assert_eq!(cli.kind, "cli");
        assert_eq!(cli.has_web, Some(false));

        let missing = detect_project_kind(Path::new("/no/such/strikeagent-kind"));
        assert_eq!(missing.kind, "unknown");
        assert_eq!(missing.has_web, None);
        let _ = fs::remove_dir_all(root);
    }
}

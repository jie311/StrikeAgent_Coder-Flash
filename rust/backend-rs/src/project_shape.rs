//! 与 `backend/src/projectShape.ts` 的目录与 TARGET_ENV 判定对齐。

use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};

pub fn harness_target_url() -> &'static str {
    "harness://local"
}
pub fn mini_target_url() -> &'static str {
    "mini://local"
}
pub fn is_harness_target_url(url: &str) -> bool {
    url.starts_with("harness://")
}
pub fn is_mini_target_url(url: &str) -> bool {
    url.starts_with("mini://")
}

fn exists_file(base: &Path, rel: &str) -> bool {
    base.join(rel).is_file()
}
fn exists_dir(base: &Path, rel: &str) -> bool {
    base.join(rel).is_dir()
}

pub fn has_typical_web_root(code_dir: &Path) -> bool {
    if exists_file(code_dir, "index.php") || exists_file(code_dir, "public/index.php") {
        return true;
    }
    if exists_file(code_dir, "artisan") && exists_file(code_dir, "composer.json") {
        return true;
    }
    if exists_file(code_dir, "manage.py") && exists_dir(code_dir, "templates") {
        return true;
    }
    if exists_file(code_dir, "package.json") {
        if let Ok(text) = fs::read_to_string(code_dir.join("package.json")) {
            if let Ok(pkg) = serde_json::from_str::<Value>(&text) {
                for section in ["dependencies", "devDependencies"] {
                    if let Some(deps) = pkg.get(section).and_then(Value::as_object) {
                        if ["express", "koa", "fastify", "next"]
                            .iter()
                            .any(|name| deps.contains_key(*name))
                        {
                            return true;
                        }
                    }
                }
            }
        }
    }
    for name in ["docker-compose.yml", "docker-compose.yaml"] {
        if exists_file(code_dir, name) {
            if let Ok(text) = fs::read_to_string(code_dir.join(name)) {
                if regex::Regex::new(r"(?i)nginx|apache|php|wordpress|mysql|8080|:80")
                    .unwrap()
                    .is_match(&text)
                {
                    return true;
                }
            }
        }
    }
    false
}

fn find_android_manifest(code_dir: &Path) -> bool {
    let skip = ["node_modules", ".git", "build", ".gradle", ".codegraph"];
    let mut stack = vec![code_dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let Ok(entries) = fs::read_dir(&cur) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if name == "AndroidManifest.xml" && entry.path().is_file() {
                return true;
            }
            if entry.path().is_dir() && !skip.contains(&name.as_ref()) {
                stack.push(entry.path());
            }
        }
    }
    false
}

fn read_profile(code_dir: &Path) -> Option<Value> {
    let path = code_dir.join("JSON").join("project_profile.json");
    serde_json::from_str(&fs::read_to_string(path).ok()?).ok()
}

fn profile_suggests_harness(profile: &Value) -> bool {
    let lang = profile
        .get("primary_language")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_lowercase();
    let desc = profile
        .get("description")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_lowercase();
    if regex::Regex::new(r"kotlin|java|android")
        .unwrap()
        .is_match(&lang)
    {
        return true;
    }
    if regex::Regex::new(r"android|apk|移动端|手机应用")
        .unwrap()
        .is_match(&desc)
    {
        return true;
    }
    if let Some(frameworks) = profile.get("frameworks") {
        let blob = frameworks.to_string().to_lowercase();
        if regex::Regex::new(r"jetpack|android|compose|robolectric")
            .unwrap()
            .is_match(&blob)
        {
            return true;
        }
    }
    false
}

pub fn detect_project_shape(code_dir: &Path) -> &'static str {
    if code_dir.as_os_str().is_empty() || !code_dir.exists() {
        return "web";
    }
    let profile = read_profile(code_dir);
    if profile.as_ref().is_some_and(profile_suggests_harness) && !has_typical_web_root(code_dir) {
        return "harness";
    }
    let has_gradle = [
        "build.gradle",
        "build.gradle.kts",
        "settings.gradle",
        "settings.gradle.kts",
    ]
    .iter()
    .any(|name| exists_file(code_dir, name));
    let manifest = find_android_manifest(code_dir);
    if manifest && has_gradle && !has_typical_web_root(code_dir) {
        return "harness";
    }
    if manifest
        && !has_typical_web_root(code_dir)
        && profile_suggests_harness(profile.as_ref().unwrap_or(&Value::Null))
    {
        return "harness";
    }
    "web"
}

pub fn read_target_env(code_dir: &Path) -> Option<Value> {
    let value: Value =
        serde_json::from_str(&fs::read_to_string(code_dir.join("TARGET_ENV.json")).ok()?).ok()?;
    if value.as_object().is_some() {
        Some(value)
    } else {
        None
    }
}

pub fn read_target_env_mode(code_dir: &Path) -> &'static str {
    let env = read_target_env(code_dir);
    let mode = env
        .as_ref()
        .and_then(|value| value.get("mode").or_else(|| value.get("managed")))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_lowercase();
    match mode.as_str() {
        "harness" => return "harness",
        "mini" => return "mini",
        "external" => return "external",
        "web" => return "web",
        _ => {}
    }
    let url = env
        .as_ref()
        .and_then(|value| value.get("url"))
        .and_then(Value::as_str)
        .unwrap_or("");
    if !url.is_empty() && !is_harness_target_url(url) && !is_mini_target_url(url) && env.is_some() {
        return "web";
    }
    if is_harness_target_url(url) {
        return "harness";
    }
    if is_mini_target_url(url) {
        return "mini";
    }
    "unknown"
}

const LOCAL_COMPOSE: &[&str] = &[
    "docker-compose.code.yml",
    "docker-compose.code.yaml",
    "docker-compose.strikeagent.yml",
    "docker-compose.strikeagent.yaml",
    "docker-compose.yml",
    "docker-compose.yaml",
];

pub fn has_local_compose_contract(code_dir: &Path) -> bool {
    let Some(env) = read_target_env(code_dir) else {
        return false;
    };
    if env
        .get("compose_project")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .is_empty()
    {
        return false;
    }
    let named = env
        .get("compose_file")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    if !named.is_empty() && exists_file(code_dir, named) {
        return true;
    }
    LOCAL_COMPOSE.iter().any(|name| exists_file(code_dir, name))
}

pub fn is_externally_managed_target(code_dir: &Path) -> bool {
    read_target_env_mode(code_dir) == "external" && !has_local_compose_contract(code_dir)
}

pub fn should_preserve_external_containers(code_dir: &Path) -> bool {
    read_target_env_mode(code_dir) == "external"
}

pub fn harness_dir(code_dir: &Path, env: Option<&Value>) -> PathBuf {
    let rel = env
        .and_then(|value| value.get("harness_dir"))
        .and_then(Value::as_str)
        .unwrap_or("_harness");
    let rel = rel.trim_start_matches(['/', '\\']);
    code_dir.join(rel)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir() -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("project-shape-{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_env(dir: &Path, contract: Value) {
        fs::write(
            dir.join("TARGET_ENV.json"),
            serde_json::to_string(&contract).unwrap(),
        )
        .unwrap();
    }

    #[test]
    fn compose_backed_external_is_not_pure_external() {
        let dir = temp_dir();
        fs::write(
            dir.join("docker-compose.strikeagent.yml"),
            "services:\n  app:\n    build: .\n",
        )
        .unwrap();
        write_env(
            &dir,
            serde_json::json!({
                "mode": "external", "url": "http://127.0.0.1:18001", "compose_project": "p_test",
                "compose_file": "docker-compose.strikeagent.yml", "build_provenance": "local-source"
            }),
        );
        assert_eq!(read_target_env_mode(&dir), "external");
        assert!(has_local_compose_contract(&dir));
        assert!(!is_externally_managed_target(&dir));
        assert!(should_preserve_external_containers(&dir));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn external_without_compose_stays_external() {
        let dir = temp_dir();
        write_env(
            &dir,
            serde_json::json!({"mode": "external", "url": "http://127.0.0.1:18001"}),
        );
        assert_eq!(read_target_env_mode(&dir), "external");
        assert!(!has_local_compose_contract(&dir));
        assert!(is_externally_managed_target(&dir));
        assert!(should_preserve_external_containers(&dir));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn mini_mode_and_missing_compose_file() {
        let dir = temp_dir();
        write_env(
            &dir,
            serde_json::json!({"mode": "mini", "url": "mini://local"}),
        );
        assert_eq!(read_target_env_mode(&dir), "mini");
        assert!(!has_local_compose_contract(&dir));
        write_env(
            &dir,
            serde_json::json!({
                "mode": "external", "url": "http://127.0.0.1:18001", "compose_project": "p_test",
                "compose_file": "docker-compose.strikeagent.yml"
            }),
        );
        assert!(!has_local_compose_contract(&dir));
        assert!(is_externally_managed_target(&dir));
        let _ = fs::remove_dir_all(dir);
    }
}

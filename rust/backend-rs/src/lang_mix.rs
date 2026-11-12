//! 与 `backend/src/langMix.ts` 的启发式和 JSON 换算对齐。不调用 github-linguist。

use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

pub const SCHEDULABLE: &[&str] = &[
    "java", "go", "python", "php", "jsts", "rust", "ruby", "csharp", "c", "cpp", "solidity",
];

fn ext_to_lang(ext: &str) -> Option<&'static str> {
    Some(match ext {
        ".php" => "php",
        ".py" => "python",
        ".go" => "go",
        ".java" => "java",
        ".rs" => "rust",
        ".rb" => "ruby",
        ".cs" => "csharp",
        ".js" | ".jsx" | ".mjs" | ".cjs" | ".ts" | ".tsx" | ".vue" => "jsts",
        ".c" | ".h" => "c",
        ".cpp" | ".cxx" | ".cc" | ".c++" | ".hpp" | ".hh" | ".hxx" | ".ipp" | ".tcc" => "cpp",
        ".sol" => "solidity",
        _ => return None,
    })
}

fn linguist_token(name: &str) -> Option<&'static str> {
    Some(match name {
        "Java" => "java",
        "Go" => "go",
        "Python" => "python",
        "PHP" => "php",
        "Rust" => "rust",
        "Ruby" => "ruby",
        "C#" => "csharp",
        "C" => "c",
        "C++" => "cpp",
        "Solidity" => "solidity",
        "JavaScript" | "TypeScript" | "Vue" | "Vue HTML" | "TSX" | "JSX" | "CoffeeScript" => "jsts",
        _ => return None,
    })
}

pub fn normalize_lang_token(raw: &str) -> Option<String> {
    let key = raw.trim().to_lowercase();
    if key.is_empty() {
        return None;
    }
    let mapped = match key.as_str() {
        "javascript" | "typescript" | "js" | "ts" | "node" | "nodejs" | "vue" | "jsx" | "tsx" => {
            "jsts"
        }
        "golang" => "go",
        "c#" | "c#/.net" | "dotnet" => "csharp",
        "c++" => "cpp",
        other => other,
    };
    if SCHEDULABLE.contains(&mapped) {
        Some(mapped.to_string())
    } else {
        None
    }
}

pub fn linguist_json_to_token_bytes(raw: &Value) -> BTreeMap<String, u64> {
    let mut bytes = BTreeMap::new();
    let Some(obj) = raw.as_object() else {
        return bytes;
    };
    for (name, info) in obj {
        let Some(token) = linguist_token(name) else {
            continue;
        };
        let size = info
            .get("size")
            .and_then(Value::as_u64)
            .or_else(|| info.get("size").and_then(Value::as_i64).map(|n| n as u64))
            .unwrap_or(0);
        if size == 0 {
            continue;
        }
        *bytes.entry(token.to_string()).or_insert(0) += size;
    }
    bytes
}

#[derive(Debug, Clone, PartialEq)]
pub struct LanguageMix {
    pub primary: Option<String>,
    pub secondaries: Vec<String>,
    pub ratios: BTreeMap<String, f64>,
    pub source: String,
    pub reason: Option<String>,
}

pub fn language_mix_from_pi_json(raw: &Value, secondary_threshold: f64) -> Option<LanguageMix> {
    let primary = normalize_lang_token(raw.get("primary").and_then(Value::as_str).unwrap_or(""))?;
    let mut ratios = BTreeMap::new();
    if let Some(obj) = raw.get("ratios").and_then(Value::as_object) {
        for (key, value) in obj {
            let Some(token) = normalize_lang_token(key) else {
                continue;
            };
            let Some(number) = value.as_f64() else {
                continue;
            };
            if number > 0.0 {
                ratios.insert(token, if number > 1.0 { number / 100.0 } else { number });
            }
        }
    }
    let total: f64 = ratios.values().sum();
    if total > 0.0 {
        for value in ratios.values_mut() {
            *value /= total;
        }
    } else {
        ratios.insert(primary.clone(), 1.0);
    }
    let secondaries = if let Some(list) = raw
        .get("secondaries")
        .and_then(Value::as_array)
        .filter(|list| !list.is_empty())
    {
        let mut seen = BTreeSet::new();
        list.iter()
            .filter_map(|item| normalize_lang_token(item.as_str().unwrap_or("")))
            .filter(|token| token != &primary && seen.insert(token.clone()))
            .collect()
    } else {
        let mut items: Vec<_> = ratios
            .iter()
            .filter(|(lang, ratio)| *lang != &primary && **ratio >= secondary_threshold)
            .map(|(lang, _)| lang.clone())
            .collect();
        items.sort_by(|a, b| {
            ratios[b]
                .partial_cmp(&ratios[a])
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        items
    };
    Some(LanguageMix {
        primary: Some(primary),
        secondaries,
        ratios,
        source: "pi".into(),
        reason: raw
            .get("reason")
            .and_then(Value::as_str)
            .map(str::to_string),
    })
}

pub fn should_skip_lang_scan_dir(name: &str) -> bool {
    if name.is_empty() || name.starts_with('.') {
        return true;
    }
    matches!(
        name,
        "node_modules"
            | "vendor"
            | "bower_components"
            | "jspm_packages"
            | "site-packages"
            | "venv"
            | "Pods"
            | "Carthage"
            | "dist"
            | "build"
            | "target"
            | "out"
            | "bin"
            | "obj"
            | "__pycache__"
            | "coverage"
            | "htmlcov"
            | ".turbo"
            | "storybook-static"
            | "static"
            | "wwwroot"
            | "staticfiles"
            | "collected_static"
            | "webroot"
            | "public"
            | "JSON"
            | "MD-Vulnerability"
            | "_ai_dedup"
            | "_code_verify"
            | "_regrade"
            | "_pipeline"
            | "_remote_verify"
    )
}

pub fn is_bundled_or_generated_source_file(file_name: &str) -> bool {
    let base = Path::new(file_name)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or(file_name);
    let lower = base.to_lowercase();
    regex::Regex::new(r"(?i)\.min\.(m?js|cjs)$")
        .unwrap()
        .is_match(&lower)
        || regex::Regex::new(r"(?i)\.(bundle|chunk|vendor)\.(m?js|cjs)$")
            .unwrap()
            .is_match(&lower)
        || regex::Regex::new(r"(?i)\.worker\.(m?js|cjs)$")
            .unwrap()
            .is_match(&lower)
        || regex::Regex::new(r"(?i)\.worker-[a-z0-9_-]+\.(m?js|cjs)$")
            .unwrap()
            .is_match(&lower)
        || regex::Regex::new(r"(?i)^(vendor|chunk|runtime|polyfills)[-.].+\.(m?js|cjs)$")
            .unwrap()
            .is_match(&lower)
        || regex::Regex::new(r"^.+-[a-zA-Z0-9_]{8,}\.(m?js|cjs)$")
            .unwrap()
            .is_match(base)
}

pub fn lang_mix_cache_path(code_dir: &Path) -> PathBuf {
    code_dir.join("_pipeline").join("lang_mix.json")
}

pub fn write_lang_mix_cache(code_dir: &Path, mix: &LanguageMix) {
    let file = lang_mix_cache_path(code_dir);
    if let Some(parent) = file.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let body = json!({
        "primary": mix.primary,
        "secondaries": mix.secondaries,
        "ratios": mix.ratios,
        "source": mix.source,
        "reason": mix.reason,
    });
    let _ = fs::write(
        file,
        serde_json::to_string_pretty(&body).unwrap_or_default() + "\n",
    );
}

pub fn read_lang_mix_cache(code_dir: &Path) -> Option<LanguageMix> {
    let raw: Value =
        serde_json::from_str(&fs::read_to_string(lang_mix_cache_path(code_dir)).ok()?).ok()?;
    let primary = normalize_lang_token(raw.get("primary").and_then(Value::as_str)?)?;
    let mut ratios = BTreeMap::new();
    if let Some(obj) = raw.get("ratios").and_then(Value::as_object) {
        for (key, value) in obj {
            let Some(token) = normalize_lang_token(key) else {
                continue;
            };
            let Some(number) = value.as_f64() else {
                continue;
            };
            if number > 0.0 {
                ratios.insert(token, if number > 1.0 { number / 100.0 } else { number });
            }
        }
    }
    let secondaries = raw
        .get("secondaries")
        .and_then(Value::as_array)
        .map(|list| {
            list.iter()
                .filter_map(|item| normalize_lang_token(item.as_str().unwrap_or("")))
                .filter(|token| token != &primary)
                .collect()
        })
        .unwrap_or_default();
    let source_raw = raw.get("source").and_then(Value::as_str)?;
    if !matches!(source_raw, "linguist" | "pi" | "claude") {
        return None;
    }
    let source = if source_raw == "claude" {
        "pi"
    } else {
        source_raw
    };
    Some(LanguageMix {
        primary: Some(primary.clone()),
        secondaries,
        ratios: if ratios.is_empty() {
            BTreeMap::from([(primary, 1.0)])
        } else {
            ratios
        },
        source: source.into(),
        reason: raw
            .get("reason")
            .and_then(Value::as_str)
            .map(str::to_string),
    })
}

pub fn detect_language_mix_heuristic(code_dir: &Path, secondary_threshold: f64) -> LanguageMix {
    let mut bytes: BTreeMap<String, u64> = BTreeMap::new();
    let mut stack = vec![code_dir.to_path_buf()];
    let mut scanned = 0u64;
    while let Some(cur) = stack.pop() {
        let Ok(entries) = fs::read_dir(&cur) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if entry.path().is_dir() {
                if !should_skip_lang_scan_dir(&name) {
                    stack.push(entry.path());
                }
                continue;
            }
            if !entry.path().is_file() || is_bundled_or_generated_source_file(&name) {
                continue;
            }
            let Some(lang) = ext_to_lang(
                &format!(
                    ".{}",
                    name.rsplit_once('.').map(|(_, ext)| ext).unwrap_or("")
                )
                .to_lowercase(),
            ) else {
                continue;
            };
            scanned += 1;
            if scanned > 200_000 {
                break;
            }
            if let Ok(meta) = entry.metadata() {
                *bytes.entry(lang.to_string()).or_insert(0) += meta.len();
            }
        }
    }
    mix_from_bytes(bytes, secondary_threshold, "heuristic")
}

fn mix_from_bytes(bytes: BTreeMap<String, u64>, threshold: f64, source: &str) -> LanguageMix {
    let total: u64 = bytes.values().sum();
    if total == 0 {
        return LanguageMix {
            primary: None,
            secondaries: Vec::new(),
            ratios: BTreeMap::new(),
            source: source.into(),
            reason: None,
        };
    }
    let ratios: BTreeMap<String, f64> = bytes
        .iter()
        .map(|(key, value)| (key.clone(), *value as f64 / total as f64))
        .collect();
    let mut sorted: Vec<_> = ratios.keys().cloned().collect();
    sorted.sort_by(|a, b| {
        ratios[b]
            .partial_cmp(&ratios[a])
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    let primary = sorted.first().cloned();
    let secondaries = sorted
        .into_iter()
        .skip(1)
        .filter(|lang| ratios[lang] >= threshold)
        .collect();
    LanguageMix {
        primary,
        secondaries,
        ratios,
        source: source.into(),
        reason: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skips_static_dirs_and_hashed_bundles() {
        assert!(should_skip_lang_scan_dir("static"));
        assert!(should_skip_lang_scan_dir("public"));
        assert!(!should_skip_lang_scan_dir("src"));
        assert!(is_bundled_or_generated_source_file("ts.worker-BH9nVgjN.js"));
        assert!(!is_bundled_or_generated_source_file("auth-store.ts"));
    }

    #[test]
    fn maps_linguist_and_pi_json() {
        let bytes = linguist_json_to_token_bytes(&serde_json::json!({
            "Java": {"size": 800}, "TypeScript": {"size": 100}, "JavaScript": {"size": 50}, "Shell": {"size": 50}, "HTML": {"size": 20}
        }));
        assert_eq!(bytes.get("java"), Some(&800));
        assert_eq!(bytes.get("jsts"), Some(&150));
        assert!(!bytes.contains_key("shell"));
        let mix = language_mix_from_pi_json(&serde_json::json!({"primary": "Java", "secondaries": ["TypeScript"], "ratios": {"Java": 70, "TypeScript": 30}}), 0.15).unwrap();
        assert_eq!(mix.primary.as_deref(), Some("java"));
        assert_eq!(mix.secondaries, vec!["jsts".to_string()]);
        assert!((mix.ratios["java"] - 0.7).abs() < 1e-9);
        let below = language_mix_from_pi_json(&serde_json::json!({"primary": "java", "secondaries": [], "ratios": {"java": 0.88, "jsts": 0.12}}), 0.15).unwrap();
        assert!(below.secondaries.is_empty());
        assert!(language_mix_from_pi_json(
            &serde_json::json!({"primary": "HTML", "ratios": {"HTML": 1}}),
            0.15
        )
        .is_none());
    }

    #[test]
    fn cache_maps_claude_and_rejects_heuristic() {
        let root = std::env::temp_dir().join(format!("langmix-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        write_lang_mix_cache(
            &root,
            &LanguageMix {
                primary: Some("java".into()),
                secondaries: vec![],
                ratios: BTreeMap::from([("java".into(), 1.0)]),
                source: "pi".into(),
                reason: None,
            },
        );
        assert_eq!(read_lang_mix_cache(&root).unwrap().source, "pi");
        fs::write(lang_mix_cache_path(&root), "{\"primary\":\"java\",\"secondaries\":[],\"ratios\":{\"java\":1},\"source\":\"claude\"}\n").unwrap();
        assert_eq!(read_lang_mix_cache(&root).unwrap().source, "pi");
        write_lang_mix_cache(
            &root,
            &LanguageMix {
                primary: Some("jsts".into()),
                secondaries: vec![],
                ratios: BTreeMap::from([("jsts".into(), 1.0)]),
                source: "heuristic".into(),
                reason: None,
            },
        );
        assert!(read_lang_mix_cache(&root).is_none());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn packaged_static_js_does_not_flip_a_java_project() {
        let root = std::env::temp_dir().join(format!("langmix-h-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let java = root.join("core/src/main/java");
        fs::create_dir_all(&java).unwrap();
        fs::write(java.join("A.java"), "x".repeat(50_000)).unwrap();
        fs::write(java.join("B.java"), "x".repeat(50_000)).unwrap();
        let stat = root.join("console/src/main/resources/static/js");
        fs::create_dir_all(&stat).unwrap();
        fs::write(stat.join("main.js"), "x".repeat(4_000_000)).unwrap();
        let mix = detect_language_mix_heuristic(&root, 0.15);
        assert_eq!(mix.primary.as_deref(), Some("java"));
        assert_eq!(mix.source, "heuristic");
        let _ = fs::remove_dir_all(root);
    }
}

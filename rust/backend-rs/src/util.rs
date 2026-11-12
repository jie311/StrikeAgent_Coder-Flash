//! 与 `backend/src/util.ts` 对齐。`newId` 取 UUID 去横线后的前 16 位；`placeholderLabel` 是「前缀-四位 36 进制」。

use regex::Regex;
use serde_json::Value;
use std::sync::LazyLock;
use std::time::{SystemTime, UNIX_EPOCH};

static VERSION_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)v?(\d+\.\d+(?:\.\d+)*(?:[-.](?:alpha|beta|rc|pre|preview|dev|snapshot)[0-9a-z.]*)?)",
    )
    .expect("version regex")
});

static ARCHIVE_EXT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\.(zip|rar|tar|gz|tgz|tar\.gz|7z)$").expect("ext"));

pub fn new_id(prefix: &str) -> String {
    let id = uuid::Uuid::new_v4().simple().to_string();
    format!("{prefix}{}", &id[..16])
}

pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|dur| dur.as_millis() as i64)
        .unwrap_or(0)
}

pub fn placeholder_label(prefix: &str) -> String {
    const ALPHABET: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyz";
    let bytes = uuid::Uuid::new_v4().into_bytes();
    let suffix: String = bytes
        .iter()
        .take(4)
        .map(|byte| ALPHABET[(*byte as usize) % ALPHABET.len()] as char)
        .collect();
    format!("{prefix}-{suffix}")
}

pub fn version_from_name(name: &str) -> Option<String> {
    if name.is_empty() {
        return None;
    }
    let base = ARCHIVE_EXT_RE.replace(name, "");
    VERSION_RE
        .captures(&base)
        .and_then(|caps| caps.get(1).map(|m| m.as_str().to_string()))
}

pub fn system_name_from_name(name: &str) -> Option<String> {
    if name.is_empty() {
        return None;
    }
    let mut base = ARCHIVE_EXT_RE.replace(name, "").to_string();
    if let Some(version) = version_from_name(&base) {
        if let Some(idx) = base.find(&version) {
            if idx > 0 {
                base = base[..idx].to_string();
            }
        }
    }
    let trailing = Regex::new(r"[-_.\s(]+$").unwrap();
    let trailing_v = Regex::new(r"(?i)[-_]v$").unwrap();
    let copy_no = Regex::new(r"[-_\s]\d+$").unwrap();
    base = trailing.replace(&base, "").to_string();
    base = trailing_v.replace(&base, "").to_string();
    base = copy_no.replace(&base, "").to_string();
    let base = base.trim();
    if base.is_empty() {
        None
    } else {
        Some(base.to_string())
    }
}

pub fn repo_name_from_url(url: &str) -> String {
    let clean = url.trim().trim_end_matches('/').trim_end_matches(".git");
    clean
        .split('/')
        .filter(|part| !part.is_empty())
        .next_back()
        .unwrap_or("repo")
        .to_string()
}

pub fn normalize_taint_chain(raw: &Value) -> String {
    match raw {
        Value::Null => String::new(),
        Value::String(text) => {
            if text.contains("[object Object]") {
                String::new()
            } else {
                text.clone()
            }
        }
        Value::Array(items) => items
            .iter()
            .enumerate()
            .map(|(index, item)| format_taint_item(index, item))
            .collect::<Vec<_>>()
            .join("\n"),
        Value::Object(_) => serde_json::to_string_pretty(raw).unwrap_or_default(),
        other => other.to_string(),
    }
}

fn format_taint_item(index: usize, item: &Value) -> String {
    match item {
        Value::String(text) => format!("{}. {text}", index + 1),
        Value::Object(obj) => {
            let mut parts = Vec::new();
            for key in ["file", "file_path"] {
                if let Some(Value::String(text)) = obj.get(key) {
                    if !text.is_empty() {
                        parts.push(text.clone());
                        break;
                    }
                }
            }
            if let Some(line) = obj.get("line").filter(|v| !v.is_null()) {
                parts.push(format!("L{line}"));
            }
            for key in ["function", "func"] {
                if let Some(Value::String(text)) = obj.get(key) {
                    if !text.is_empty() {
                        parts.push(text.clone());
                        break;
                    }
                }
            }
            for key in ["description", "detail", "code", "snippet", "action"] {
                if let Some(value) = obj.get(key) {
                    let text = match value {
                        Value::String(text) => text.clone(),
                        Value::Null => String::new(),
                        other => other.to_string(),
                    };
                    if !text.is_empty() && text != "null" {
                        parts.push(text);
                        break;
                    }
                }
            }
            format!("{}. {}", index + 1, parts.join(" · "))
        }
        other => format!("{}. {other}", index + 1),
    }
}

pub fn content_disposition_attachment(name: &str, ext: &str) -> String {
    let mut stem: String = name
        .chars()
        .map(|ch| {
            if is_disposition_stem_char(ch) {
                ch
            } else {
                '_'
            }
        })
        .collect();
    stem = stem.trim_matches('_').chars().take(80).collect();
    if name.trim().is_empty() {
        stem.clear();
    }
    let base = if stem.is_empty() {
        "report".to_string()
    } else {
        stem
    };
    let ext = ext.trim_start_matches('.');
    let filename = if ext.is_empty() {
        base
    } else {
        format!("{base}.{ext}")
    };
    let mut ascii: String = filename
        .chars()
        .map(|ch| {
            let code = ch as u32;
            if (0x20..0x7F).contains(&code) && ch != '"' {
                ch
            } else {
                '_'
            }
        })
        .collect();
    if ascii.is_empty() {
        ascii = format!("report.{}", if ext.is_empty() { "bin" } else { ext });
    }
    format!(
        "attachment; filename=\"{ascii}\"; filename*=UTF-8''{}",
        encode_uri_component(&filename)
    )
}

fn is_disposition_stem_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric()
        || ch == '_'
        || ch == '.'
        || ch == '-'
        || ('\u{4e00}'..='\u{9fff}').contains(&ch)
}

fn encode_uri_component(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z'
            | b'a'..=b'z'
            | b'0'..=b'9'
            | b'-'
            | b'_'
            | b'.'
            | b'!'
            | b'~'
            | b'*'
            | b'\''
            | b'('
            | b')' => {
                out.push(byte as char);
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_versions_and_system_names_from_archives() {
        assert_eq!(
            version_from_name("grav-1.8.0-beta.29-1(1).zip").as_deref(),
            Some("1.8.0-beta.29")
        );
        assert_eq!(
            version_from_name("wordpress-6.4.2.zip").as_deref(),
            Some("6.4.2")
        );
        assert_eq!(version_from_name("").as_deref(), None);
        assert_eq!(
            system_name_from_name("grav-1.8.0-beta.29-1(1).zip").as_deref(),
            Some("grav")
        );
        assert_eq!(
            system_name_from_name("wordpress-6.4.2.zip").as_deref(),
            Some("wordpress")
        );
    }

    #[test]
    fn repo_name_comes_from_the_last_path_segment() {
        assert_eq!(repo_name_from_url("https://github.com/owner/repo"), "repo");
        assert_eq!(
            repo_name_from_url("https://github.com/owner/repo.git"),
            "repo"
        );
    }

    #[test]
    fn taint_chain_objects_stay_readable() {
        let raw = json!([
            {"file": "a.php", "line": 12, "function": "run", "description": "sink"}
        ]);
        assert_eq!(normalize_taint_chain(&raw), "1. a.php · L12 · run · sink");
        assert_eq!(normalize_taint_chain(&json!("a [object Object] b")), "");
    }

    #[test]
    fn content_disposition_keeps_chinese_filename_star() {
        let header = content_disposition_attachment("审计报告", "md");
        assert!(header.contains("filename*=UTF-8''"));
        assert!(header.contains("%E5%AE%A1%E8%AE%A1%E6%8A%A5%E5%91%8A.md"));
    }
}

//! 与 `backend/src/textEncoding.ts` 对齐。UTF-8 优先，非法时回退 GB18030，并修复
//! JSON 字符串里的裸控制字符和多余反斜杠。

use encoding_rs::GB18030;
use serde_json::Value;
use std::fs;
use std::path::Path;

pub fn decode_json_artifact(buffer: &[u8]) -> String {
    let utf8 = String::from_utf8_lossy(buffer);
    if !utf8.contains('\u{FFFD}') {
        return utf8.into_owned();
    }
    let (decoded, _, had_errors) = GB18030.decode(buffer);
    if !had_errors && !decoded.is_empty() && !decoded.contains('\u{FFFD}') {
        return decoded.into_owned();
    }
    utf8.into_owned()
}

pub fn read_json_artifact_text(file: impl AsRef<Path>) -> std::io::Result<String> {
    let bytes = fs::read(file)?;
    Ok(decode_json_artifact(&bytes).trim().to_string())
}

pub fn parse_json_artifact(text: &str) -> Result<Value, String> {
    match serde_json::from_str::<Value>(text) {
        Ok(value) => Ok(value),
        Err(initial) => {
            let repaired = repair_json_text(text);
            if repaired == text {
                return Err(initial.to_string());
            }
            serde_json::from_str(&repaired).map_err(|err| err.to_string())
        }
    }
}

fn repair_json_text(text: &str) -> String {
    let mut repaired = String::new();
    let mut in_string = false;
    let mut escaped = false;
    for char in text.chars() {
        if in_string && char < ' ' {
            let code = char as u32;
            repaired.push_str(match code {
                0x08 => "\\b",
                0x09 => "\\t",
                0x0a => "\\n",
                0x0c => "\\f",
                0x0d => "\\r",
                _ => {
                    repaired.push_str(&format!("\\u{code:04x}"));
                    continue;
                }
            });
            continue;
        }
        if in_string && escaped {
            if !"\"\\/bfnrtu".contains(char) {
                repaired.push('\\');
            }
            repaired.push(char);
            escaped = false;
            continue;
        }
        repaired.push(char);
        if in_string && char == '\\' {
            escaped = true;
        } else if char == '"' {
            in_string = !in_string;
        }
    }
    repaired
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_valid_utf8_json_artifact_text_unchanged() {
        let input = "{\"title\":\"中文\"}".as_bytes();
        assert_eq!(decode_json_artifact(input), "{\"title\":\"中文\"}");
    }

    #[test]
    fn recovers_gb18030_chinese_json() {
        let mut input = b"{\"title\":\"".to_vec();
        input.extend_from_slice(&[0xd6, 0xd0, 0xce, 0xc4]);
        input.extend_from_slice(b"\"}");
        let decoded = decode_json_artifact(&input);
        assert_eq!(decoded, "{\"title\":\"中文\"}");
        let parsed: Value = serde_json::from_str(&decoded).unwrap();
        assert_eq!(parsed["title"], "中文");
    }

    #[test]
    fn repairs_literal_newlines_inside_an_agent_json_string() {
        let raw = "{\"name\":\"chain\",\"detail\":\"first line\nsecond line\"}";
        let parsed = parse_json_artifact(raw).unwrap();
        assert_eq!(parsed["name"], "chain");
        assert_eq!(parsed["detail"], "first line\nsecond line");
    }

    #[test]
    fn repairs_stray_backslashes_in_a_pasted_evidence_string() {
        let raw = "{\"code\":\"$value = \\$this->field;\"}";
        let parsed = parse_json_artifact(raw).unwrap();
        assert_eq!(parsed["code"], "$value = \\$this->field;");
    }
}

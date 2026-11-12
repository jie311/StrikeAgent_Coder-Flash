//! 与 `backend/src/streamParser.ts` 对齐。

use regex::Regex;
use serde_json::Value;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedEvent {
    pub kind: String,
    pub agent: String,
    pub tool: String,
    pub text: String,
}

fn event(kind: &str, agent: &str, tool: &str, text: impl Into<String>) -> NormalizedEvent {
    NormalizedEvent {
        kind: kind.into(),
        agent: agent.into(),
        tool: tool.into(),
        text: text.into(),
    }
}

fn map_pi_tool(name: &str) -> String {
    let key = name.to_lowercase();
    match key.as_str() {
        "bash" => "Bash".into(),
        "read" => "Read".into(),
        "write" => "Write".into(),
        "edit" => "Edit".into(),
        "grep" => "Grep".into(),
        "find" => "Glob".into(),
        "ls" => "Bash".into(),
        _ if name.is_empty() => "tool".into(),
        _ => name.to_string(),
    }
}

fn summarize_input(name: &str, input: &Value) -> String {
    if input.is_null() {
        return String::new();
    }
    let pick = |keys: &[&str]| {
        keys.iter()
            .find_map(|key| input.get(*key).and_then(Value::as_str).map(str::to_string))
            .unwrap_or_default()
    };
    match name {
        "Read" | "Write" | "Edit" => pick(&["file_path", "path"]),
        "Glob" => pick(&["pattern", "path"]),
        "Grep" => pick(&["pattern"]),
        "Bash" => pick(&["command"]),
        "Task" => pick(&["description", "prompt"]),
        "Skill" => pick(&["skill", "command"]),
        _ => {
            let text = serde_json::to_string(input).unwrap_or_default();
            if text.chars().count() > 160 {
                format!("{}…", text.chars().take(160).collect::<String>())
            } else {
                text
            }
        }
    }
}

pub fn subagent_label(input: &Value) -> String {
    if let Some(desc) = input
        .get("description")
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty())
    {
        return desc.to_string();
    }
    if let Some(kind) = input
        .get("subagent_type")
        .and_then(Value::as_str)
        .filter(|text| *text != "general-purpose" && !text.is_empty())
    {
        return kind.to_string();
    }
    "子智能体".into()
}

pub fn try_extract_structured(text: &str) -> Option<Value> {
    if text.is_empty() {
        return None;
    }
    let try_parse = |chunk: &str| {
        serde_json::from_str::<Value>(chunk.trim())
            .ok()
            .filter(|value| value.is_object())
    };
    if let Some(parsed) = try_parse(text).filter(looks_structured) {
        return Some(parsed);
    }
    if let Some(caps) = Regex::new(r"(?i)```(?:json)?\s*([\s\S]*?)```")
        .unwrap()
        .captures(text)
    {
        if let Some(parsed) = try_parse(caps.get(1).unwrap().as_str()).filter(looks_structured) {
            return Some(parsed);
        }
    }
    for key in [
        "\"vulnerabilities\"",
        "\"exploits\"",
        "\"ratings\"",
        "\"results\"",
        "\"duplicate_groups\"",
        "\"has_web\"",
    ] {
        let Some(idx) = text.find(key) else { continue };
        let Some(start) = text[..idx].rfind('{') else {
            continue;
        };
        let bytes = text.as_bytes();
        let mut end = text.len();
        while end > start {
            if bytes[end - 1] == b'}' {
                if let Some(parsed) = try_parse(&text[start..end]).filter(looks_structured) {
                    return Some(parsed);
                }
            }
            end -= 1;
        }
    }
    None
}

fn looks_structured(value: &Value) -> bool {
    value.get("vulnerabilities").is_some_and(Value::is_array)
        || value.get("exploits").is_some_and(Value::is_array)
        || value.get("ratings").is_some_and(Value::is_array)
        || value.get("results").is_some_and(Value::is_array)
        || value.get("duplicate_groups").is_some_and(Value::is_array)
        || value.get("has_web").is_some_and(Value::is_boolean)
        || value.get("has_registration").is_some_and(Value::is_boolean)
}

fn pi_type(kind: &str) -> bool {
    matches!(
        kind,
        "session"
            | "agent_start"
            | "agent_end"
            | "turn_start"
            | "turn_end"
            | "message_start"
            | "message_update"
            | "message_end"
            | "tool_execution_start"
            | "tool_execution_update"
            | "tool_execution_end"
            | "queue_update"
            | "compaction_start"
            | "compaction_end"
    )
}

pub fn extract_assistant_text(message: &Value) -> String {
    if message.is_null() {
        return String::new();
    }
    match message.get("content") {
        Some(Value::String(text)) => text.clone(),
        Some(Value::Array(parts)) => {
            let mut out = Vec::new();
            for part in parts {
                if let Some(text) = part.as_str() {
                    out.push(text.to_string());
                } else if part.get("type").and_then(Value::as_str) == Some("text") {
                    if let Some(text) = part.get("text").and_then(Value::as_str) {
                        if !text.is_empty() {
                            out.push(text.to_string());
                        }
                    }
                } else if let Some(text) = part.get("text").and_then(Value::as_str) {
                    out.push(text.to_string());
                }
            }
            out.join("")
        }
        _ => message.get("text").and_then(Value::as_str).unwrap_or("").to_string(),
    }
}

pub fn extract_vulnerabilities(result_text: &str) -> Value {
    let parsed = try_extract_structured(result_text);
    if let Some(parsed) = parsed {
        if parsed.get("vulnerabilities").is_some_and(Value::is_array) {
            return serde_json::json!({
                "summary": parsed.get("summary").and_then(Value::as_str).unwrap_or(""),
                "vulnerabilities": parsed.get("vulnerabilities").cloned().unwrap_or(Value::Array(vec![])),
            });
        }
    }
    serde_json::json!({"summary": "", "vulnerabilities": []})
}

pub fn parse_stream_object(obj: &Value, context_agent: Option<&str>) -> Vec<NormalizedEvent> {
    if !obj.is_object() {
        return Vec::new();
    }
    let kind = obj.get("type").and_then(Value::as_str).unwrap_or("");
    let who = context_agent.unwrap_or("主控");
    if pi_type(kind) {
        return parse_pi(obj, who);
    }
    let mut events = Vec::new();
    if kind == "system" {
        match obj.get("subtype").and_then(Value::as_str).unwrap_or("") {
            "init" => events.push(event(
                "system",
                "主控",
                "",
                "审计会话已初始化，主控智能体启动",
            )),
            "task_started" => events.push(event(
                "agent_start",
                &subagent_label(obj),
                "Agent",
                obj.get("description").and_then(Value::as_str).unwrap_or(""),
            )),
            "task_completed" => events.push(event(
                "tool_result",
                context_agent.unwrap_or(&subagent_label(obj)),
                "",
                "子智能体任务完成",
            )),
            _ => {}
        }
        return events;
    }
    if kind == "result" {
        events.push(event(
            "result",
            "主控",
            "",
            if obj
                .get("is_error")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                "审计异常结束"
            } else {
                "审计完成"
            },
        ));
    }
    events
}

fn parse_pi(obj: &Value, who: &str) -> Vec<NormalizedEvent> {
    let kind = obj.get("type").and_then(Value::as_str).unwrap_or("");
    if kind == "session" {
        return vec![event(
            "system",
            "主控",
            "",
            "审计会话已启动，主控智能体就绪",
        )];
    }
    if kind == "agent_start" {
        return vec![event("system", "主控", "", "会话已启动")];
    }
    if kind == "message_update" {
        let ev = obj
            .get("assistantMessageEvent")
            .or_else(|| obj.get("event"))
            .cloned()
            .unwrap_or(Value::Null);
        if ev.get("type").and_then(Value::as_str) == Some("text_delta") {
            let delta = ev
                .get("delta")
                .and_then(Value::as_str)
                .or_else(|| {
                    ev.get("delta")
                        .and_then(|value| value.get("text"))
                        .and_then(Value::as_str)
                })
                .or_else(|| ev.get("text").and_then(Value::as_str))
                .unwrap_or("");
            if !delta.is_empty() {
                return vec![event("delta", who, "", delta)];
            }
        }
    }
    if kind == "tool_execution_start" {
        let name = map_pi_tool(
            obj.get("toolName")
                .or_else(|| obj.get("tool_name"))
                .and_then(Value::as_str)
                .unwrap_or(""),
        );
        let input = obj
            .get("args")
            .or_else(|| obj.get("arguments"))
            .cloned()
            .unwrap_or(Value::Null);
        return vec![event(
            "tool_use",
            who,
            &name,
            summarize_input(&name, &input),
        )];
    }
    if kind == "agent_end" {
        return vec![event("result", "主控", "", "审计完成")];
    }
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn maps_pi_session_tools_and_structured_json() {
        assert_eq!(
            parse_stream_object(&json!({"type": "session"}), None)[0].kind,
            "system"
        );
        let start = parse_stream_object(&json!({"type": "agent_start"}), None);
        assert_eq!(start[0].kind, "system");
        assert!(start[0].text.contains("会话已启动"));
        let bash = parse_stream_object(
            &json!({"type": "tool_execution_start", "toolName": "bash", "args": {"command": "ls -la"}}),
            None,
        );
        assert_eq!(bash[0].kind, "tool_use");
        assert_eq!(bash[0].tool, "Bash");
        assert_eq!(bash[0].text, "ls -la");
        let read = parse_stream_object(
            &json!({"type": "tool_execution_start", "toolName": "read", "args": {"path": "/tmp/a.ts"}}),
            None,
        );
        assert_eq!(read[0].tool, "Read");
        assert_eq!(read[0].text, "/tmp/a.ts");
        let delta = parse_stream_object(
            &json!({"type": "message_update", "assistantMessageEvent": {"type": "text_delta", "delta": "hello"}}),
            None,
        );
        assert_eq!(delta[0].kind, "delta");
        assert_eq!(delta[0].text, "hello");
        assert_eq!(
            parse_stream_object(&json!({"type": "agent_end"}), None)[0].kind,
            "result"
        );
        let obj = try_extract_structured(
            "前言\n```json\n{\"vulnerabilities\":[{\"title\":\"x\"}]}\n```\n",
        )
        .unwrap();
        assert_eq!(obj["vulnerabilities"][0]["title"], "x");
    }
}

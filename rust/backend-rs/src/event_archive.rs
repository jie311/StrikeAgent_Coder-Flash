//! 与 `backend/src/eventArchive.ts` 的 gzip JSONL 编解码对齐。不写 `backend/data`。

use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchivedEvent {
    pub id: String,
    pub project_id: String,
    pub ts: i64,
    pub kind: String,
    pub agent: String,
    pub tool: String,
    pub text: String,
    pub raw: String,
    pub phase: String,
}

pub struct EncodedArchive {
    pub jsonl: String,
    pub gzip: Vec<u8>,
    pub sha256: String,
}

pub fn encode_event_archive(events: &[ArchivedEvent]) -> EncodedArchive {
    let mut jsonl = events
        .iter()
        .map(|event| serde_json::to_string(event).unwrap_or_default())
        .collect::<Vec<_>>()
        .join("\n");
    if !events.is_empty() {
        jsonl.push('\n');
    }
    let sha256 = hex::encode(Sha256::digest(jsonl.as_bytes()));
    let mut encoder = GzEncoder::new(Vec::new(), Compression::new(1));
    encoder.write_all(jsonl.as_bytes()).ok();
    let gzip = encoder.finish().unwrap_or_default();
    EncodedArchive {
        jsonl,
        gzip,
        sha256,
    }
}

pub fn decode_event_archive(buffer: &[u8]) -> Result<Vec<ArchivedEvent>, String> {
    let mut decoder = GzDecoder::new(buffer);
    let mut text = String::new();
    decoder
        .read_to_string(&mut text)
        .map_err(|err| err.to_string())?;
    let mut events = Vec::new();
    for line in text.split('\n') {
        if line.trim().is_empty() {
            continue;
        }
        events.push(serde_json::from_str(line).map_err(|err| err.to_string())?);
    }
    Ok(events)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gzip_jsonl_round_trips_without_losing_fields() {
        let rows = vec![
            ArchivedEvent {
                id: "e_1".into(),
                project_id: "p_test".into(),
                ts: 1,
                kind: "system".into(),
                agent: "主控".into(),
                tool: String::new(),
                text: "开始".into(),
                raw: String::new(),
                phase: "audit".into(),
            },
            ArchivedEvent {
                id: "e_2".into(),
                project_id: "p_test".into(),
                ts: 2,
                kind: "result".into(),
                agent: "主控".into(),
                tool: String::new(),
                text: "完成".into(),
                raw: String::new(),
                phase: "verify".into(),
            },
        ];
        let encoded = encode_event_archive(&rows);
        assert_eq!(decode_event_archive(&encoded.gzip).unwrap(), rows);
        assert_eq!(
            encoded.sha256,
            hex::encode(Sha256::digest(encoded.jsonl.as_bytes()))
        );
    }
}

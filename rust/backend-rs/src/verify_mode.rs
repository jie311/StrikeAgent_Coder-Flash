//! 与 `backend/src/verifyMode.ts` 的纯解析对齐。读库的 `verifyRuntime(projectId)` 不在此模块。

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyRuntime {
    Full,
    None,
}

impl VerifyRuntime {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::None => "none",
        }
    }
}

/// 历史值 mini 一律视为完整靶机。
pub fn parse_verify_runtime(raw: &str) -> Option<VerifyRuntime> {
    match raw.trim().to_lowercase().as_str() {
        "mini" | "full" => Some(VerifyRuntime::Full),
        "none" => Some(VerifyRuntime::None),
        _ => None,
    }
}

#[derive(Debug, Clone, Default)]
pub struct VerifyRuntimeInput<'a> {
    pub opt_verify_runtime: Option<&'a str>,
    pub opt_auto_verify: Option<i64>,
    pub global_runtime: &'a str,
    pub global_auto_verify: &'a str,
}

pub fn resolve_verify_runtime(opts: VerifyRuntimeInput<'_>) -> VerifyRuntime {
    if let Some(parsed) = opts.opt_verify_runtime.and_then(parse_verify_runtime) {
        return parsed;
    }
    if opts.opt_auto_verify == Some(1) {
        return VerifyRuntime::Full;
    }
    if opts.opt_auto_verify == Some(0) {
        return VerifyRuntime::None;
    }
    if let Some(global) = parse_verify_runtime(opts.global_runtime) {
        return global;
    }
    let auto = opts.global_auto_verify.trim().to_lowercase();
    if auto == "1" || auto == "true" {
        VerifyRuntime::Full
    } else {
        VerifyRuntime::None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mini_maps_to_full_and_only_full_or_none_are_accepted() {
        assert_eq!(parse_verify_runtime("mini"), Some(VerifyRuntime::Full));
        assert_eq!(parse_verify_runtime("FULL"), Some(VerifyRuntime::Full));
        assert_eq!(parse_verify_runtime("none"), Some(VerifyRuntime::None));
        assert_eq!(parse_verify_runtime(""), None);
        assert_eq!(parse_verify_runtime("compose"), None);
    }

    #[test]
    fn written_column_beats_legacy_auto_verify() {
        assert_eq!(
            resolve_verify_runtime(VerifyRuntimeInput {
                opt_verify_runtime: Some("mini"),
                opt_auto_verify: Some(1),
                ..VerifyRuntimeInput::default()
            }),
            VerifyRuntime::Full
        );
        assert_eq!(
            resolve_verify_runtime(VerifyRuntimeInput {
                opt_verify_runtime: Some("full"),
                opt_auto_verify: Some(0),
                ..VerifyRuntimeInput::default()
            }),
            VerifyRuntime::Full
        );
        assert_eq!(
            resolve_verify_runtime(VerifyRuntimeInput {
                opt_verify_runtime: Some("none"),
                opt_auto_verify: Some(1),
                ..VerifyRuntimeInput::default()
            }),
            VerifyRuntime::None
        );
    }

    #[test]
    fn empty_column_follows_auto_verify_then_globals() {
        assert_eq!(
            resolve_verify_runtime(VerifyRuntimeInput {
                opt_auto_verify: Some(1),
                ..VerifyRuntimeInput::default()
            }),
            VerifyRuntime::Full
        );
        assert_eq!(
            resolve_verify_runtime(VerifyRuntimeInput {
                opt_auto_verify: Some(0),
                ..VerifyRuntimeInput::default()
            }),
            VerifyRuntime::None
        );
        assert_eq!(
            resolve_verify_runtime(VerifyRuntimeInput {
                global_runtime: "mini",
                global_auto_verify: "1",
                ..VerifyRuntimeInput::default()
            }),
            VerifyRuntime::Full
        );
        assert_eq!(
            resolve_verify_runtime(VerifyRuntimeInput {
                global_auto_verify: "1",
                ..VerifyRuntimeInput::default()
            }),
            VerifyRuntime::Full
        );
        assert_eq!(
            resolve_verify_runtime(VerifyRuntimeInput {
                global_auto_verify: "0",
                ..VerifyRuntimeInput::default()
            }),
            VerifyRuntime::None
        );
    }
}

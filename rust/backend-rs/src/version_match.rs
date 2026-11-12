//! 与 `backend/src/targetProvenance.ts` 的版本比较对齐。不读库、不扫工作区。

pub fn normalize_version_token(raw: &str) -> String {
    let trimmed = raw
        .trim()
        .chars()
        .filter(|ch| !ch.is_whitespace())
        .collect::<String>();
    let rest = if trimmed.len() >= 2 {
        let mut chars = trimmed.chars();
        let first = chars.next().unwrap();
        let second = chars.clone().next().unwrap_or('\0');
        if first.eq_ignore_ascii_case(&'v') && second.is_ascii_digit() {
            chars.collect()
        } else {
            trimmed
        }
    } else {
        trimmed
    };
    rest.to_lowercase()
}

pub fn versions_match(left_raw: &str, right_raw: &str) -> bool {
    let left = normalize_version_token(left_raw);
    let right = normalize_version_token(right_raw);
    if left.is_empty() || right.is_empty() {
        return false;
    }
    if left == right {
        return true;
    }
    let hex = |value: &str| value.chars().all(|ch| ch.is_ascii_hexdigit());
    if !hex(&left) || !hex(&right) {
        return false;
    }
    let (short, long) = if left.len() <= right.len() {
        (&left, &right)
    } else {
        (&right, &left)
    };
    short.len() >= 7 && long.starts_with(short.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_leading_v_and_lowercases() {
        assert_eq!(normalize_version_token("v4.8.2"), "4.8.2");
        assert_eq!(normalize_version_token("V3.10.1"), "3.10.1");
        assert_eq!(normalize_version_token(" 2.18.1-rc1 "), "2.18.1-rc1");
    }

    #[test]
    fn matches_exact_versions_and_sha_prefixes() {
        assert!(versions_match("v4.8.2", "4.8.2"));
        assert!(versions_match("d59a618", "d59a618abc"));
        assert!(!versions_match("3.10.1", "3.5.0"));
        assert!(!versions_match("2.18.1-rc1", "2.18.1"));
        assert!(!versions_match("", "1.0"));
    }
}

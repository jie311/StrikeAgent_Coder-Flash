//! 与 `backend/src/auditPathGuard.ts` 对齐：拒绝长 sleep 和源码树外检索。

use regex::Regex;
use std::collections::HashMap;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::{LazyLock, Mutex};

const SLEEP_WAIT_SECONDS: f64 = 10.0;
const PASS_THROUGH: &[&str] = &["/dev/null", "/dev/stdin", "/dev/stdout", "/dev/stderr"];
const WRAPPED: &[&str] = &[
    "find", "grep", "egrep", "fgrep", "rgrep", "rg", "ag", "fd", "locate", "mlocate", "sleep",
];

static SLEEP_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\bsleep(?:\s+|.*?bin/sleep\s+)(\d+(?:\.\d+)?)\b").unwrap());

fn strip_quotes(token: &str) -> String {
    token.trim_matches(|ch| ch == '\'' || ch == '"').to_string()
}

fn resolve_lexical(path: &str) -> PathBuf {
    let mut out = PathBuf::new();
    for component in Path::new(path).components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn looks_like_abs(token: &str) -> bool {
    let token = strip_quotes(token);
    if PASS_THROUGH.contains(&token.as_str()) {
        return false;
    }
    if token == "/" {
        return true;
    }
    token.starts_with('/') && !token.contains("://")
}

fn is_inside_root(abs_path: &str, root: &str) -> bool {
    let resolved = resolve_lexical(abs_path);
    let base = resolve_lexical(root);
    resolved == base || resolved.starts_with(&base)
}

pub fn sleep_wait_reason(command: &str) -> Option<String> {
    for caps in SLEEP_RE.captures_iter(command) {
        if caps
            .get(1)
            .and_then(|item| item.as_str().parse::<f64>().ok())
            .unwrap_or(0.0)
            >= SLEEP_WAIT_SECONDS
        {
            return Some(format!(
                "禁止 sleep {}s 等待其它专项或 JSON 落盘；后端会等各路结束",
                caps.get(1).unwrap().as_str()
            ));
        }
    }
    None
}

pub fn out_of_tree_search_reason(command: &str, root: &str) -> Option<String> {
    if root.is_empty() {
        return None;
    }
    for token in command
        .split_whitespace()
        .map(strip_quotes)
        .filter(|token| !token.is_empty())
    {
        if !looks_like_abs(&token) || is_inside_root(&token, root) {
            continue;
        }
        return Some(format!(
            "禁止在源码目录外检索（命中路径 {token}）。只允许在 {root} 内 find/grep"
        ));
    }
    None
}

pub fn forbidden_audit_shell_reason(command: &str, root: &str) -> Option<String> {
    sleep_wait_reason(command).or_else(|| out_of_tree_search_reason(command, root))
}

fn real_bin(name: &str) -> Option<PathBuf> {
    let bin = match name {
        "egrep" | "fgrep" | "rgrep" => "grep",
        "mlocate" => "locate",
        other => other,
    };
    ["/usr/bin", "/bin", "/usr/local/bin"]
        .iter()
        .map(|dir| Path::new(dir).join(bin))
        .find(|path| path.is_file())
}

const WRAPPER: &str = r#"#!/usr/bin/env bash
set -euo pipefail
cmd="$(basename "$0")"
root="${STRIKEAGENT_AUDIT_ROOT:-}"
refuse() { echo "[StrikeAgent] $1" >&2; exit 2; }

if [[ "$cmd" == "sleep" ]]; then
  n="${1:-0}"
  if [[ "$n" =~ ^[0-9]+([.][0-9]+)?$ ]]; then
    int="${n%%.*}"
    if (( int >= 10 )); then
      refuse "禁止 sleep ${n}s 等待其它专项或 JSON 落盘。后端会等各路结束，请立刻结束本会话或继续在源码目录内审计。"
    fi
  fi
  exec "${STRIKEAGENT_REAL_SLEEP:-/bin/sleep}" "$@"
fi

if [[ "$cmd" == "locate" || "$cmd" == "mlocate" ]]; then
  refuse "禁止 locate。只允许在源码目录内 Grep/Glob/find。"
fi

if [[ -n "$root" ]]; then
  for arg in "$@"; do
    case "$arg" in
      /dev/null|/dev/stdin|/dev/stdout|/dev/stderr) continue ;;
      /*)
        case "$arg" in
          "$root"|"$root"/*) ;;
          *)
            refuse "禁止在源码目录外检索（命中路径 ${arg}）。请在 ${root} 内使用相对路径。"
            ;;
        esac
        ;;
    esac
  done
fi

case "$cmd" in
  find) exec "${STRIKEAGENT_REAL_FIND:-/usr/bin/find}" "$@" ;;
  grep|egrep|fgrep|rgrep) exec "${STRIKEAGENT_REAL_GREP:-/usr/bin/grep}" "$@" ;;
  rg) exec "${STRIKEAGENT_REAL_RG:-/usr/bin/rg}" "$@" ;;
  ag) exec "${STRIKEAGENT_REAL_AG:-/usr/bin/ag}" "$@" ;;
  fd) exec "${STRIKEAGENT_REAL_FD:-/usr/bin/fd}" "$@" ;;
  *) refuse "未知包装命令 $cmd" ;;
esac
"#;

static GUARD_CACHE: LazyLock<Mutex<HashMap<String, PathBuf>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

pub fn create_audit_path_guard_dir(root: &str) -> std::io::Result<PathBuf> {
    let key = resolve_lexical(root).to_string_lossy().to_string();
    if let Ok(cache) = GUARD_CACHE.lock() {
        if let Some(existing) = cache.get(&key) {
            if existing.is_dir() {
                return Ok(existing.clone());
            }
        }
    }
    let dir = std::env::temp_dir().join(format!("sa-audit-bin-{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&dir)?;
    let script = dir.join("_guard.sh");
    fs::write(&script, WRAPPER)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(&script)?.permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&script, perms)?;
    }
    for name in WRAPPED {
        if *name != "sleep"
            && real_bin(name).is_none()
            && !matches!(*name, "egrep" | "fgrep" | "rgrep" | "mlocate")
        {
            continue;
        }
        let dest = dir.join(name);
        #[cfg(unix)]
        {
            let _ = std::os::unix::fs::symlink(&script, &dest);
        }
        #[cfg(not(unix))]
        {
            let _ = fs::copy(&script, &dest);
        }
    }
    if let Ok(mut cache) = GUARD_CACHE.lock() {
        cache.insert(key, dir.clone());
    }
    Ok(dir)
}

pub fn audit_guard_spawn_env(root: &str) -> std::collections::BTreeMap<String, String> {
    let bin = create_audit_path_guard_dir(root).unwrap_or_else(|_| std::env::temp_dir());
    let mut extra = std::collections::BTreeMap::new();
    extra.insert(
        "STRIKEAGENT_AUDIT_ROOT".into(),
        resolve_lexical(root).to_string_lossy().to_string(),
    );
    let path = std::env::var("PATH").unwrap_or_default();
    extra.insert(
        "PATH".into(),
        format!("{}{}{}", bin.display(), std::path::MAIN_SEPARATOR, path),
    );
    for (key, bin_name) in [
        ("STRIKEAGENT_REAL_FIND", "find"),
        ("STRIKEAGENT_REAL_GREP", "grep"),
        ("STRIKEAGENT_REAL_SLEEP", "sleep"),
        ("STRIKEAGENT_REAL_RG", "rg"),
        ("STRIKEAGENT_REAL_AG", "ag"),
        ("STRIKEAGENT_REAL_FD", "fd"),
    ] {
        if let Some(found) = real_bin(bin_name) {
            extra.insert(key.into(), found.to_string_lossy().to_string());
        }
    }
    extra
}

pub fn audit_guard_channels() -> &'static [&'static str] {
    &["main", "subagent", "codeverify"]
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROOT: &str = "/home/kali/desk/proj";

    #[test]
    fn forbids_long_sleep_and_out_of_tree_search() {
        assert!(forbidden_audit_shell_reason("sleep 30; ls JSON", ROOT)
            .unwrap()
            .contains("sleep 30"));
        assert!(
            forbidden_audit_shell_reason("sleep 60; cd /home/kali/desk/proj && ls JSON", ROOT)
                .unwrap()
                .contains("sleep 60")
        );
        assert!(forbidden_audit_shell_reason("sleep 2", ROOT).is_none());
        assert!(
            forbidden_audit_shell_reason("find / -name LocalFilesystemAdapter.php", ROOT)
                .unwrap()
                .contains("源码目录外")
        );
        assert!(forbidden_audit_shell_reason("find /usr -name foo", ROOT)
            .unwrap()
            .contains("源码目录外"));
        assert!(
            forbidden_audit_shell_reason("grep -n foo /etc/passwd", ROOT)
                .unwrap()
                .contains("源码目录外")
        );
        assert!(forbidden_audit_shell_reason("find . -name \"*.php\"", ROOT).is_none());
        assert!(
            forbidden_audit_shell_reason(&format!("grep -n foo {ROOT}/src/a.php"), ROOT).is_none()
        );
        assert!(forbidden_audit_shell_reason("grep -n foo src/Core/Handler.php", ROOT).is_none());
    }

    #[test]
    fn path_wrappers_reject_find_root_and_long_sleep() {
        let env = audit_guard_spawn_env(ROOT);
        let bin = create_audit_path_guard_dir(ROOT).unwrap();
        let run = |cmd: &str, args: &[&str]| {
            let mut child = std::process::Command::new(bin.join(cmd));
            child.args(args);
            for (key, value) in &env {
                child.env(key, value);
            }
            child.output().unwrap()
        };
        let bad_find = run("find", &["/", "-name", "x"]);
        let stderr = String::from_utf8_lossy(&bad_find.stderr);
        assert!(
            !bad_find.status.success(),
            "status={:?} stderr={stderr} stdout={}",
            bad_find.status,
            String::from_utf8_lossy(&bad_find.stdout)
        );
        assert!(stderr.contains("源码目录外"), "stderr={stderr}");
        let bad_sleep = run("sleep", &["30"]);
        assert!(!bad_sleep.status.success());
        assert!(String::from_utf8_lossy(&bad_sleep.stderr).contains("禁止 sleep"));
        let ok_find = run("find", &[ROOT, "-maxdepth", "0"]);
        assert!(!String::from_utf8_lossy(&ok_find.stderr).contains("源码目录外"));
    }
}

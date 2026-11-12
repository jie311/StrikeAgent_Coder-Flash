//! 与 `backend/src/frontendRceCriteria.ts` 对齐。前台 RCE 仍要求远程 HTTP 证据。

use crate::verification_status::{derive_remote_status, ExploitStatus};
use regex::Regex;
use serde_json::Value;
use std::sync::LazyLock;

pub fn norm_title_key(value: &str) -> String {
    let unescaped = Regex::new(r"\\([_*`\[\]()#+\-.!|{}])")
        .unwrap()
        .replace_all(value, "$1");
    Regex::new("[\"“”‘’']")
        .unwrap()
        .replace_all(&unescaped, "")
        .split_whitespace()
        .collect::<String>()
        .to_lowercase()
}

fn js_regex(pattern: &str) -> Regex {
    Regex::new(&pattern.replace(r"\b", r"(?-u:\b)"))
        .unwrap_or_else(|err| panic!("{pattern}: {err}"))
}

fn is_rce_class_text(text: &str) -> bool {
    let xss = js_regex(r"(?i)(?:存储型|反射型|dom)\s*xss|\bxss\b|跨站脚本");
    let rce_word = js_regex(r"(?i)\brce\b|远程代码|命令执行|命令注入|代码执行|webshell|getshell");
    if xss.is_match(text) && !rce_word.is_match(text) {
        return false;
    }
    if js_regex(r"(?i)\brce\b|远程代码执行|任意代码执行|代码执行|命令执行|命令注入|command\s*inject|command\s*execution|code\s*execution|arbitrary\s*code|os\s*command|webshell|web\s*shell").is_match(text) {
        return true;
    }
    if js_regex(r"(?i)ssti|模板注入|template\s*injection").is_match(text) {
        return true;
    }
    if js_regex(r"反序列化|deserial|unserialize").is_match(text)
        && js_regex(r"(?i)\brce\b|代码执行|对象注入|object\s*injection|pop\s*chain|pop\s*gadget|远程代码|任意.{0,6}执行|getshell").is_match(text)
    {
        return true;
    }
    if js_regex(r"(?i)文件上传|任意上传|arbitrary\s*upload|文件写入|任意文件写入|arbitrary\s*file\s*write|file\s*upload").is_match(text) {
        if js_regex(r"(?i)\brce\b|代码执行|webshell|web\s*shell|getshell|任意代码").is_match(text) {
            return true;
        }
        if js_regex(r"(?i)(?:写入|创建|上传|生成).{0,40}(?:php\s*文件|\.php\b|webshell)|(?:php\s*文件|webshell).{0,24}(?:写入|创建|上传|生成)").is_match(text) {
            return true;
        }
    }
    false
}

pub fn is_rce_class_strict_title(title: &str, category: &str) -> bool {
    let text = format!("{title} {category}").to_lowercase();
    if !is_rce_class_text(&text) {
        return false;
    }
    let dos = js_regex(
        r"(?i)拒绝服务|\bdos\b|磁盘耗尽|cpu.{0,6}耗尽|内存耗尽|资源耗尽|进程表?耗尽|栈溢出",
    )
    .is_match(&text);
    let negated = js_regex(r"(?i)(?:并非|而非|不是|非|无法|未能|不构成).{0,12}(?:命令注入|命令执行|代码执行|远程代码|\brce\b)").is_match(&text);
    !(dos && negated)
}

static REJECTS: LazyLock<Vec<(Regex, &'static str)>> = LazyLock::new(|| {
    [
        (
            r"(?i)远程验证未产出|子智能体遗漏|落盘失败",
            "远程验证未产出或落盘失败",
        ),
        (
            r"(?i)源码分析确认|【源码分析|代码审计确认|静态分析|静态追踪",
            "仅为源码/静态分析",
        ),
        (
            r"(?i)Java\s*沙箱|沙箱验证|BackupVerify\.java|模拟验证|harness",
            "Java/沙箱模拟非 HTTP 靶机",
        ),
        (r"(?i)^success$", "仅有 success 无过程"),
        (r"(?i)^验证成功\.?$", "仅有「验证成功」无 HTTP 证据"),
        (r"(?i)GET\s+/source/src/", "仅拉取源码文件非漏洞利用"),
        (
            r"(?i)Console Locked|需要PIN解锁",
            "调试控制台 PIN 锁定，未证明 RCE",
        ),
        (r"(?i)mini://", "最小运行时伪远程，非 Compose HTTP 靶机"),
        (
            r"(?i)官方.{0,24}-cli\s*镜像|php:8\.3-cli|mode\s*=\s*mini",
            "最小运行时官方 CLI 镜像 PoC，非 HTTP 靶机",
        ),
    ]
    .into_iter()
    .map(|(pattern, reason)| (js_regex(pattern), reason))
    .collect()
});

pub fn is_strict_http_remote_verified(local_result: &str) -> (bool, &'static str) {
    let text = local_result.trim();
    if text.chars().count() < 60 {
        return (false, "验证记录过短或为空");
    }
    for (pattern, reason) in REJECTS.iter() {
        if pattern.is_match(text) {
            return (false, reason);
        }
    }
    let http = js_regex(r"(?i)HTTP\s*(?:/1\.[01]\s*)?\d{3}").is_match(text)
        || js_regex(r"(?i)http://(?:localhost|127\.0\.0\.1):\d+").is_match(text)
        || js_regex(r"(?i)\b(?:POST|GET|PUT|DELETE)\s+/[a-zA-Z0-9/_?=&.\-{}]+").is_match(text)
        || js_regex(r"(?i)\bcurl\b").is_match(text)
        || js_regex(r"(?i)HTTP\s*(?:请求|响应)").is_match(text)
        || (js_regex(r"(?i)(?:耗时|延迟|响应时间)").is_match(text)
            && js_regex(r"(?i)sleep\s*\d+|时间旁路|时间盲注|\bblind\b").is_match(text));
    let success = js_regex(r"(?i)HTTP\s*(?:/1\.[01]\s*)?(?:200|201|202|204|301|302)\b").is_match(text)
        || js_regex(r"(?i)返回\s*(?:HTTP\s*)?(?:200|201|202|204|301|302)").is_match(text)
        || js_regex(r"(?:验证成功|利用成功|执行成功|注入成功|上传成功|写入成功|包含成功|复现成功|攻击成功|远程代码执行成功|成功(?:利用|执行|注入|写入|上传|获取|读取|验证|拿到|返回|加载|创建|实现|完成|复现|证明))").is_match(text)
        || js_regex(r"(?i)File uploaded successfully|RCE_SUCCESS|TEEMII_RCE|teemii_rce|POC_INJECTED|VULN_VERIFIED|RCE_CONFIRMED|\bpwned\b|PROOF|uid=\d+\(|gid=\d+\(|\broot@|\bwhoami\b").is_match(text)
        || js_regex(r"(?i)UNION\s+SELECT[\s\S]{0,120}(?:@@version|database\(\)|user\(\)|MySQL|root@)").is_match(text)
        || js_regex(r"(?i)/tmp/[\w.\-]*(?:rce|poc|pwned|proof|vuln)").is_match(text);
    if !http {
        return (
            false,
            "local_result 无 HTTP 请求/响应痕迹（疑似仅代码分析）",
        );
    }
    if !success {
        return (
            false,
            "local_result 无利用成功的正向证据（仅有请求痕迹不足以证明 RCE）",
        );
    }
    (true, "HTTP 靶机验证")
}

pub fn match_exploit_by_title<'a>(
    title: &str,
    exploits: &'a [Value],
    preferred_auth: Option<&str>,
) -> Option<&'a Value> {
    let needle = norm_title_key(title);
    let mut candidates = Vec::new();
    for exploit in exploits {
        let name = norm_title_key(
            exploit
                .get("vulnerability")
                .and_then(Value::as_str)
                .unwrap_or(""),
        );
        if name.is_empty() {
            continue;
        }
        let hit = if name == needle {
            true
        } else {
            let (shorter, longer) = if name.len() <= needle.len() {
                (&name, &needle)
            } else {
                (&needle, &name)
            };
            if shorter.chars().count() >= 10 && longer.contains(shorter.as_str()) {
                true
            } else {
                let plen = name.chars().count().min(needle.chars().count()).min(24);
                plen >= 16 && name.chars().take(plen).eq(needle.chars().take(plen))
            }
        };
        if hit {
            candidates.push(exploit);
        }
    }
    if let Some(preferred) = preferred_auth.filter(|value| !value.is_empty()) {
        if let Some(hit) = candidates.iter().copied().find(|exploit| {
            exploit
                .get("auth_required")
                .and_then(Value::as_str)
                .unwrap_or("")
                .eq_ignore_ascii_case(preferred)
        }) {
            return Some(hit);
        }
    }
    candidates.into_iter().next()
}

fn base_remote_rce_ok(vuln: &Value, exploit: Option<&Value>) -> bool {
    if vuln.get("verified").and_then(Value::as_i64) != Some(1) {
        return false;
    }
    let Some(exploit) = exploit else { return false };
    if derive_remote_status(exploit) != ExploitStatus::Success {
        return false;
    }
    if !is_rce_class_strict_title(
        vuln.get("title").and_then(Value::as_str).unwrap_or(""),
        vuln.get("category").and_then(Value::as_str).unwrap_or(""),
    ) {
        return false;
    }
    is_strict_http_remote_verified(
        exploit
            .get("local_result")
            .and_then(Value::as_str)
            .unwrap_or(""),
    )
    .0
}

pub fn qualifies_strict_unauth_http_rce(vuln: &Value, exploit: Option<&Value>) -> bool {
    base_remote_rce_ok(vuln, exploit)
        && exploit
            .and_then(|item| item.get("auth_required"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .eq_ignore_ascii_case("none")
        && vuln
            .get("auth_required")
            .and_then(Value::as_str)
            .unwrap_or("")
            .eq_ignore_ascii_case("none")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn chinese_rce_words_are_not_excluded_by_unauthorized_access() {
        assert!(is_rce_class_strict_title("未授权访问导致命令执行", ""));
        assert!(is_rce_class_strict_title("未授权访问触发任意代码执行", ""));
        assert!(is_rce_class_strict_title(
            "未授权模块迁移触发任意PHP文件包含导致RCE",
            ""
        ));
    }

    #[test]
    fn non_rce_and_negated_dos_stay_false() {
        assert!(!is_rce_class_strict_title(
            "CORS 配置错误导致跨域读取",
            "CORS"
        ));
        assert!(!is_rce_class_strict_title("搜索参数反射型 XSS", "XSS"));
        assert!(!is_rce_class_strict_title("SSRF 服务端请求伪造", ""));
        assert!(!is_rce_class_strict_title("敏感信息泄露", ""));
        assert!(!is_rce_class_strict_title(
            "超时后后台进程泄漏导致进程表耗尽，并非命令注入",
            "资源耗尽"
        ));
    }

    #[test]
    fn upload_with_execution_evidence_is_rce() {
        assert!(is_rce_class_strict_title(
            "通用文件上传端点任意文件上传 getshell",
            ""
        ));
        assert!(is_rce_class_strict_title("任意PHP文件写入 webshell", ""));
    }

    #[test]
    fn http_proof_needs_interaction_and_success() {
        let good = "成功以 root 权限在容器内远程执行命令。请求 POST http://localhost:18468/api/mcp/server 返回 200，容器内 /tmp/pwned_mcp_rce.txt 验证到 uid=0(root)。";
        assert!(is_strict_http_remote_verified(good).0);
        let static_only = "源码分析确认该端点存在命令注入，理论上可通过参数注入执行系统命令，但未搭建靶机做真实请求验证利用链。";
        assert!(!is_strict_http_remote_verified(static_only).0);
        let only_400 = "向 /api/x 发送构造请求后服务器返回 HTTP 400 Bad Request，请求被参数校验拦截，未能触发目标危险操作。";
        assert!(!is_strict_http_remote_verified(only_400).0);
        assert!(!is_strict_http_remote_verified("success").0);
        assert!(!is_strict_http_remote_verified("").0);
    }

    #[test]
    fn mini_cli_poc_is_not_http_success() {
        let mini = "在官方 php:8.3-cli 镜像内 docker run 执行 Processor::execute()，mode=mini。请求 GET /path 触发命令注入，uid=0(root) 验证成功。靶机 url=mini://local。";
        let (ok, reason) = is_strict_http_remote_verified(mini);
        assert!(!ok);
        assert!(reason.contains("最小运行时") || reason.contains("CLI"));
        let mode = "成功远程执行命令。mode=mini，docker run --rm php:8.3-cli php poc.php，GET /upload 返回 200。";
        assert!(!is_strict_http_remote_verified(mode).0);
    }

    #[test]
    fn title_match_does_not_use_a_short_shared_prefix() {
        let exploits = vec![
            json!({"vulnerability": "POST /api/workflow 启动工作流触发 LAMBDA 代码执行", "auth_required": "none"}),
            json!({"vulnerability": "POST /api/user/login 登录接口用户名枚举", "auth_required": "none"}),
        ];
        let exact = match_exploit_by_title(
            "POST /api/workflow 启动工作流触发 LAMBDA 代码执行",
            &exploits,
            None,
        )
        .unwrap();
        assert_eq!(
            exact["vulnerability"],
            "POST /api/workflow 启动工作流触发 LAMBDA 代码执行"
        );
        assert!(
            match_exploit_by_title("DELETE /api/config 删除配置越权", &exploits, None).is_none()
        );
    }
}

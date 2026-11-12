//! 与 `backend/src/severityPolicy.ts` 对齐：只对低价值类别封顶，绝不升级。

use regex::Regex;
use std::sync::LazyLock;

#[derive(Debug, Clone, Default)]
pub struct SeverityPolicyInput {
    pub title: String,
    pub category: String,
    pub description: String,
    pub recommendation: String,
    pub code_snippet: String,
    pub snippet: String,
    pub taint_chain: String,
    pub auth_required: String,
    pub severity: String,
    pub severity_original: String,
    pub regrade_reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeverityPolicyResult {
    pub severity: String,
    pub severity_original: Option<String>,
    pub regrade_reason: Option<String>,
    pub changed: bool,
    pub rule_id: Option<String>,
    pub reason: Option<String>,
    pub protected: bool,
}

struct PolicyContext {
    title: String,
    primary: String,
    full: String,
}

struct PolicyRule {
    id: &'static str,
    target: &'static str,
    reason: &'static str,
    matches: fn(&PolicyContext) -> bool,
}

const RANK: &[(&str, i32)] = &[
    ("info", 0),
    ("low", 1),
    ("medium", 2),
    ("high", 3),
    ("critical", 4),
];

fn rank(severity: &str) -> i32 {
    RANK.iter()
        .find(|(name, _)| *name == severity)
        .map(|(_, n)| *n)
        .unwrap_or(0)
}

fn text(value: &str) -> String {
    value.split_whitespace().collect::<Vec<_>>().join(" ")
}

pub fn normalize_severity(value: &str) -> String {
    let raw = text(value).to_lowercase();
    if raw == "critical" || raw.contains("严重") || raw.contains("crit") {
        return "critical".into();
    }
    if raw == "high" || raw.contains("高危") || raw.contains("high") {
        return "high".into();
    }
    if raw == "medium"
        || raw == "moderate"
        || raw.contains("中危")
        || raw.contains("medium")
        || raw.contains("moderate")
    {
        return "medium".into();
    }
    if raw == "low" || raw.contains("低危") || raw.contains("low") {
        return "low".into();
    }
    "info".into()
}

pub fn real_team_label(severity: &str) -> &'static str {
    match normalize_severity(severity).as_str() {
        "critical" => "严重",
        "high" => "高危",
        "medium" => "中危",
        "low" => "低危",
        _ => "无",
    }
}

fn compile(patterns: &[&str]) -> Vec<Regex> {
    patterns
        .iter()
        .map(|pattern| {
            Regex::new(&format!("(?i){pattern}")).unwrap_or_else(|err| panic!("{pattern}: {err}"))
        })
        .collect()
}

fn matches_any(value: &str, patterns: &[Regex]) -> bool {
    patterns.iter().any(|pattern| pattern.is_match(value))
}

static RESOURCE: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    compile(&[
        r"内存泄漏|线程泄漏|连接泄漏|连接池耗尽|文件描述符泄漏|句柄泄漏|进程泄漏|后台进程泄漏|僵尸进程|孤儿进程|进程表(?:耗尽|打满|泄漏)|线程池泄漏",
        r"超时后.{0,30}(?:进程|线程|任务|后台进程).{0,30}(?:未退出|未终止|残留|泄漏)",
        r"无界线程池|无限线程池|任务队列(?:无限|无界|堆积)|缓存(?:无限|无界)增长",
        r"日志(?:无限|无界)增长|临时文件.{0,40}(?:未及时清理|长期保留|堆积)",
        r"CPU\s*(?:高占用|耗尽|打满)|内存耗尽|内存溢出|\bOOM\b|Out\s*Of\s*Memory",
        r"请求体.{0,60}(?:无上限|无限制).{0,60}(?:内存|OOM|耗尽)",
        r"磁盘耗尽|磁盘写满|普通\s*Zip\s*Bomb|解压炸弹|压缩炸弹",
        r"无限循环|死循环|递归过深|无界递归|栈溢出|Stack\s*Overflow",
        r"慢查询.{0,50}(?:资源|连接|线程|占用|耗尽)",
        r"(?:SSE|WebSocket).{0,70}(?:连接.{0,20}(?:无上限|无限制|无限积累|永不超时)|无连接数上限|资源耗尽)",
        r"缺少.{0,25}(?:HTTP|数据库|外部命令|外部请求)?.{0,20}超时|无超时|未设置超时|永久阻塞",
        r"\bReDoS\b|正则.{0,40}(?:灾难性回溯|拒绝服务|CPU)|Catastrophic\s*Backtracking",
        r"Panic|未捕获异常|Unhandled\s*Exception",
        r"\bDoS\b|DDoS|拒绝服务|服务不可用|资源耗尽",
    ])
});

static DEV_SERVER: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    compile(&[
        r"内置开发服务器|Built-in\s*(?:Development\s*)?Server",
        r"\bphp\s+-S\b|php\s+artisan\s+serve|django(?:\.manage)?\s+runserver",
        r"(?:生产环境|Dockerfile|容器).{0,40}(?:开发服务器|内置服务器|artisan\s+serve)",
        r"(?:开发服务器|内置服务器|artisan\s+serve).{0,40}(?:生产|Dockerfile|容器)",
        r"Not\s*Production-Ready|非生产级(?:Web)?服务器|不适合生产",
    ])
});

static CONFIG_INFO: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    compile(&[
        r"缺少.{0,30}(?:X-Frame-Options|X-Content-Type-Options|Referrer-Policy|Permissions-Policy|安全响应头)",
        r"(?:X-Frame-Options|X-Content-Type-Options|Referrer-Policy|Permissions-Policy).{0,25}(?:缺失|未设置)",
        r"CSP.{0,35}(?:缺失|未配置|过宽)|Content-Security-Policy.{0,30}(?:缺失|未设置)",
        r"Cookie.{0,45}(?:Secure|HttpOnly|SameSite).{0,30}(?:缺失|缺少|未设置|不安全)",
        r"Cookie.{0,30}(?:缺失|缺少|未设置).{0,30}(?:Secure|HttpOnly|SameSite)",
        r"(?:Server\s*Banner|服务器横幅|框架版本|版本号|技术栈|服务指纹).{0,30}(?:泄露|暴露)",
        r"(?:调试错误栈|堆栈信息|绝对路径|详细错误|详细报错).{0,30}(?:泄露|暴露)",
        r"(?:Swagger|OpenAPI|API\s*文档).{0,30}(?:公开|暴露)",
        r"Source\s*Map.{0,30}(?:公开|暴露|泄露)|robots\.txt|构建信息|目录结构暴露",
        r"(?:内网|开发环境|测试环境|localhost).{0,50}(?:TLS|SSL|加密套件).{0,30}(?:弱|过时|不安全)",
        r"日志.{0,30}(?:普通请求参数|非敏感参数|一般参数)",
    ])
});

static WEAK: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    compile(&[
        r"缺少(?:速率限制|限流)|未配置(?:速率限制|限流)|无(?:速率限制|限流)|Rate\s*Limit",
        r"(?:限流|速率限制).{0,25}(?:功能)?(?:已禁用|未启用|关闭)",
        r"用户名枚举|账户枚举|账号枚举",
        r"密码策略.{0,30}(?:偏弱|过弱|不足)|密码复杂度.{0,25}(?:不足|缺失|过低)",
        r"验证码.{0,25}(?:缺失|未启用|可绕过)|缺少验证码",
        r"防爆破.{0,25}(?:不足|缺失|未启用)|暴力破解防护.{0,25}(?:不足|缺失)",
        r"会话过期时间.{0,25}(?:过长|未限制)|Token.{0,35}(?:登出后|注销后).{0,20}(?:未吊销|仍有效)",
        r"重放保护.{0,35}(?:不足|缺失)|Replay\s*Protection",
        r"CORS.{0,45}(?:过宽|通配|任意来源|配置不当|缺失)|跨域.{0,35}(?:过宽|通配|任意来源)",
        r"CSRF.{0,50}(?:缺失|未启用|无防护|被注释|已禁用|注释禁用|未携带|未附加|未提交|未校验|未包含)|缺少\s*CSRF|无\s*CSRF\s*(?:Token|防护|校验)|未(?:携带|包含|附加)\s*CSRF",
        r"(?:登出|logout).{0,50}CSRF|CSRF.{0,50}(?:登出|logout|强制下线)",
        r"formhash.{0,40}(?:注释|禁用|被注释|验证被)",
        r"开放重定向|Open\s*Redirect",
        r"Host\s*Header.{0,40}(?:信任|注入|未校验)",
    ])
});

static STRONG: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    compile(&[
        r"\bRCE\b|远程代码执行|任意代码执行|代码执行|命令执行|命令注入|get\s*shell|webshell|web\s*shell",
        r"SQL\s*注入|反序列化|SSTI|模板注入|\bXXE\b|对象注入",
        r"任意文件\s*(?:读取|写入|读写|删除|上传|包含)|路径穿越|目录穿越|\bLFI\b|\bRFI\b",
        r"脱库|拖库|批量(?:导出|下载)[^。\n]{0,6}(?:用户|数据)|越权[^。\n]{0,6}(?:获取|读取|修改|删除|访问)|他人(?:数据|信息|订单|账户|账号)",
        r"接管|完全(?:接管|控制)|提权|权限提升|身份伪造",
        r"(?:伪造|仿冒|冒充)[^。\n]{0,12}(?:身份|用户|管理员|令牌|token|凭据|凭证|会话|session|jwt|cookie|请求)",
        r"密码重置[^。\n]{0,6}(?:劫持|投毒|接管)|账号接管|account\s*takeover",
        r"硬编码[^。\n]{0,10}(?:密钥|密码|口令|token|凭据|凭证|secret|key|私钥|api\s*key)",
        r"(?:密钥|密码|口令|token|凭据|凭证|secret|私钥|api\s*key)[^。\n]{0,6}硬编码",
    ])
});

static LIFECYCLE: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    compile(&[
        r"(?:令牌|token|凭证|凭据|会话|session|jwt|bearer|cookie).{0,24}(?:永不过期|永久有效|不过期|无过期时间|未设(?:置|定)?过期|缺(?:少|失).{0,6}过期|长期有效|无有效期|无失效时间|不(?:会)?失效|无(?:主动)?(?:失效|撤销|吊销)机制)",
        r"(?:永不过期|永久有效|无过期时间|未设(?:置|定)过期|无有效期).{0,20}(?:令牌|token|凭证|凭据|会话|session|jwt|bearer)",
        r"(?:登出|注销|logout).{0,16}(?:令牌|token|会话|session)?.{0,8}(?:未|不|没有).{0,4}(?:吊销|失效|撤销|回收|清除)",
        r"(?:会话|session).{0,6}(?:过期时间|有效期|超时时间|生命周期).{0,10}(?:过长|过久|未限制|太长)",
    ])
});

static TRANSPORT: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    compile(&[
        r"(?:未|不|没有|缺(?:少|失)?|默认(?:未|不|关闭|禁用)).{0,6}强制.{0,6}HTTPS",
        r"HTTPS.{0,10}(?:强制)?.{0,8}(?:默认)?(?:关闭|禁用|未开启|未强制|不开启)",
        r"强制\s*HTTPS.{0,10}(?:关闭|禁用|默认关闭|未开启)",
        r"\b(?:APP_FORCE_HTTPS|force_login_ssl|force_ssl|REDIRECT_TO_HTTPS)\b",
        r"(?:HTTPS|SSL|TLS).{0,8}(?:重定向|跳转).{0,8}(?:缺失|未|禁用|关闭|默认关闭)",
        r"(?:缺(?:少|失)?|未|没有).{0,6}(?:HTTPS|SSL|TLS).{0,6}(?:强制)?(?:跳转|重定向)",
        r"(?:凭证|密码|会话|cookie).{0,10}(?:明文|未加密).{0,6}(?:传输|传送)",
    ])
});

static HEADER_EXT: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    compile(&[
        r"(?:缺(?:少|失)|未设置|未配置|没有|缺乏).{0,20}(?:X-Frame-Options|X-Content-Type-Options|Referrer-Policy|Permissions-Policy|HSTS|Strict-Transport-Security|Content-Security-Policy|\bCSP\b|安全响应头|安全(?:响应)?头部)",
        r"(?:X-Frame-Options|X-Content-Type-Options|Referrer-Policy|Permissions-Policy|Content-Security-Policy|\bCSP\b|HSTS|安全响应头).{0,12}(?:缺(?:少|失)|未设置|未配置|不完整)",
        r"点击劫持|clickjacking",
    ])
});

static CORS_EXT: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    compile(&[
        r"CORS.{0,45}(?:过宽|通配|任意来源|配置不当|配置错误|错误配置|缺陷|缺失|反射\s*Origin|回显\s*Origin|Origin\s*反射)",
        r"Access-Control-Allow-Origin.{0,20}(?:\*|反射|回显|任意)",
        r"跨域.{0,30}(?:过宽|通配|任意来源|配置错误|配置不当)",
    ])
});

static CORS_GUARD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)携带(?:认证)?凭据|allow-credentials|with\s*credentials|凭据泄露|凭证泄露|敏感(?:数据|信息)|窃取|token\s*泄露|Cookie\s*泄露|认证凭据|credentials\s*[:=]?\s*true")
        .expect("cors guard")
});

static SINK: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    compile(&[
        r"核心(?:网络)?函数.{0,80}(?:无协议|协议限制|跟随重定向|FOLLOWLOCATION|SSL\s*禁用)",
        r"无协议限制.{0,40}跟随重定向",
        r"_?dfsockopen[—–\-].{0,40}核心",
        r"curl(?:\\_|\s*_|_|\s+)file(?:\\_|\s*_|_|\s+)get(?:\\_|\s*_|_|\s+)contents.{0,120}(?:核心函数|无协议|跟随重定向|SSL)",
        r"dzz(?:\\_|\s*_|_|\s+)file(?:\\_|\s*_|_|\s+)get(?:\\_|\s*_|_|\s+)contents.{0,120}(?:核心函数|无协议|跟随重定向|SSL)",
        r"curl(?:\\_|\s*_|_|\s+)exec(?:\\_|\s*_|_|\s+)redir[—–\-].{0,60}(?:重定向|未校验|IP)",
        r"CURLOPT_FOLLOWLOCATION.{0,50}SSRF",
        r"自定义重定向.{0,40}(?:未校验|未验证).{0,20}(?:IP|目标)",
        r"HTTP\s*客户端.{0,40}(?:无协议限制|未限制协议|跟随重定向)",
    ])
});

static SSRF_ENTRY: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    compile(&[
        r"\$_(?:GET|POST|REQUEST|COOKIE|FILES)",
        r"\b(?:iconnew|FileUrl|file_url|imageurl|image_url|remote_url|callback|webhook)\b",
        r"BBCode|parseflv|imagetolocal|getStream",
        r"(?:Controller|Servlet|Handler)\b",
        r"admin/[^\s]+\.php|user/[^\s]+\.php",
        r"(?:URL|url|链接|地址).{0,20}(?:参数|可控)",
        r"(?:用户|外部|请求).{0,12}(?:可控|传入|提供).{0,20}(?:URL|url|链接)",
        r"class(?:\\_|_)image\.php",
    ])
});

static FRONTEND: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    compile(&[
        r"反射型\s*XSS|Reflected\s*XSS",
        r"console\.log.{0,45}(?:普通|非敏感|调试)数据",
        r"localStorage.{0,45}(?:非敏感|普通配置|界面配置)",
        r#"target\s*=\s*["']?_blank["']?.{0,40}(?:noopener|noreferrer).{0,20}(?:缺失|未设置)"#,
        r"客户端参数校验.{0,45}(?:缺失|不足).{0,40}服务端.{0,20}(?:已校验|有校验)",
        r"仅客户端.{0,30}(?:崩溃|卡死|拒绝服务)|页面(?:崩溃|卡死)",
        r"前端依赖.{0,30}(?:版本旧|过时).{0,50}(?:未确认|没有确认|不可达)",
        r"DOM\s*污染.{0,60}(?:无危险\s*Sink|没有危险\s*Sink|不可利用|纯理论)",
    ])
});

static THEORETICAL: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    compile(&[
        r"(?:仅|纯).{0,12}(?:理论|假设|代码质量)|理论性(?:风险|问题)",
        r"输入.{0,20}(?:不可控|无法控制|不受外部控制)|仅由内部数据触发",
        r"(?:受影响功能|漏洞涉及功能|存在缺陷的功能).{0,20}(?:未启用|已禁用)|代码(?:路径)?.{0,20}(?:不可达|未调用)",
        r"受影响功能.{0,25}(?:未启用|不可达)|CVE.{0,45}(?:功能未启用|代码不可达|无法触发)",
        r"未确认.{0,20}(?:可达|可利用|受影响)|没有确认.{0,20}(?:可达|可利用)",
        r"敏感函数.{0,35}(?:参数不可控|输入不可控)|参数完全不可控",
        r"使用弃用\s*API|Deprecated\s*API|异常处理不足",
        r"潜在竞态.{0,60}(?:无法|不能).{0,25}(?:影响安全状态|权限|认证)",
        r"整数溢出.{0,50}(?:输入不可控|无法由外部触发)",
        r"(?:unwrap|空指针|NullPointer).{0,45}(?:内部数据|不可控|无法由外部触发)",
    ])
});

fn config_info(ctx: &PolicyContext) -> bool {
    matches_any(&ctx.primary, &CONFIG_INFO) || matches_any(&ctx.primary, &DEV_SERVER)
}

fn sink_ssrf(ctx: &PolicyContext) -> bool {
    if !matches_any(&ctx.title, &SINK) && !matches_any(&ctx.primary, &SINK) {
        return false;
    }
    !matches_any(&ctx.title, &SSRF_ENTRY)
}

fn guarded(ctx: &PolicyContext, patterns: &[Regex]) -> bool {
    !matches_any(&ctx.primary, &STRONG) && matches_any(&ctx.primary, patterns)
}

fn match_resource(ctx: &PolicyContext) -> bool {
    matches_any(&ctx.primary, &RESOURCE)
}
fn match_weak(ctx: &PolicyContext) -> bool {
    matches_any(&ctx.primary, &WEAK)
}
fn match_frontend(ctx: &PolicyContext) -> bool {
    matches_any(&ctx.primary, &FRONTEND)
}
fn match_lifecycle(ctx: &PolicyContext) -> bool {
    guarded(ctx, &LIFECYCLE)
}
fn match_transport(ctx: &PolicyContext) -> bool {
    guarded(ctx, &TRANSPORT)
}
fn match_cors(ctx: &PolicyContext) -> bool {
    guarded(ctx, &CORS_EXT) && !CORS_GUARD.is_match(&ctx.full)
}
fn match_headers(ctx: &PolicyContext) -> bool {
    guarded(ctx, &HEADER_EXT)
}
fn match_theoretical(ctx: &PolicyContext) -> bool {
    matches_any(&ctx.full, &THEORETICAL)
}

fn rules() -> &'static [PolicyRule] {
    &[
        PolicyRule { id: "low.resource-stability", target: "low", reason: "纯资源或稳定性问题，不产生代码执行、数据读写、权限突破或敏感信息影响", matches: match_resource },
        PolicyRule { id: "low.weak-control", target: "low", reason: "弱防护未形成账号接管、敏感操作或数据泄露等直接利用后果", matches: match_weak },
        PolicyRule { id: "low.sink-ssrf-primitive", target: "low", reason: "仅为 HTTP 客户端/SSRF Sink 原语缺陷（无协议限制、跟随重定向等），未证明用户可控 URL 经 HTTP 入口可达；实战价值按 low 封顶", matches: sink_ssrf },
        PolicyRule { id: "low.frontend", target: "low", reason: "前端低影响问题未形成持久化执行、账号接管或敏感数据影响", matches: match_frontend },
        PolicyRule { id: "info.configuration", target: "info", reason: "低价值安全配置或纯信息暴露，未包含凭据和可利用链", matches: config_info },
        PolicyRule { id: "low.credential-lifecycle", target: "low", reason: "仅令牌/会话生命周期缺陷（永不过期、无吊销/撤销、会话时长过长），未证明可直接账号接管或凭据伪造，实战价值按 low 封顶", matches: match_lifecycle },
        PolicyRule { id: "low.transport-tls", target: "low", reason: "仅传输层未强制加密（未强制 HTTPS/SSL 重定向关闭），属部署配置弱点，无直接可利用后果，封顶 low", matches: match_transport },
        PolicyRule { id: "low.cors-open", target: "low", reason: "CORS 过宽/回显 Origin，但未证明携带凭据 + 敏感数据的完整跨域窃取链，按 low 封顶（涉及凭据/敏感数据窃取的不在此列）", matches: match_cors },
        PolicyRule { id: "info.security-headers", target: "info", reason: "仅缺少安全响应头/CSP（含点击劫持面），无可利用 XSS 或凭据泄露，定为 info", matches: match_headers },
        PolicyRule { id: "info.theoretical", target: "info", reason: "仅理论、不可达或不受外部输入控制，缺少现实攻击路径", matches: match_theoretical },
    ]
}

fn context(input: &SeverityPolicyInput) -> PolicyContext {
    let title = text(&input.title);
    let category = text(&input.category);
    let _description = text(&input.description);
    let primary = [title.clone(), category.clone()]
        .into_iter()
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    let full = [
        text(&input.title),
        text(&input.category),
        text(&input.description),
        text(&input.recommendation),
        text(&input.code_snippet),
        text(&input.snippet),
        text(&input.taint_chain),
        text(&input.auth_required),
    ]
    .into_iter()
    .filter(|part| !part.is_empty())
    .collect::<Vec<_>>()
    .join(" ");
    PolicyContext {
        title,
        primary,
        full,
    }
}

fn cap(current: &str, maximum: &str) -> String {
    if rank(current) > rank(maximum) {
        maximum.to_string()
    } else {
        current.to_string()
    }
}

fn append_reason(existing: &str, marker: &str, reason: &str) -> String {
    let previous = text(existing);
    if previous.contains(marker) {
        return previous;
    }
    if previous.is_empty() {
        format!("{marker} {reason}")
    } else {
        format!("{previous}\n{marker} {reason}")
    }
}

pub fn apply_severity_policy(input: &SeverityPolicyInput) -> SeverityPolicyResult {
    let current = normalize_severity(&input.severity);
    let original_raw = text(&input.severity_original);
    let original = if original_raw.is_empty() {
        None
    } else {
        Some(normalize_severity(&original_raw))
    };
    let ctx = context(input);
    let Some(rule) = rules().iter().find(|rule| (rule.matches)(&ctx)) else {
        return SeverityPolicyResult {
            severity: current,
            severity_original: original,
            regrade_reason: none_if_empty(&text(&input.regrade_reason)),
            changed: false,
            rule_id: None,
            reason: None,
            protected: false,
        };
    };
    let final_severity = cap(&current, rule.target);
    let changed = final_severity != current;
    let marker = format!("[自动降级:{}]", rule.id);
    SeverityPolicyResult {
        severity: final_severity,
        severity_original: if changed {
            Some(original.unwrap_or(current))
        } else {
            original
        },
        regrade_reason: if changed {
            Some(append_reason(&input.regrade_reason, &marker, rule.reason))
        } else {
            none_if_empty(&text(&input.regrade_reason))
        },
        changed,
        rule_id: Some(rule.id.to_string()),
        reason: Some(rule.reason.to_string()),
        protected: false,
    }
}

fn none_if_empty(value: &str) -> Option<String> {
    if value.is_empty() {
        None
    } else {
        Some(value.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn titled(title: &str, severity: &str) -> SeverityPolicyResult {
        apply_severity_policy(&SeverityPolicyInput {
            title: title.into(),
            severity: severity.into(),
            ..SeverityPolicyInput::default()
        })
    }

    #[test]
    fn resource_issues_cap_at_low() {
        for title in [
            "请求体无大小限制导致内存耗尽 OOM",
            "后台任务连接泄漏导致连接池耗尽",
            "正则灾难性回溯导致 ReDoS",
            "递归无深度限制导致栈溢出拒绝服务",
        ] {
            let result = titled(title, "high");
            assert_eq!(result.severity, "low", "{title}");
            assert_eq!(
                result.rule_id.as_deref(),
                Some("low.resource-stability"),
                "{title}"
            );
            assert_eq!(result.severity_original.as_deref(), Some("high"), "{title}");
        }
        let shell = apply_severity_policy(&SeverityPolicyInput {
            title: "LinuxShellExecutor.execute —— 超时后后台进程泄漏导致进程表/资源耗尽".into(),
            category: "资源耗尽-命令执行".into(),
            description: "超时后将命令添加 & 后缀用 ProcessBuilder(\"/bin/bash\",\"-c\",command) 重新后台执行，耗尽系统进程表导致 DoS，并非命令注入或未授权 RCE".into(),
            severity: "critical".into(),
            ..SeverityPolicyInput::default()
        });
        assert_eq!(shell.severity, "low");
        assert_eq!(shell.rule_id.as_deref(), Some("low.resource-stability"));
        assert!(!shell.protected);
    }

    #[test]
    fn configuration_caps_at_info() {
        for title in [
            "缺少 X-Frame-Options 安全响应头",
            "Server Banner 版本号暴露",
            "Swagger API 文档公开但接口正常鉴权",
            "Source Map 暴露但不包含密钥",
        ] {
            let result = titled(title, "high");
            assert_eq!(result.severity, "info", "{title}");
            assert_eq!(
                result.rule_id.as_deref(),
                Some("info.configuration"),
                "{title}"
            );
        }
        let php = apply_severity_policy(&SeverityPolicyInput {
            title: "生产环境使用 PHP 内置开发服务器".into(),
            category: "不安全默认配置、容器安全缺陷".into(),
            description: "Dockerfile 使用 php -S 0.0.0.0:8000，单线程易 DoS，缺少安全头".into(),
            severity: "high".into(),
            severity_original: "critical".into(),
            regrade_reason: "原 critical 偏高。主要危害是易受 DoS，未达到'完全接管/大规模脱库/未授权 RCE'的 critical 标准。".into(),
            ..SeverityPolicyInput::default()
        });
        assert_eq!(php.severity, "info");
        assert_eq!(php.rule_id.as_deref(), Some("info.configuration"));
        let artisan = apply_severity_policy(&SeverityPolicyInput {
            title: "Docker 生产环境使用 Laravel 内置开发服务器（php artisan serve）".into(),
            category: "安全配置错误".into(),
            severity: "high".into(),
            ..SeverityPolicyInput::default()
        });
        assert_eq!(artisan.severity, "info");
        assert_eq!(artisan.rule_id.as_deref(), Some("info.configuration"));
    }

    #[test]
    fn weak_controls_and_reflected_xss_cap_at_low() {
        for title in [
            "登录接口缺少速率限制",
            "密码策略偏弱且复杂度不足",
            "CORS 配置允许任意来源，但接口无敏感数据",
            "搜索参数存在反射型 XSS",
            "logout.php—登出请求的CSRF防护 (formhash验证) 被注释禁用",
            "CSRF防护完全缺失",
        ] {
            assert_eq!(titled(title, "critical").severity, "low", "{title}");
        }
        let reflected = apply_severity_policy(&SeverityPolicyInput {
            title: "请求 URI 反射型 XSS".into(),
            description: "未经转义后通过 innerHTML 注入页面".into(),
            severity: "critical".into(),
            ..SeverityPolicyInput::default()
        });
        assert_eq!(reflected.severity, "low");
        assert_eq!(reflected.rule_id.as_deref(), Some("low.frontend"));
    }

    #[test]
    fn sink_ssrf_caps_unless_an_entry_is_named() {
        for title in [
            "_dfsockopen—核心网络函数无协议限制+跟随重定向+回退至fopen",
            "curl_file_get_contents/dzz_file_get_contents——核心函数无协议限制+跟随重定向+SSL禁用",
            "curl\\_file\\_get\\_contents/dzz\\_file\\_get\\_contents—核心函数无协议限制+跟随重定向+SSL禁用",
            "curl_exec_redir——自定义重定向追踪未校验重定向目标IP",
            "curl\\_exec\\_redir—自定义重定向追踪未校验重定向目标IP",
            "CURLOPT_FOLLOWLOCATION 开启 SSRF 内网穿透",
        ] {
            let result = apply_severity_policy(&SeverityPolicyInput {
                title: title.into(),
                severity: "critical".into(),
                category: "SSRF".into(),
                ..SeverityPolicyInput::default()
            });
            assert_eq!(result.severity, "low", "{title}");
            assert_eq!(result.rule_id.as_deref(), Some("low.sink-ssrf-primitive"), "{title}");
        }
        let with_entry = apply_severity_policy(&SeverityPolicyInput {
            title: "admin/appmarket/edit.php后台应用图标编辑处直接SSRF（$_GET['iconnew']未经校验传入curl_exec）".into(),
            category: "SSRF".into(),
            severity: "high".into(),
            ..SeverityPolicyInput::default()
        });
        assert_eq!(with_entry.severity, "high");
        assert_eq!(with_entry.rule_id, None);
        assert!(!with_entry.changed);
        let call_site = titled(
            "class\\_image.php:133—dfsockopen传入外部图片路径可能导致SSRF",
            "high",
        );
        assert_eq!(call_site.severity, "high");
        assert!(!call_site.changed);
    }

    #[test]
    fn theoretical_issues_become_info_and_rules_never_raise() {
        let result = apply_severity_policy(&SeverityPolicyInput {
            title: "潜在整数溢出".into(),
            description: "输入不可控，无法由外部触发".into(),
            severity: "medium".into(),
            ..SeverityPolicyInput::default()
        });
        assert_eq!(result.severity, "info");
        assert_eq!(result.rule_id.as_deref(), Some("info.theoretical"));

        let first = apply_severity_policy(&SeverityPolicyInput {
            title: "内存泄漏导致资源耗尽".into(),
            severity: "critical".into(),
            regrade_reason: "模型原始理由".into(),
            ..SeverityPolicyInput::default()
        });
        assert_eq!(first.severity, "low");
        assert!(first
            .regrade_reason
            .as_deref()
            .unwrap()
            .contains("[自动降级:low.resource-stability]"));
        let second = apply_severity_policy(&SeverityPolicyInput {
            title: "内存泄漏导致资源耗尽".into(),
            severity: first.severity.clone(),
            severity_original: first.severity_original.clone().unwrap_or_default(),
            regrade_reason: first.regrade_reason.clone().unwrap_or_default(),
            ..SeverityPolicyInput::default()
        });
        assert_eq!(second.severity, "low");
        assert!(!second.changed);
        assert_eq!(
            second
                .regrade_reason
                .as_deref()
                .unwrap()
                .matches("[自动降级:low.resource-stability]")
                .count(),
            1
        );
        assert_eq!(titled("请求体无上限导致 OOM", "info").severity, "info");
    }

    #[test]
    fn non_low_value_findings_keep_the_red_team_rating() {
        let sqli = apply_severity_policy(&SeverityPolicyInput {
            title: "author__not_in 未经 absint 拼入 NOT IN 导致 SQL 注入".into(),
            severity: "low".into(),
            severity_original: "critical".into(),
            ..SeverityPolicyInput::default()
        });
        assert_eq!(sqli.severity, "low");
        assert!(!sqli.changed);
        assert_eq!(sqli.rule_id, None);
        let rce = titled("未授权命令注入导致远程代码执行", "critical");
        assert_eq!(rce.severity, "critical");
        assert!(!rce.changed);
        let takeover = apply_severity_policy(&SeverityPolicyInput {
            title: "任意用户密码可被修改导致账号接管".into(),
            severity: "medium".into(),
            severity_original: "critical".into(),
            ..SeverityPolicyInput::default()
        });
        assert_eq!(takeover.severity, "medium");
        assert!(!takeover.changed);
        let dos = apply_severity_policy(&SeverityPolicyInput {
            title: "请求体无限制造成资源耗尽 DoS".into(),
            severity: "high".into(),
            regrade_reason: "实际可利用性较低。\n[自动降级:low.resource-stability] 纯资源或稳定性问题，不涉及 RCE 或代码执行".into(),
            ..SeverityPolicyInput::default()
        });
        assert_eq!(dos.severity, "low");
        let history = apply_severity_policy(&SeverityPolicyInput {
            title: "历史记录中的命令注入".into(),
            severity: "low".into(),
            severity_original: "critical".into(),
            ..SeverityPolicyInput::default()
        });
        assert_eq!(history.severity, "low");
        assert!(!history.changed);
    }

    #[test]
    fn lifecycle_transport_cors_and_headers() {
        for title in [
            "API令牌双重安全机制失效——永久有效+明文存储",
            "Bearer Token 无主动失效/撤销机制——Token 签发后永久有效",
            "JWT令牌永不过期——createAccessToken/createServiceToken缺失withExpiresAt()",
            "Sanctum API令牌永不过期——需DB泄露配合利用",
            "logout 登出后 Session 未吊销仍可继续使用",
        ] {
            let result = titled(title, "critical");
            assert_eq!(result.severity, "low", "{title}");
            assert_eq!(
                result.rule_id.as_deref(),
                Some("low.credential-lifecycle"),
                "{title}"
            );
        }
        assert_eq!(
            titled("JWT私钥硬编码可伪造任意身份令牌且令牌永不过期", "critical").severity,
            "critical"
        );
        assert_eq!(
            titled("Refresh Token密钥硬编码可伪造长期有效令牌", "critical").severity,
            "critical"
        );
        for title in [
            "HTTPS强制默认关闭",
            "缺少HTTPS强制跳转导致凭证明文传输",
            "config.TEMPLATE.inc.php —— force_login_ssl默认关闭登录凭证明文传输",
            "REDIRECT_TO_HTTPS=0 默认禁用 HTTPS 重定向",
        ] {
            let result = titled(title, "high");
            assert_eq!(result.severity, "low", "{title}");
            assert_eq!(
                result.rule_id.as_deref(),
                Some("low.transport-tls"),
                "{title}"
            );
        }
        let open = apply_severity_policy(&SeverityPolicyInput {
            title: "API 插件 Access-Control-Allow-Origin: * 任意网站可跨域读取 API".into(),
            category: "CORS跨域配置".into(),
            severity: "critical".into(),
            ..SeverityPolicyInput::default()
        });
        assert_eq!(open.severity, "low");
        assert_eq!(open.rule_id.as_deref(), Some("low.cors-open"));
        let creds = apply_severity_policy(&SeverityPolicyInput {
            title: "CORS配置回显Origin头跨域凭据泄露".into(),
            category: "CORS跨域配置".into(),
            severity: "high".into(),
            ..SeverityPolicyInput::default()
        });
        assert_eq!(creds.severity, "high");
        assert!(!creds.changed);
        let steal = apply_severity_policy(&SeverityPolicyInput {
            title: "CORS JSON/JSONP模板允许跨域且携带凭据导致敏感数据可被跨域窃取".into(),
            category: "CORS跨域配置".into(),
            severity: "high".into(),
            ..SeverityPolicyInput::default()
        });
        assert_eq!(steal.severity, "high");
        for title in [
            "前端缺失X-Frame-Options/XSS点击劫持",
            "缺失 Content-Security-Policy 头——任意脚本执行",
            "缺少 HSTS / Strict-Transport-Security 响应头",
        ] {
            let result = titled(title, "high");
            assert_eq!(result.severity, "info", "{title}");
            assert_eq!(
                result.rule_id.as_deref(),
                Some("info.security-headers"),
                "{title}"
            );
        }
    }
}

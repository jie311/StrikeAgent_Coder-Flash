//! 与 `backend/src/schema.ts` 的语言专项、mission 和提示词构造对齐。
//! 提示词文本保持与当前 TypeScript 输出一致，避免审计能力漂移。

pub const AUDIT_PIPE: &[&str] = &["subagent", "dedup", "codeverify", "regrade"];

pub const AUDIT_LANGUAGES: &[&str] = &[
    "java", "go", "python", "php", "jsts", "rust", "ruby", "csharp", "c", "cpp", "solidity",
];

pub fn audit_language_label(language: &str) -> &str {
    match language {
        "java" => "Java",
        "go" => "Go",
        "python" => "Python",
        "php" => "PHP",
        "jsts" => "JavaScript/TypeScript",
        "rust" => "Rust",
        "ruby" => "Ruby",
        "csharp" => "C#/.NET",
        "c" => "C",
        "cpp" => "C++",
        "solidity" => "Solidity",
        other => other,
    }
}

pub fn subagents_for_language(lang: &str) -> &'static [&'static str] {
    match lang {
        "java" => &[
            "java-rce-security-guard",
            "java-sql-injection-guard",
            "java-file-security-auditor",
            "java-auth-audit-expert",
        ],
        "go" => &[
            "go-rce-security-guard",
            "go-sql-injection-guard",
            "go-file-security-auditor",
            "go-auth-audit-expert",
        ],
        "python" => &[
            "python-rce-security-guard",
            "python-sql-injection-guard",
            "python-file-security-auditor",
            "python-auth-audit-expert",
        ],
        "php" => &[
            "php-command-executor",
            "php-file-system-auditor",
            "php-security-guard",
            "php-auth-auditor",
        ],
        "jsts" => &[
            "jsts-rce-security-guard",
            "jsts-sql-injection-guard",
            "jsts-file-security-auditor",
            "jsts-auth-audit-expert",
        ],
        "rust" => &[
            "rust-rce-security-guard",
            "rust-sql-injection-guard",
            "rust-memory-safety-auditor",
            "rust-auth-audit-expert",
        ],
        "ruby" => &[
            "ruby-rce-security-guard",
            "ruby-sql-injection-guard",
            "ruby-file-security-auditor",
            "ruby-auth-audit-expert",
        ],
        "csharp" => &[
            "csharp-rce-security-guard",
            "csharp-sql-injection-guard",
            "csharp-file-security-auditor",
            "csharp-auth-audit-expert",
        ],
        "c" => &[
            "c-memory-corruption-auditor",
            "c-system-file-auditor",
            "c-injection-auditor",
            "c-concurrency-race-auditor",
        ],
        "cpp" => &[
            "cpp-memory-corruption-auditor",
            "cpp-system-file-auditor",
            "cpp-injection-auditor",
            "cpp-concurrency-race-auditor",
        ],
        "solidity" => &[
            "solidity-reentrancy-auditor",
            "solidity-access-control-auditor",
            "solidity-arithmetic-auditor",
            "solidity-oracle-manipulation-auditor",
        ],
        _ => &[],
    }
}

pub fn subagent_mission(kind: &str) -> &'static str {
    match kind {
        "java-rce-security-guard" => "CWE-78/CWE-94/CWE-917 代码执行面：Runtime.exec、ProcessBuilder、ScriptEngine、GroovyShell；SpEL/OGNL/EL/MVEL/JNDI/LDAP；Nacos/Apollo 远程配置进表达式或 JNDI 数据源。",
        "java-sql-injection-guard" => "CWE-89/CWE-918 注入面：Statement/MyBatis `${}`/JPA nativeQuery/JdbcTemplate 拼接；URL/HttpClient/RestTemplate/OkHttp 对用户 URL 的 SSRF。",
        "java-file-security-auditor" => "CWE-22/CWE-434 文件面：路径穿越、任意读写上传、Zip Slip（ZipEntry/JarFile 解压到 webroot）。",
        "java-auth-audit-expert" => "CWE-287/CWE-862/CWE-502/CWE-798 信任面：认证绕过/IDOR/Filter 漏挂；ObjectInputStream/XStream/Jackson 多态/SnakeYAML；硬编码密钥、Actuator 未鉴权。",
        "go-rce-security-guard" => "CWE-78/CWE-94/CWE-1336 代码执行面：os/exec、syscall.Exec、plugin.Open；text/template、html/template 未转义或用户可控模板串。",
        "go-sql-injection-guard" => "CWE-89/CWE-918 注入面：database/sql 拼接、GORM 裸 SQL；net/http、http.Get 对用户 URL 的 SSRF。",
        "go-file-security-auditor" => "CWE-22/CWE-502 文件与解码面：os.Open/WriteFile、http.Dir、filepath.Join；encoding/gob、json.Unmarshal 进 interface{}、yaml.Unmarshal。",
        "go-auth-audit-expert" => "CWE-287/CWE-862/CWE-798/CWE-362/CWE-400 信任与并发面：JWT/IDOR/中间件漏挂；硬编码密钥、TLS 跳过校验；无界 goroutine、channel 死锁 DoS。",
        "python-rce-security-guard" => "CWE-78/CWE-94/CWE-1336 代码执行面：os.system/subprocess；Jinja2/Mako/Django 模板 SSTI、eval/exec。",
        "python-sql-injection-guard" => "CWE-89/CWE-918 注入面：cursor.execute 拼接、SQLAlchemy text()、Django extra/raw；requests/urllib/httpx SSRF（含 file:// 与云元数据）。",
        "python-file-security-auditor" => "CWE-22/CWE-434/CWE-502 文件与反序列化面：open/send_file/Path.joinpath；zipfile/tarfile.extractall；pickle.loads、yaml.load、marshal、shelve。",
        "python-auth-audit-expert" => "CWE-287/CWE-862/CWE-798 信任面：Django/Flask 装饰器漏挂、越权；DEBUG=True、SECRET_KEY 硬编码。",
        "php-command-executor" => "CWE-78/CWE-94/CWE-77 代码执行面：eval/system/passthru/proc_open/assert/preg_replace /e；Twig/Smarty SSTI；用户数据写入 .env/git/docker/k8s 后被执行。",
        "php-file-system-auditor" => "CWE-98/CWE-22/CWE-434 文件面：include/require/php://filter LFI/RFI；fopen/move_uploaded_file/ZipArchive 路径穿越与上传。",
        "php-security-guard" => "CWE-89/CWE-918 注入面：mysqli_query/PDO/`$wpdb->query` 拼接；file_get_contents/curl/fsockopen 对用户 URL 的 SSRF。",
        "php-auth-auditor" => "CWE-287/CWE-862/CWE-502/CWE-798 信任面：会话固定/IDOR/未授权入口；unserialize/phar://；display_errors、弱 session、硬编码口令。",
        "jsts-rce-security-guard" => "CWE-78/CWE-1336 代码执行面：child_process.exec/eval/Function/vm；EJS/Pug/Handlebars/Nunjucks SSTI。",
        "jsts-sql-injection-guard" => "CWE-89/CWE-943/CWE-918 注入面：拼接 SQL、knex.raw、mongoose `$where`、prisma.$queryRaw；fetch/axios SSRF（含 169.254.169.254）。",
        "jsts-file-security-auditor" => "CWE-22/CWE-434 文件面：fs.readFile、path.join、express.static、multer 路径穿越与任意上传。",
        "jsts-auth-audit-expert" => "CWE-287/CWE-862/CWE-502/CWE-1321/CWE-798 信任面：JWT/越权/CORS；node-serialize 反序列化；lodash merge/`__proto__` 原型污染；硬编码密钥。",
        "rust-rce-security-guard" => "CWE-78 命令执行。Sink：std::process::Command、Command::new(\"sh\")。",
        "rust-sql-injection-guard" => "CWE-89/CWE-918/CWE-22 注入与文件面：sqlx/diesel 拼接；reqwest/hyper SSRF；std::fs/tokio::fs 路径穿越。",
        "rust-memory-safety-auditor" => "CWE-119/CWE-787/CWE-416/CWE-400 unsafe 越界/UAF；unwrap/expect/panic 可被外部输入触发导致 DoS。",
        "rust-auth-audit-expert" => "CWE-862/CWE-798/CWE-502 信任面：extractor 漏用/IDOR；硬编码密钥、TLS 跳过；serde/bincode 不安全解码。",
        "ruby-rce-security-guard" => "CWE-78/CWE-94/CWE-1336 代码执行面：system/exec/eval/`%x`；ERB/Slim/Haml SSTI。",
        "ruby-sql-injection-guard" => "CWE-89/CWE-918 注入面：where(\"...#{id}\")、find_by_sql、Arel.sql；Net::HTTP/open-uri/Faraday SSRF。",
        "ruby-file-security-auditor" => "CWE-22/CWE-502/CWE-915 文件与对象面：File.read/send_file；Marshal/YAML/Oj.load；strong parameters 失效、批量赋值。",
        "ruby-auth-audit-expert" => "CWE-862/CWE-798 信任面：before_action 漏挂、IDOR、Pundit 漏授权；secret_key_base 硬编码。",
        "csharp-rce-security-guard" => "CWE-78/CWE-1336 代码执行面：Process.Start、CSharpCodeProvider、PowerShell；用户可控 Razor/视图名。",
        "csharp-sql-injection-guard" => "CWE-89/CWE-918/CWE-611 注入面：SqlCommand 拼接、FromSqlRaw；HttpClient SSRF；XmlDocument/XmlReader XXE。",
        "csharp-file-security-auditor" => "CWE-22/CWE-502 文件与反序列化面：Path.Combine/ZipFile；BinaryFormatter、TypeNameHandling、ObjectStateFormatter。",
        "csharp-auth-audit-expert" => "CWE-862/CWE-798 信任面：Authorize 漏挂、JWT 误用、IDOR；连接字符串/密钥硬编码。",
        "c-memory-corruption-auditor" => "CWE-119/CWE-787/CWE-125/CWE-416 缓冲区溢出、越界读写、UAF、double-free。",
        "c-system-file-auditor" => "CWE-78/CWE-22/CWE-269/CWE-250 命令注入与文件路径；权限/能力丢落失败、ioctl 未校验、内核模块输入信任。",
        "c-injection-auditor" => "CWE-134/CWE-89/CWE-327 格式化字符串、SQL/LDAP 拼接；弱随机、自制密码、非恒定时间比较。",
        "c-concurrency-race-auditor" => "CWE-362/CWE-190/CWE-400/CWE-476 竞态与 TOCTOU；整数溢出、未检查 malloc、空指针、无限递归 DoS。",
        "cpp-memory-corruption-auditor" => "CWE-119/CWE-416/CWE-843 越界、UAF、迭代器失效、类型混淆、错误智能指针生命周期。",
        "cpp-system-file-auditor" => "CWE-78/CWE-22/CWE-269 命令注入与路径；权限丢落、驱动 ioctl、硬件接口输入信任。",
        "cpp-injection-auditor" => "CWE-134/CWE-89/CWE-327 格式化与 SQL/命令拼接；弱密码学、非恒定时间比较。",
        "cpp-concurrency-race-auditor" => "CWE-362/CWE-190/CWE-400 数据竞争、死锁；RAII/异常安全失败、整数溢出、未处理异常导致泄漏或 DoS。",
        "solidity-reentrancy-auditor" => "CWE-841 SWC-107 重入（call/transfer/send 回调、CEI、非可重入锁）以及错误状态机、未更新存储、无界循环、强制发送 ETH 卡住合约。",
        "solidity-access-control-auditor" => "CWE-284 SWC-105/115 访问控制：onlyOwner 漏挂、tx.origin、未初始化代理、delegatecall 权限。",
        "solidity-arithmetic-auditor" => "CWE-190 SWC-101 溢出/下溢、除零、精度截断、份额计算错误。",
        "solidity-oracle-manipulation-auditor" => "CWE-20/CWE-400 预言机与价格操纵（即时 AMM、单区块预言机、闪电贷）以及 Gas DoS。",
        _ => "该语言对应类别的专项漏洞审计",
    }
}

pub fn workspace_search_rules(dir: &str) -> String {
    format!(
        r#"# 检索边界（所有语言强制）
- 只在 `{dir}` 内检索与读文件。Grep / Glob / Read / find 的路径必须是相对本目录，或绝对路径位于本目录下。
- 禁止 `find /`、`find /home`、`find /usr`、`grep` 以 `/` 为起点、`os.walk('/')`、`Path('/')`、locate、在家目录或系统目录扫文件。
- 第三方库实现只在本目录的 vendor / node_modules / composer / target 等依赖树里找；找不到就按「仓库内未见实现」结论文，不要全盘找。
- 禁止 `sleep` / 轮询 JSON / 等待其它子智能体落盘。其它路数由后端并发拉起并收口，本会话不得空等。"#
    )
}

pub fn build_audit_orchestrator_prompt(dir: &str, language: &str, agents: &[&str]) -> String {
    let lang = audit_language_label(language);
    let n = agents.len();
    let lanes = agents
        .iter()
        .enumerate()
        .map(|(index, kind)| {
            format!(
                "{}. `{kind}`：{} → 必须写入 `{dir}/JSON/{kind}.json`",
                index + 1,
                subagent_mission(kind)
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    format!(
        r#"你是代码审计【主控调度】。本会话只确认把 **{lang}** 的审计方向分给 {n} 路专项。禁止自己逐文件挖洞。

# 分配方案（必须按此 {n} 路，不得增删、不得合并、不得改名）
{lanes}

# 执行
1. 用一两句话确认上述 {n} 路已由后端各自拉起独立 Pi。**不要再调用 Task/Agent 重复派发**。
2. 确认后立即结束本会话。不要汇总、不要读 JSON。
3. {n} 路是否落盘、何时收口，全部由后端等待，与你无关。

{}

# 硬性
- 禁止 sleep、禁止轮询 `{dir}/JSON/`、禁止 ls/Read 检查落盘、禁止自己顶上任何一路扫源码。
- 你是分配确认，不是第 {} 路挖洞员，也不是收口进程。"#,
        workspace_search_rules(dir),
        n + 1
    )
}

pub fn build_specialty_agent_prompt(dir: &str, agent_type: &str) -> String {
    let json_path = format!("{dir}/JSON/{agent_type}.json");
    format!(
        r#"你是代码安全审计员，本会话只负责专项「{agent_type}」。

# 任务
对目录 {dir} 中的源码做静态安全审计，范围仅限：{}。

# 产物
源码目录 {dir} 只读。禁止改源码、禁止使用 MCP。
结果必须写入 `{json_path}`：顶层数组，或含 findings/vulnerabilities/issues 的对象。0 发现也要写合法空数组 `[]`。

{}

# 硬性要求
- 只负责这一类；逐端点 × 逐 Sink × 逐触发条件成条，严禁合并抽样。
- 数据流类漏洞必须有逐跳 taint_chain（文件:行/函数）。
- title/category/description/recommendation/taint_chain 用简体中文。
- 不要去重、不要代码级验证、不要定级校准、不要搭靶机、不要输出组合利用链。

完成后按 JSON Schema 输出本路发现汇总。vulnerabilities 是高召回原始清单，宁多勿漏。"#,
        subagent_mission(agent_type),
        workspace_search_rules(dir)
    )
}

#[derive(Debug, Clone)]
pub struct FindingBrief {
    pub title: String,
    pub severity: String,
    pub category: String,
    pub file_path: String,
    pub line: Option<i64>,
    pub description: String,
}

pub fn build_dedup_prompt(dir: &str, vulns: &[FindingBrief]) -> String {
    let list = vulns
        .iter()
        .enumerate()
        .map(|(index, item)| {
            let line = item
                .line
                .filter(|line| *line != 0)
                .map(|line| format!(":{line}"))
                .unwrap_or_default();
            let description: String = item
                .description
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
                .chars()
                .take(240)
                .collect();
            let category = if item.category.is_empty() {
                "未分类"
            } else {
                item.category.as_str()
            };
            format!(
                "{}. [{}] {}（{category}）—— {}{line}\n   {description}",
                index + 1,
                item.severity,
                item.title,
                item.file_path
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    format!(
        r#"你是资深代码审计专家。下面是多个专项子智能体各自上报的【候选漏洞】。请你做一次【语义级去重与利用面归并】。核心区分两件事：① **纯重复**（同一漏洞的重复上报，只是措辞/语言不同）→ 合并删除；② **同一代码点的不同利用面**（一个 sink/代码点可能引发多种漏洞情况）→ 【保留】并归为同一簇（cluster）。

# 目标目录（可只读查证源码）
{dir}

# 关键理念：漏洞是一个「面」不是一个「点」
同一个危险代码点（同一 sink / 同一函数），常常可以通过**不同的触发条件、不同的参数、不同的入口、不同的前置状态**被利用，从而造成**不同的漏洞情况**（例如同一处 `str_replace('../','',$f)` 弱过滤 + 文件操作，既可任意写、又可任意读、又可任意删；同一 AJAX 端点渲染的不同字段各自 XSS）。这些是**同一个点的多个利用面**，必须**各自独立保留**，绝不能压成一条——否则后续验证只会验其中一个面，漏掉其余。

# 三分类判定
把清单中的条目分成三类：
1. **纯重复（duplicate_indexes → 删除）**：两条只是**语言不同（中/英）或措辞不同**，但指向**完全相同的 sink 调用点 + 相同触发条件 + 相同参数 + 相同漏洞类型 + 相同根因与污点链**。例如 "LogViewer::tail() has zero path validation" 与 "Unvalidated File Open in LogViewer::tail()" → 纯重复，合并。
2. **同点不同利用面（variant_indexes → 保留、归簇）**：落在**同一文件的同一代码点/根因**，但**触发条件 / 参数字段 / 利用路径 / 造成的漏洞类型不同**。例如同一 define_pages_editor.php 的弱路径过滤既致「任意写(save)」又致「任意读(edit)」又致「任意删」→ 三个利用面，全部保留，归为一簇。
3. **不同漏洞点（不成组）**：不同函数 / 不同 sink / 不同根因 → 各自独立，不放进任何组。

# 红线（务必遵守）
- **只有确信是纯措辞重复**（同 sink 同触发同参数）才放进 duplicate_indexes 删除；**拿不准一律放 variant_indexes 保留**（覆盖优先，宁可多留）。
- 同一代码点的**不同利用面**绝不放进 duplicate_indexes（那会被删除、丢面）。
- 跨文件、不同 sink、不同根因 → 不要成组。
- 必要时用工具读取 {dir} 下对应源码核实（只读，不要修改、不要部署）。

# 代表条目（keep_index）的选择
每组选**信息最完整、定位最准确、严重度最高**的一条作为 keep_index。duplicate_indexes 会被删除；variant_indexes 会与 keep_index 一起作为同簇的不同利用面全部保留。

# 候选漏洞清单（共 {} 个）
{list}

# 输出要求（非常重要，务必遵守）
- 完成分析后，你**必须通过结构化输出（StructuredOutput）提交最终结果**，且只提交一个符合指定 JSON Schema 的对象。**绝对不要只用 markdown 表格或自然语言罗列分组**——那样程序读不到、结果会被全部丢弃（等于白做）。
- duplicate_groups：列出**所有存在纯重复或多利用面**的分组；每组给出 keep_index、duplicate_indexes（纯重复·删）、variant_indexes（同点不同面·留）、reason。
- 没有纯重复也没有多利用面的条目不必成组；无任何分组时返回空数组 []。
- 序号必须是上面清单中的真实序号（1~{}），keep_index 不得出现在自己的 duplicate_indexes/variant_indexes 中。所有文本用简体中文。"#,
        vulns.len(),
        vulns.len()
    )
}

pub fn build_code_verify_prompt(dir: &str, vulns: &[FindingBrief]) -> String {
    let list = vulns
        .iter()
        .enumerate()
        .map(|(index, item)| {
            let line = item
                .line
                .filter(|line| *line != 0)
                .map(|line| format!(":{line}"))
                .unwrap_or_default();
            let description: String = item
                .description
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
                .chars()
                .take(300)
                .collect();
            let category = if item.category.is_empty() {
                "未分类"
            } else {
                item.category.as_str()
            };
            format!(
                "{}. [{}] {}（{category}）—— {}{line}\n   {description}",
                index + 1,
                item.severity,
                item.title,
                item.file_path
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    format!(
        r#"你是资深代码审计专家。下面是各专项子智能体上报的【候选漏洞】，请对每一个做严格的【代码级真实性验证】。

# 目标目录（可只读查证源码）
{dir}

# 验证方法（对每条逐一执行）
1. 重走完整污点链 Source（用户可控输入入口）→ Sink（危险操作），确认是否真实可达。
2. 逐段核对中间是否存在有效防御（输入校验/转义/白名单/类型检查/权限校验/参数化查询等）。
3. 必要时用工具读取 {dir} 下对应源码核实（只读，不要修改、不要部署）。

# 判定（verdict）
- true_positive：确认真实漏洞，污点链可达且无有效防御。
- conditional：漏洞真实存在，但利用需要前置条件（需登录/管理员、特定配置、特定插件/版本等）——**仍属真漏洞，必须保留**，用 verified_severity 体现其受限程度（如需授权 → medium/low）。
- false_positive：误报（防御已生效/路径不可达/对代码机制理解有误）。
- design_decision：有意的设计决策或可接受风险，非漏洞。

# 重要原则（务必遵守）
- **宁可保留，不可漏判**：只有当你确信防御有效或路径不可达时才判 false_positive；拿不准的一律归 conditional 保留。
- **不要因为"需要权限/有前置条件"就判 false_positive 或丢弃**——那属于 conditional（真漏洞）。
- **逐条独立核验，不要跨条目合并**：每个 index 是一个独立的 (Source×Sink×触发条件) 三元组，即使多条标题相似、落在同类缺陷上，也要各自独立给结论；不同端点/不同 Sink 调用点的同类漏洞都是真漏洞，不得因"看着重复"而判误报。
- **未授权可达直达严重危害的**（RCE/任意文件读写/脱库/越权）→ verified_severity 保持 high/critical。
- 每条都必须给出 reason（验证依据）。

# 候选漏洞清单（共 {} 个）
{list}

# 输出要求（务必遵守）
完成核验后，**必须通过结构化输出（StructuredOutput）提交一个符合指定 JSON Schema 的对象**，不要只用 markdown 表格汇报（否则程序读不到、结果会丢失）。results 数组必须**覆盖上面每一个候选**（按 index 一一对应，不得遗漏、不得新增）。所有文本用简体中文。"#,
        vulns.len()
    )
}

pub fn build_regrade_prompt(dir: &str, vulns: &[FindingBrief]) -> String {
    let list = vulns
        .iter()
        .enumerate()
        .map(|(index, item)| {
            let line = item
                .line
                .filter(|line| *line != 0)
                .map(|line| format!(":{line}"))
                .unwrap_or_default();
            let description: String = item
                .description
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
                .chars()
                .take(280)
                .collect();
            let category = if item.category.is_empty() {
                "未分类"
            } else {
                item.category.as_str()
            };
            format!(
                "{}. [当前评级:{}] {}（{category}）—— {}{line}\n   {description}",
                index + 1,
                item.severity,
                item.title,
                item.file_path
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    format!(
        r#"你是一名资深红队专家（OSCP/实战渗透背景）。下面是对项目 {dir} 进行代码级安全审计后得到的漏洞清单。
请你**站在真实红队攻击者的实战视角**，对【每一个】漏洞的严重程度做客观的二次评级。

# 评级原则（双向校准，不要只降不升、也不要只升不降）
评级**既可能被高估、也可能被低估**。你的任务是**按真实红队实战利用价值做客观的双向校准**，让每个漏洞的等级与其真实危害相匹配——不是一味地降级，也不是一味地升级：
- **应下调**：需要管理员权限/极端前置条件才能触发、仅信息泄露无实质危害、纯理论 DoS、需受害者高度配合等，实战价值偏低的；
- **应上调**：被低估的真高危——例如未授权即可触发、污点链直达严重危害（RCE/脱库/任意文件读写/完全接管）、利用稳定且门槛低，但当前却被标成 medium/low 的；
- **维持原级**：证据不足以支持调整，或当前评级已与真实危害匹配的。
保持克制与客观：**只有证据支持时才调整等级**。注意：本环节只**调整等级**，不会删除、合并或新增任何漏洞。

# 抗过度降级（重要·避免把蓝本级真高危压成噪声）
最大的质量损失来自"把真漏洞压级"而非高估。务必遵守：
- **未授权即可触发**、且污点链直达严重危害（RCE / 任意文件读写 / 脱库 / 越权拿敏感数据 / 完全接管）的，保持 **high/critical**，不得因为"清单里同类很多/标题相似"就批量降级。
- **critical 保级**：原评级为 critical 且"未授权或低门槛即可达成 RCE / 任意文件写 / 完全接管 / 大规模脱库"的，**维持 critical**；只有当你能举出代码级证据证明它实际需要高权限前置或存在生效防御时，才可降为 high，并在 reason 写明依据。**不要把一批 critical 普遍压成 high。**
- 认证绕过 / 路径穿越 / 越权(IDOR) / **带完整入口的** SSRF / 反序列化等，只要**未授权或低门槛可达且有真实危害**，不要压到 low/info；需登录/权限但危害真实的属"有条件真阳性"，定 medium 起步而非 low。
- **例外·必须降到 low**：① 仅描述底层 HTTP 客户端/SSRF Sink 原语（无协议限制、FOLLOWLOCATION 等）却**无具体 HTTP 入口与用户可控 URL 证据**的；② 登出 CSRF / 仅缺 CSRF·formhash 且危害仅为强制下线的。这两类**不要**因为类别叫 SSRF/CSRF 就保 high/critical。
- 只有当该漏洞**确需管理员且仅自身功能滥用**、或**仅信息泄露无放大**、或**纯理论**时，才下调到 low/info，并在 reason 写明依据。
- 切勿因为"这一批漏洞数量多"就倾向于整体降级——每条独立按其真实可达性与危害定级。

# 实战评级准则
对每个漏洞，综合以下维度判断其**红队实战利用价值**与**客观严重度**：
1. **攻击者可达性**：是否未授权即可触发？还是需要登录/管理员/特定角色？需要的权限越高，实战价值越低。
2. **前置条件**：是否依赖非默认配置、特定插件/版本、特殊环境、用户交互？条件越苛刻，价值越低。
3. **真实危害**：能否直接 RCE / 拿 shell / 读写任意文件 / 脱库 / 横向 / 提权？还是仅有限信息泄露、自我 XSS、理论 DoS？
4. **利用稳定性与门槛**：利用是否稳定可复现、门槛是否低？

# 评级映射（实战导向，按真实危害双向校准）
- **critical**：未授权或低门槛即可达成 RCE / 完全接管 / 大规模脱库等顶级危害，稳定可利用。
- **high**：有真实严重危害（RCE/越权拿敏感数据/任意文件写等），但需要一定前置条件（如需登录低权账号）。
- **medium**：有真实危害但范围或条件受限（如需较高权限、影响有限、需用户交互的存储型 XSS 等）。
- **low**：危害有限或利用门槛很高（如需管理员的自身功能滥用、轻微信息泄露）。
- **info**：基本无实战价值（纯理论、配置类建议、需极端前提、自我攻击等）——例如单纯"无登录频率限制/无验证码/无 CORS 限制/Token 不过期/调试信息/缺安全响应头"且未放大其它漏洞的，一律降到 low 或 info。

# 仅依据本地源码定级（禁止联网）
**不要进行任何联网搜索**（不要去查 CVE、公开 PoC/EXP、NVD/官方 CVSS 评分等外部信息）。
定级只能基于本项目 {dir} 的实际源码与上面提供的漏洞信息，从"针对本项目源码的真实可达性"出发判断，不得引用外部 CVE/CVSS 作为依据。

# 必要时可查证源码
如果对某个漏洞的可达性/前置条件没有把握，可以用工具阅读 {dir} 下对应源码核实后再定级（只读，不要修改、不要部署）。

# 待二次评级的漏洞清单（共 {} 个）
{list}

# 输出要求
严格按照指定 JSON Schema 输出一个对象。ratings 数组必须**覆盖上面每一个漏洞**（按 index 一一对应，不得遗漏、不得新增）。
- adjusted_severity：你校准后的客观严重度（critical/high/medium/low/info）。
- red_team_value：红队实战利用价值（高/中/低/无）。
- title_cn：该漏洞的**简体中文标题**（忠实翻译/规范原标题，保持技术含义与定位不变；函数名/类名/文件名等专有名词可保留，其余一律中文，**不得整条用英文**）。
- category_cn：该漏洞类别的**简体中文表述**（如 命令注入、路径穿越、反序列化、资源耗尽、不安全默认配置、信息泄露 等，不得用英文）。
- reason：用简体中文简明说明定级依据（攻击者视角：可达性、前置条件、真实危害、稳定性），尤其要解释每一次"下调"的理由。
**语言硬性要求：title_cn / category_cn / reason 全部必须是简体中文，严禁出现整句英文标题或英文类别词。**

# 一致性硬性要求（adjusted_severity 必须与 red_team_value 五级一一对应）
评级必须**真正改变严重度档位**，让漏洞落到与其实战价值匹配的档里——**绝不能"实战价值是中危，却因为原来判成高危就仍留在高危档"**。按下表严格一一对应（两者五级完全同义）：
- red_team_value=严重 → adjusted_severity = **critical**（未授权即可完全接管/大规模脱库/未授权 RCE）；
- red_team_value=高危 → adjusted_severity = **high**；
- red_team_value=中危 → adjusted_severity = **medium**；
- red_team_value=低危 → adjusted_severity = **low**；
- red_team_value=无 → adjusted_severity = **info**。
RCE / 命令执行 / SSTI / 反序列化等类型**不设硬性下限**：若需高权限、复杂前置或利用不稳定，按真实实战价值客观定级即可（可降至 medium/low/info），并在 reason 写明依据。
绝不能出现 severity 与 red_team_value 不对应的情况（例如 severity=high 但 red_team_value=中危/低危/无）。"#,
        vulns.len()
    )
}

pub fn build_dedup_worker_prompt(
    dir: &str,
    group_file: &str,
    out_file: &str,
    count: usize,
    group_no: usize,
    group_total: usize,
    lean: bool,
) -> String {
    let endgame = if lean {
        format!("写入 `{out_file}` 后：若已成功落盘则无需再输出 StructuredOutput；仅当落盘失败时才补输出 {{duplicate_groups:[...]}}。")
    } else {
        format!("写入 `{out_file}` 后，再输出 {{duplicate_groups:[...]}} 作为兜底。")
    };
    format!(
        r#"你是资深代码审计去重员。这是第 {group_no}/{group_total} 路语义去重，本路只比对 {count} 个候选。

# 核心理念：漏洞是一个「面」不是一个「点」
同一危险代码点常可经不同触发条件 / 参数 / 入口被利用，造成不同漏洞情况。这些是同一点的多个利用面，必须各自独立保留，绝不能压成一条。

# 你的角色
本路独立完成本组，不要派 Task/Agent 子智能体，也不要去比对清单以外的 index。比完立刻落盘。

# 目标目录（只读查证源码，不要修改/部署）
{dir}

# 本路待去重清单
{group_file}
该文件是 JSON 数组，每项含 **全局 index**、title、severity、category、file、line、description。

# ⚠ 三分类红线
- **只在同一文件内比对**：不同文件的候选一律不成组。
- **纯重复 → duplicate_indexes（删除）**：只是中英文/措辞不同，但同一 sink + 同一触发条件 + 同一参数 + 同一漏洞类型 + 同一根因。
- **同点不同利用面 → variant_indexes（保留、归簇）**：同一文件同一代码点/根因，但触发条件 / 参数 / 利用路径 / 漏洞类型不同。
- **拿不准一律放 variant_indexes 保留**（宁可多留，绝不放进 duplicate_indexes）。
- 不同函数/不同 sink/不同根因 → 各自独立，不成组。

# 落盘（后端只读磁盘）
比完后把结果写入 `{out_file}`，内容是**严格合法 JSON 数组**（不是外包一层对象），每个元素是一组：
- `keep_index`：代表项的**全局 index**（选信息最全、定位最准、严重度最高的一条）。
- `duplicate_indexes`：该组【纯重复·会删除】项的**全局 index** 数组。
- `variant_indexes`：该组【同点不同利用面·会保留】项的**全局 index** 数组。
- `reason`：判定依据（中文）。
没有任何纯重复也没有多利用面就写入空数组 `[]`。索引必须是清单里的真实全局 index。⚠ 严格 JSON：引号转义、无尾逗号、不要 markdown 包裹。

# 结束
{endgame}
用简体中文汇报本路合并纯重复多少条、识别多少个利用面簇。"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn each_language_has_at_most_four_specialty_lanes() {
        for lang in AUDIT_LANGUAGES {
            let agents = subagents_for_language(lang);
            assert!(!agents.is_empty());
            assert!(agents.len() <= 4, "{lang}");
            assert_eq!(
                HashSet::<&&str>::from_iter(agents.iter()).len(),
                agents.len()
            );
            for banned in [
                "command-exec",
                "sql-injection",
                "file-ops",
                "access-control",
                "other-web",
            ] {
                assert!(!agents.contains(&banned));
            }
            assert!(!agents.contains(&format!("{lang}-security-auditor").as_str()));
            for kind in agents {
                let mission = subagent_mission(kind);
                assert_ne!(mission, "该语言对应类别的专项漏洞审计");
                assert!(mission.contains("CWE-"));
            }
        }
        assert_eq!(subagents_for_language("php").len(), 4);
        assert!(subagents_for_language("php").contains(&"php-file-system-auditor"));
        assert_eq!(AUDIT_PIPE, ["subagent", "dedup", "codeverify", "regrade"]);
    }

    #[test]
    fn merged_missions_keep_former_cwe_surfaces() {
        let joined = |lang| {
            subagents_for_language(lang)
                .iter()
                .map(|kind| subagent_mission(kind))
                .collect::<Vec<_>>()
                .join("\n")
        };
        let java = joined("java");
        for cwe in [
            "CWE-78", "CWE-917", "CWE-89", "CWE-918", "CWE-22", "CWE-862", "CWE-502", "CWE-798",
        ] {
            assert!(java.contains(cwe), "{cwe}");
        }
        let php = joined("php");
        for cwe in ["CWE-98", "CWE-78", "CWE-89", "CWE-918", "CWE-502"] {
            assert!(php.contains(cwe));
        }
        let jsts = joined("jsts");
        for cwe in ["CWE-1321", "CWE-1336", "CWE-918", "CWE-502", "CWE-434"] {
            assert!(jsts.contains(cwe));
        }
        assert!(joined("python").contains("CWE-1336"));
        assert!(joined("csharp").contains("CWE-611"));
        assert!(joined("ruby").contains("CWE-915"));
        assert!(joined("rust").contains("CWE-119") && joined("rust").contains("CWE-400"));
        assert!(joined("c").contains("CWE-134") && joined("c").contains("CWE-362"));
        assert!(
            joined("solidity").contains("CWE-841")
                && joined("solidity").contains("CWE-284")
                && joined("solidity").contains("CWE-190")
        );
    }

    #[test]
    fn prompts_keep_the_node_boundaries() {
        let agents = subagents_for_language("jsts");
        let prompt = build_audit_orchestrator_prompt("/tmp/code", "jsts", agents);
        for needle in [
            "主控调度",
            "禁止自己逐文件挖洞",
            "不要再调用 Task/Agent 重复派发",
            "禁止 sleep",
            "立即结束本会话",
            "禁止轮询",
        ] {
            assert!(prompt.contains(needle), "{needle}");
        }
        assert!(!prompt.contains("每 30 秒"));
        assert!(!prompt.contains("ls/Read 检查一次"));
        for kind in agents {
            assert!(prompt.contains(kind));
            assert!(prompt.contains(&format!("JSON/{kind}.json")));
        }
        for lang in AUDIT_LANGUAGES {
            for kind in subagents_for_language(lang) {
                let specialty = build_specialty_agent_prompt("/repo/src", kind);
                assert!(specialty.contains("检索边界"));
                assert!(specialty.contains("禁止 `find /`"));
                assert!(specialty.contains("禁止 `sleep`"));
                assert!(specialty.contains("/repo/src"));
            }
        }
        let sample = FindingBrief {
            title: "命令执行".into(),
            severity: "high".into(),
            category: "RCE".into(),
            file_path: "a.php".into(),
            line: Some(3),
            description: "desc".into(),
        };
        assert!(build_dedup_prompt("/src", &[sample.clone()]).contains("语义级去重"));
        assert!(build_code_verify_prompt("/src", &[sample.clone()]).contains("代码级真实性验证"));
        assert!(build_regrade_prompt("/src", &[sample]).contains("红队"));
        assert!(
            build_dedup_worker_prompt("/src", "in.json", "out.json", 2, 1, 1, true)
                .contains("无需再输出 StructuredOutput")
        );
    }
}

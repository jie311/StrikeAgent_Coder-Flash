//! 与 `schema.ts` 里 runner 仍在调用的构造器逐字对齐。

use serde_json::{json, Value};
use std::sync::LazyLock;

fn unescape_template(raw: &str) -> String {
    let mut out = String::new();
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('`') => out.push('`'),
                Some('\\') => out.push('\\'),
                Some('$') => out.push('$'),
                Some('n') => out.push('\n'),
                Some(other) => { out.push('\\'); out.push(other); }
                None => out.push('\\'),
            }
        } else {
            out.push(ch);
        }
    }
    out
}

static AUTH: LazyLock<String> = LazyLock::new(|| unescape_template(include_str!("../schema/AUTH_MULTIPATH_RULE.txt")));
static LOW: LazyLock<String> = LazyLock::new(|| unescape_template(include_str!("../schema/LOW_VALUE.txt")));

const HIGH: i64 = 5;
const MED: i64 = 8;

fn text(value: &Value, key: &str) -> String {
    value.get(key).and_then(Value::as_str).unwrap_or("").to_string()
}
fn num(value: &Value, key: &str) -> i64 {
    value.get(key).and_then(Value::as_i64).unwrap_or(0)
}

pub fn env_spec_block(dir: &str, spec: &Value) -> String {
    let version = text(spec, "version");
    let system = text(spec, "systemName");
    let ver_line = if version.is_empty() {
        "工作目录中现有源码所对应的那个确切版本".to_string()
    } else if system.is_empty() {
        format!("**{version}**")
    } else {
        format!("**{system} {version}**")
    };
    let port = num(spec, "port");
    let project = text(spec, "projectName");
    format!(
        r#"# 环境规格
1. **用当前工作区源码搭建**：靶机必须运行 {ver_line}，即**直接使用 {dir} 下现有源码**构建运行。
   - Compose 中应用服务使用 `build:` 指向本工作区即可；不要改去拉别的版本、官方预构建应用镜像或 git clone 主分支。
   - 为了把服务跑起来，允许改本工作区里的配置、Dockerfile、compose、初始化脚本等；不必管 Git 是否干净、HEAD 是否对得上标签。
   - 依赖（vendor）、插件、主题若缺失，安装与当前源码约束兼容的版本即可。
2. **端口隔离**：宿主访问端口必须使用 **{port}**，靶机地址即 `http://localhost:{port}`。不要使用 8080 等其它端口，也**不得复用其它端口上已存在的、不属于本项目的容器**。
3. **容器归属隔离**：必须使用 compose 项目名 **{project}**（例如 `docker compose -p {project} up -d`，或在 compose 文件中设置 `name: {project}`）。这样容器才带 `com.docker.compose.project={project}` 标签，便于后续识别与清理。
4. **产物落本工作区**：生成的 `docker-compose.yml` / `Dockerfile` / `.env` 等必须写在 {dir} 内，不要写到别处。
5. 搭建完成后用 `http://localhost:{port}` 自测首页可访问即可。"#
    )
}

pub fn build_env_prompt(dir: &str, spec: &Value) -> String {
    let port = num(spec, "port");
    let project = text(spec, "projectName");
    let version = text(spec, "version");
    format!(
        r#"用 Docker / docker compose 为下面的项目源码搭建本地可访问的靶机运行环境。这一步与代码审计并行进行，目的是提前把环境准备好，**只搭建、不做漏洞利用验证**。

# 目标目录
{dir}

{block}

# 任务要求
1. 按上面的规格用 docker / docker compose 把该项目运行起来，处理好依赖、数据库、初始化与配置。
2. 尽量准备可用的高权限（管理员）和低权限测试账号；验证码、限流等挡路时，用配置、环境变量或必要的本地改动去掉即可。
3. 持续确认服务健康，确认靶机地址 `http://localhost:{port}` 可访问、账号可正常登录。
4. 搭建完成后**让容器保持运行**（不要 docker compose down/stop），便于后续利用验证阶段直接复用。
5. **不要进行任何漏洞利用或攻击验证**——那是后续独立阶段的工作。

# 硬性要求：把靶机交接信息写入 {dir}/TARGET_ENV.json
后续的**利用验证是另一个独立会话，看不到你这里的输出**，只能靠这个文件拿到登录凭据。因此你**必须**在项目根目录写入 `TARGET_ENV.json`（严格合法 JSON，字符串内引号转义），结构如下：
```json
{{
  "mode": "external",
  "url": "http://localhost:{port}",
  "login_url": "http://localhost:{port}/admin/login",
  "compose_project": "{project}",
  "compose_file": "docker-compose.code.yml",
  "version": "{version}",
  "source_version": "从本工作区源码读取的确切版本，必须与 version 完全相同",
  "source_commit": "git rev-parse HEAD 的完整提交哈希；无 Git 时填写 null",
  "source_fingerprint": "无 Git 时源码目录 SHA-256；有 Git 时填写 null",
  "build_provenance": "local-source",
  "runtime_version": "实际运行时版本，必须与 source_version 完全相同",
  "runtime_version_proof": {{
    "type": "http",
    "target": "http://localhost:{port}/公开版本接口",
    "contains": "必须在实时响应/日志/文件中出现的版本或提交文本"
  }},
  "accounts": [
    {{ "role": "admin", "username": "admin", "password": "实际可登录的密码" }},
    {{ "role": "user",  "username": "user",  "password": "实际可登录的密码" }}
  ],
  "registration": {{ "exists": true, "default_open": true, "note": "注册入口URL / 判定依据（是否默认开放、是否需管理员审核或邀请码）" }},
  "notes": "登录方式 / 特殊说明（如何携带会话、CSRF token 获取方式等）"
}}
```
要求：account 里的用户名密码**必须是你已实测能成功登录的**；至少提供一个管理员账号；写完后读回确认该文件能被 JSON 解析。版本字段尽量填写当前工作区能读到的值，缺了也不要为此判定搭建失败。

# 额外：判定「注册功能」（用于识别前台/未授权 RCE，务必如实填写 registration 字段）
在搭建/访问靶机时顺带判定该系统是否面向**匿名访客**开放自助注册：
- `registration.exists`：系统是否存在用户自助注册功能（true/false）。
- `registration.default_open`：在**默认安装配置**下，匿名访客是否**无需管理员审核/邀请码**即可自行注册并登录为普通用户（true/false）。若注册默认关闭、需管理员开启、需邀请码或需审核，填 false。
- 判定以**默认配置下的真实可注册性**为准（可实际走一遍注册流程验证），并在 note 里说明依据与注册入口。

# 结束语
完成后用简体中文简要说明：靶机地址、运行版本、已创建的账号、当前服务状态，并确认 TARGET_ENV.json 已写入。"#,
        block = env_spec_block(dir, spec)
    )
}

pub fn build_web_classify_prompt(code_dir: &str) -> String {
    format!(
        r#"你是“项目形态判定”专家。请判断位于下面工作区的这个代码仓库是否是一个【可部署的 Web 应用 / 含 Web 端】的项目，用于决定后续是否需要为它搭建 Web 靶机做远程利用验证。

# 待判定仓库目录
{code_dir}

# 判定为「含 Web 端」= has_web: true
- 存在真实、可运行的 Web 服务或站点：如 PHP 站点、Laravel/Symfony/ThinkPHP/Django/Flask/Spring Boot/Express/Koa/Next/Nuxt 等 Web 框架应用；含前端页面或后台管理；或对外提供 HTTP(S) 接口的服务端。

# 判定为「无 Web 端」= has_web: false
- 字典 / 爆破字典 / payload / webshell / POC / 漏洞样本集合（典型如 **SecLists**）：这类仓库里**虽然**可能含 index.php、templates/、web.xml、各种脚本样本，但它们只是**被审计的“素材样本”**，并非可部署的 Web 应用本体。
- 纯 CLI 工具、纯类库 / SDK / 框架组件、移动 App（Android/iOS）、桌面应用、小程序、中间件 / 内核模块等本身不提供 Web 服务的项目。

# 判定方法（重要）
- 使用 Grep/Read 工具与必要的文件阅读，聚焦仓库**根部与整体结构**（顶层目录布局、有无统一入口/框架骨架/依赖清单、README 说明的项目定位），而**不要**因为个别**深层嵌套的样本文件**（如 `Payloads/.../index.php`、`Web-Shells/.../web.xml`）就误判为 Web 应用。
- 判断“这是一个 Web 应用”还是“这是一堆包含 Web 素材的资料/字典”。

# 若判定为「含 Web 端」，再判定注册功能（has_registration / register_default_on）
- **has_registration**：该应用是否存在**用户自助注册**功能——即匿名访客可自行创建账号的入口。判定依据可包括：注册路由/控制器（如 `register`、`signup`、`RegisterController`、`/api/register`）、注册相关视图/表单、创建用户的 service/model 调用等。仅“后台由管理员添加用户”而无自助注册的，填 false。
- **register_default_on**：在**默认安装/初始配置**下，注册是否对匿名访客开放。注意区分“代码里有注册功能”和“默认是否启用”：许多系统有注册功能但默认关闭（需管理员在后台开启，或由配置项 / 环境变量 / 数据库设置 like `allow_registration`、`user_registration`、`enable_signup` 控制）。
  - 若代码/默认配置显示注册**默认开启**（或没有任何开关、路由直接可访问）→ true；
  - 若默认关闭、需管理员手动开启、或需邀请码/白名单 → false；
  - 无法确定时保守填 false。
- 非 Web 端项目（has_web=false）：has_registration 与 register_default_on 均填 false。

# 输出（严格）
只输出一个 JSON 对象，不要 markdown、不要多余文字：
{{ "has_web": true 或 false, "project_kind": "web|cli|library|mobile_app|desktop|miniprogram|middleware|plugin|wordlist|unknown", "has_registration": true 或 false, "register_default_on": true 或 false, "reason": "一句话中文理由" }}"#
    )
}

pub fn build_registration_classify_prompt(code_dir: &str) -> String {
    format!(
        r#"你是“Web 应用注册功能判定”专家。下面工作区里的项目**已确认是一个可部署的 Web 应用**。请你判断它是否提供【用户自助注册】功能，以及在默认安装配置下注册是否对匿名访客开放。

# 待判定仓库目录
{code_dir}

# has_registration —— 是否存在用户自助注册功能
- 用 Grep/Read 工具与文件阅读，定位**注册相关**的路由/控制器/视图/服务：
  - 路由/接口：如 `/register`、`/signup`、`/user/register`、`/api/register`、`/join`、`/account/create` 等；
  - 控制器/方法：如 `RegisterController`、`SignupController`、`createAccount`、`doRegister`、`store`（users）等；
  - 视图/模板：注册表单页面（register/signup 视图）；
  - 数据层：向用户表插入新用户的 create/insert 调用。
- **有**匿名访客可自行创建账号的入口 → has_registration = true；
- 仅**后台由管理员添加用户**、或完全没有注册入口 → false。

# register_default_on —— 默认安装下注册是否对匿名访客开放
- 区分“代码里有注册功能”和“默认是否启用”：许多系统有注册但默认关闭，由配置项/环境变量/数据库设置控制（如 `allow_registration`、`user_registration`、`enable_signup`、`registration_enabled`、`CUSTOMERS_APPROVAL` 等）。
- 请查这些开关的**默认值**（默认配置文件、安装脚本 seed、迁移默认值、常量默认）：
  - 默认开启，或根本没有开关、注册路由默认可直接访问 → true；
  - 默认关闭、需管理员手动开启、或需邀请码/白名单/审核 → false；
  - 无法确定时保守填 false。

# 输出（严格）
只输出一个 JSON 对象，不要 markdown、不要多余文字：
{{ "has_registration": true 或 false, "register_default_on": true 或 false, "reason": "一句话中文理由" }}"#
    )
}


pub fn remote_verify_batch_size(severity: &str) -> i64 {
    if severity.eq_ignore_ascii_case("medium") { MED } else { HIGH }
}

pub fn split_remote_batches(vulns: &[Value]) -> Vec<Vec<Value>> {
    let mut batches = Vec::new();
    let mut cur = Vec::new();
    let mut cur_limit = if vulns.is_empty() { HIGH } else { remote_verify_batch_size(&text(&vulns[0], "severity")) };
    for vuln in vulns {
        let limit = remote_verify_batch_size(&text(vuln, "severity"));
        if !cur.is_empty() && (cur.len() as i64 >= cur_limit || limit != cur_limit) {
            batches.push(std::mem::take(&mut cur));
        }
        cur_limit = limit;
        cur.push(vuln.clone());
        if cur.len() as i64 >= cur_limit {
            batches.push(std::mem::take(&mut cur));
        }
    }
    if !cur.is_empty() { batches.push(cur); }
    batches
}

pub fn format_remote_batch_plan(batches: &[Vec<Value>]) -> String {
    if batches.is_empty() { return "（无待验证漏洞）".into(); }
    batches.iter().enumerate().map(|(i, batch)| {
        let limit = remote_verify_batch_size(batch.first().map(|v| text(v, "severity")).as_deref().unwrap_or("high"));
        let label = if limit == MED { format!("中危 · 每组 {MED} 条") } else { format!("严重/高危 · 每组 {HIGH} 条") };
        let titles = batch.iter().enumerate().map(|(j, vuln)| {
            let id = text(vuln, "id");
            let shown = if id.is_empty() { format!("legacy-{}", j + 1) } else { id };
            format!("   {}. [ID={shown}] [{}] {}", j + 1, text(vuln, "severity"), text(vuln, "title"))
        }).collect::<Vec<_>>().join("\n");
        format!("### 第 {} 组（本组 {} 个 · {label}）\n{titles}", i + 1, batch.len())
    }).collect::<Vec<_>>().join("\n\n")
}

pub fn schema_object(name: &str) -> Value {
    let raw = match name {
        "VULN_SCHEMA" => include_str!("../schema/VULN_SCHEMA.json"),
        "EXPLOIT_SCHEMA" => include_str!("../schema/EXPLOIT_SCHEMA.json"),
        "CODE_VERIFY_SCHEMA" => include_str!("../schema/CODE_VERIFY_SCHEMA.json"),
        "AI_DEDUP_SCHEMA" => include_str!("../schema/AI_DEDUP_SCHEMA.json"),
        "REGRADE_SCHEMA" => include_str!("../schema/REGRADE_SCHEMA.json"),
        "WEB_CLASSIFY_SCHEMA" => include_str!("../schema/WEB_CLASSIFY_SCHEMA.json"),
        "REGISTRATION_CLASSIFY_SCHEMA" => include_str!("../schema/REGISTRATION_CLASSIFY_SCHEMA.json"),
        _ => "{}",
    };
    serde_json::from_str(raw).unwrap_or(json!({}))
}

pub fn dispatch(name: &str, args: &Value) -> Result<Value, String> {
    let dir = text(args, "dir");
    let spec = args.get("spec").cloned().unwrap_or(json!({}));
    match name {
        "buildEnvPrompt" => Ok(Value::String(build_env_prompt(&dir, &spec))),
        "buildWebClassifyPrompt" => Ok(Value::String(build_web_classify_prompt(&text(args, "codeDir")))),
        "buildRegistrationClassifyPrompt" => Ok(Value::String(build_registration_classify_prompt(&text(args, "codeDir")))),
        "VULN_SCHEMA" | "EXPLOIT_SCHEMA" | "CODE_VERIFY_SCHEMA" | "AI_DEDUP_SCHEMA" | "REGRADE_SCHEMA" | "WEB_CLASSIFY_SCHEMA" | "REGISTRATION_CLASSIFY_SCHEMA" => Ok(schema_object(name)),
        other => Err(format!("未实现的 schema 调用: {other}")),
    }
}

pub fn auth_rule() -> &'static str { AUTH.as_str() }
pub fn low_value() -> &'static str { LOW.as_str() }
pub const VERIFY_HIGH: i64 = HIGH;
pub const VERIFY_MED: i64 = MED;

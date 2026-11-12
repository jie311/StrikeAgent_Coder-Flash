use crate::schema_extra::{auth_rule, env_spec_block, format_remote_batch_plan, low_value, remote_verify_batch_size, split_remote_batches, VERIFY_HIGH, VERIFY_MED};
use serde_json::Value;

fn text(value: &Value, key: &str) -> String {
    value.get(key).and_then(Value::as_str).unwrap_or("").to_string()
}
fn flag(value: &Value, key: &str) -> bool {
    value.get(key).and_then(Value::as_bool).unwrap_or(false)
}

fn cred_block(dir: &str, env_info: &str) -> String {
    if !env_info.is_empty() {
        format!("# 靶机登录凭据（来自环境搭建阶段 TARGET_ENV.json，直接使用）\n```json\n{env_info}\n```\n若凭据失效，再读取 `{dir}/TARGET_ENV.json` 或容器配置核对。")
    } else {
        format!("# 靶机登录凭据\n未读到交接文件。请读取 `{dir}/TARGET_ENV.json`，或检查正在运行的容器配置/数据库找出可用管理员账号；不要因为\"拿不到账号\"就跳过需要登录的漏洞。")
    }
}

const EXPLOIT_GUIDE: &str = r#"# 关键：登录后实测，不要止步于"代码确认"
靶机搭建时已创建高/低权限账号并移除验证码/频率限制，必须充分利用：
1. **先登录再测**：需要权限的漏洞，实际用对应账号登录拿到会话/Cookie/Token 后再带登录态发起真实利用请求；不要因"需要登录/管理员"就直接判 restricted。
2. **真正执行利用闭环**：真的上传并访问恶意文件、真的提交注入 payload 取回证据、真的改配置触发危险路径、真的发越权请求确认拿到不该拿的数据。只"读源码确认路径存在"**不算**成功。
3. **结论判定**（基于真实执行结果）：
   - success：实际执行后确有真实危害（拿 shell/敏感数据/越权生效/稳定 DoS 等），给出可复现请求与证据。
   - failed：实际执行后被防御拦截或无法复现。
   - restricted：已**实际登录并尝试执行**，但因当前版本特定防御确实无法完成，需写清"用了哪个账号、执行了什么、被什么挡住"。严禁把"只看了代码"写成 restricted。
   - unknown：仅环境异常无法测试时使用。
4. **权限降级矩阵（privilege_results）必填**：对每个验证成功/受限的漏洞，都要**逐档实测** 无权限(none)→普通用户(user)→管理员(admin) 三种权限下能否触发，如实写入 `privilege_results:{none:{status,evidence?},user:{...},admin:{...}}`（status ∈ success/failed/restricted/skipped/unknown）。**先用无权限打，再依次升级**。
5. **如实标注权限级别（auth_required = 成功的最低档）**：auth_required 取 privilege_results 中 success 的最低档（none<user<admin）——无权限成功→none；无权限失败但普通用户成功→user；仅管理员成功→admin。不得与 local_result / privilege_results 矛盾。
6. **多危害能力清单（impacts）必填**：逐项列出该漏洞成功后的所有危害/能力（任意文件写入/读取、命令执行、信息泄露、越权、凭据泄露、SSRF 等），一个漏洞往往不止一种，务必列全，供后端组合链阶段按能力拼接。"#;

fn history_guide(_dir: &str) -> String {
    r#"# 关键：历史版本验证（对本批每个漏洞都要做）
当前版本可能已修复/加防御导致打不通，但更早版本可能仍可利用：
1. 用 git 历史（`git log`/`git blame`/`git diff`）定位该漏洞的"修复/防御引入提交"(fix_commit)；非 git 来源则找上游 GitHub 仓库同样分析，找不到则基于版本与防御代码差异判断并注明。
2. **先圈定候选池：近 3 年内发布的【全部】版本**。用 `git tag` 配合发布日期（`git log -1 --format=%ci <tag>` 或 GitHub release 日期）列出该项目**最近 3 年内发布的所有 release tag**作为候选历史版本池；**3 年以前的老版本一律不纳入**（年代久远、现实意义低）。若近 3 年内没有更早的版本，说明即可。
3. **再由你（AI）从候选池中决策挑选最多 5 个版本做验证**：依据 git 提交记录，**优先挑选相对上一版本改动较大的那些版本**（改动文件多、提交量大，尤其是触及该漏洞相关代码/防御逻辑的版本）——这些版本最可能引入或移除该漏洞的防御，验证价值最高。**所选版本总数严格不超过 5 个**（按实际需要选 1~5 个，不要盲目遍历全部候选，也不要硬凑满 5 个）。
4. 混合验证：对选中的版本先用代码差异分析是否未防御该漏洞(method=git_analysis)；再从中挑 1~2 个最有代表性的版本真实 checkout 实测(method=live_target)。
   ⚠ 若需为历史版本另起靶机，**务必使用唯一的随机高位端口（如 20000~60000 间随机取值）与独立的 compose 项目名**，**绝不要动当前正在复用的靶机、也不要与其它并行验证子智能体抢占同一端口**；历史靶机用完即 `down` 释放资源。
5. 结果写入每个漏洞的 `historical_verification`（逐版本：version/github_url/status/method/fix_commit/reason）；并把可成功利用的版本汇总进 `exploitable_versions`。"#.to_string()
}

const NO_HISTORY: &str = r#"# 仅验证当前版本（已关闭"历史版本验证" · 最高优先级，覆盖前文任何相反指示）
本次审计**已明确关闭历史版本验证**。无论前文（含上面的核心提示词）是否提到 github / 历史版本 / 旧版本利用，**一律忽略这些指示**：
- **只针对当前版本**靶机做利用验证；**严禁**对任何其他历史版本做分析、git 回溯、checkout、搭建或验证，也**不要去 github 查看/尝试历史版本**。
- 每个漏洞/链的 `historical_verification` 直接返回空数组 `[]`，`exploitable_versions` 也留空。"#;

fn remote_rules() -> String {
    format!(r#"# ⚠ 远程单漏洞验证 · 子智能体硬性规则（仅远程 Web 靶机验证 · 务必逐字转达每个子智能体）
1. **必须对每个漏洞在靶机上真实发请求验证，禁止只读源码就判成功。
2. **每组固定条数（强制，不得塞入更多）**：
   - **严重 / 高危**：每个子智能体**恰好验证 {VERIFY_HIGH} 个**漏洞（本组不足 {VERIFY_HIGH} 条时验完本组全部即可）。
   - **中危**：每个子智能体**恰好验证 {VERIFY_MED} 个**漏洞（本组不足 {VERIFY_MED} 条时验完本组全部即可）。
3. **禁止**把多个分组的漏洞塞进同一个子智能体；**禁止**一漏洞派一个子智能体（除非该组只有 1 条且为末组余数）。
4. 子智能体必须对本组**每一个**漏洞登录靶机实打并原样回填 vulnerability_id；remote_status 只能是 success / failed / restricted（禁止 unknown 落盘结束）。**仅源码确认但远程未触发必须填 restricted，严禁填 success**。"#)
}

fn auth_remote(dir: &str) -> String {
    format!(r#"# ⚠ 鉴权【不信任代码层标注、以真实源码+远程环境为准】
漏洞在代码审计阶段可能已被标注 auth_required（none/user/admin），但那来自**代码层静态判定，只是线索、可能误判**（常见是把"其实存在未授权旁路可达"的漏洞误标成需登录）。**远程验证时严禁直接采信任何代码层的"是否需要登录"结论**，必须以真实源码 + 远程环境自己重新判定：
1. **一律先用匿名/零权限实打**：不管代码层标注是 user 还是 admin，**都先在完全不登录、不带任何 Cookie/Token/Session 的状态下**发起真实利用请求。若匿名即可触发并产生真实危害 → auth_required 判 `none`（哪怕代码层标了 user/admin）。
2. **只有匿名确实失败，才升级到登录态复测**：先用普通账号（含开放注册自助获取的账号）再打；仍不行才用更高权限。auth_required 填**实际打通时所用的最低权限**。
3. **结合真实源码复核入口**：匿名失败时，回到 {dir} 源码用 Grep/Read 反向枚举到达该 Sink 的**所有**跨文件路径，确认是否真有一条无鉴权旁路被你漏测（同义/别名入口、路由错位·批处理/合并接口、schema 绕过、公开包装器、注册/回调/webhook/REST 匿名端点）；有则据此再打一次。
4. **auth_required 与 local_result 必须一致且以远程实测为最终结论**：代码层说 user 但你匿名打通了，就写 none 并在 local_result 说明"代码层标注为需登录，实测匿名旁路可达"；反之代码层说 none 但你实测确需登录才写 user/admin，并说明卡在哪个鉴权环节。"#)
}

fn list_vulns(vulns: &[Value], with_id: bool) -> String {
    vulns.iter().enumerate().map(|(i, vuln)| {
        let title = text(vuln, "title");
        let severity = text(vuln, "severity");
        let file = text(vuln, "file_path");
        let line = vuln.get("line").and_then(|v| v.as_i64()).filter(|n| *n != 0);
        let loc = match line { Some(line) => format!("{file}:{line}"), None => file };
        let desc: String = text(vuln, "description").chars().take(200).collect();
        let id = text(vuln, "id");
        let head = if with_id {
            format!("[ID={}] ", if id.is_empty() { format!("legacy-{}", i + 1) } else { id })
        } else { String::new() };
        format!("{}. {head}[{severity}] {title} —— {loc}\n   {desc}", i + 1)
    }).collect::<Vec<_>>().join("\n")
}

pub fn build_code_verify_worker(dir: &str, group_file: &str, out_file: &str, count: usize, group_no: usize, group_total: usize, opts: &Value) -> String {
    let merged = flag(opts, "merged");
    let lean = flag(opts, "lean");
    let merged_fields = if merged { "\n- `title_cn`：该漏洞的简体中文标题（把原标题忠实转为简体中文，函数/类/文件名等标识符可保留，其余不得保留英文）。\n- `category_cn`：类别的简体中文表述（如 命令注入、路径穿越、反序列化；不得用英文）。\n- `red_team_value`：红队实战五级（严重/高危/中危/低危/无，与 verified_severity 一一对应）。" } else { "" };
    let merged_note = if merged { format!("\n\n# ⚙ 本路合并二次评级\n本路验证**顺带完成红队实战二次评级**：`verified_severity` 必须结合\"攻击者真实可达性、前置条件、真实危害、利用稳定性\"客观定级（纠正夸大/低估），并额外产出 `title_cn`/`category_cn`/`red_team_value`。\n{}", low_value()) } else { String::new() };
    let tag = if merged { "（并顺带红队实战二次评级）" } else { "" };
    let endgame = if lean { format!("写入 `{out_file}` 后：若已成功落盘则无需再输出 StructuredOutput；仅当落盘失败/缺漏时，才补输出这些缺漏项的 {{results:[...]}}。") } else { format!("写入 `{out_file}` 后，再输出 {{results:[...]}} 覆盖本路全部 index 作为兜底。") };
    format!(r#"你是资深代码审计验证员。这是第 {group_no}/{group_total} 路代码级真实性验证{tag}，本路只核 {count} 个候选。

# 你的角色
本路独立完成这 {count} 条，不要派 Task/Agent 子智能体，也不要去核清单以外的 index。核完立刻落盘。

# 目标目录（只读查证源码，不要修改/部署）
{dir}

# 本路待验证清单
{group_file}
该文件是 JSON 数组，每项含 **全局 index**、title、severity、category、file、line、description、taint_chain、cluster_id。**必须覆盖本文件每一个 index，不得遗漏/跳过/合并。**

# ⚠ 利用面簇（cluster_id）：同点多面，逐面独立验证
带有相同 `cluster_id` 的条目是**同一代码点的不同利用面**。必须对每个利用面各自独立验证，严禁因为"同一个点/看着相似"就合并、跳过、或把某一面的结论套到其它面上。

# 落盘（后端只读磁盘）
核完后把结果写入 `{out_file}`，内容是**严格合法 JSON 数组**（不是外包一层对象），每个元素字段：
- `index`：清单里的**全局序号**（必填，不要改成本路 1..{count}）。
- `title`：漏洞标题（核对用）。
- `verdict`：`true_positive` / `conditional`（真实但需前置条件，**仍算真漏洞**）/ `false_positive` / `design_decision`。
- `verified_severity`：critical/high/medium/low/info。
- `file`、`line`：准确定位（沿用或修正）。
- `reason`：验证依据（中文）——污点链是否可达、防御是否生效、为何这样判。
- `auth_required`：none/user/admin（取所有可达路径中权限最低的一条）。
{auth}
- `auth_reason`：鉴权判定理由（中文，简短）。{merged_fields}
⚠ 严格 JSON：引号转义、无尾逗号、不要 markdown 包裹。{merged_note}

# 验证与判定原则
1. **复用已有污点链快速核验，不要从零重追**：只抽查关键跳与阻断点；仅当污点链明显不完整、断裂或存疑时才补读源码。
2. **宁可保留，不可漏判**：只有确信防御有效或路径不可达才判 false_positive；拿不准一律 conditional。
3. 净化“看起来存在”不等于有效：只改变类型/容器却保留可控字节的包装不算净化；存在旁路直达 Sink 即 conditional。
4. 不要因"需要权限/有前置条件"就判 false_positive——那属于 conditional。
5. 未授权可达直达严重危害（RCE/任意文件读写/脱库/越权）→ verified_severity 保持 high/critical。

# 结束
{endgame}
用简体中文汇报本路核了多少条、真阳性/误报各多少。"#, auth = auth_rule())
}

pub fn build_regrade_worker(dir: &str, group_file: &str, out_file: &str, count: usize, group_no: usize, group_total: usize) -> String {
    format!(r#"你是资深红队专家。这是第 {group_no}/{group_total} 路二次评级，本路只评 {count} 个漏洞。

# 你的角色
本路独立完成这 {count} 条，不要派 Task/Agent 子智能体，也不要去评清单以外的 index。评完立刻落盘。

# 目标目录（只读查证源码，不要修改/部署）
{dir}

# 本路待评级清单
{group_file}
该文件是 JSON 数组，每项含 **全局 index**、title、severity、category、file、line、description。**必须覆盖本文件每一个 index，不得遗漏/合并。**

# 落盘（后端只读磁盘）
评完后把结果写入 `{out_file}`，内容是**严格合法 JSON 数组**（不是外包一层对象），每个元素字段：
- `index`：清单里的**全局序号**（必填，不要改成本路 1..{count}）。
- `title`：原标题（核对用）。
- `title_cn`：简体中文标题（代码标识符可保留）。
- `category_cn`：类别的简体中文（如 命令注入、路径穿越；不得用英文）。
- `adjusted_severity`：critical/high/medium/low/info。
- `red_team_value`：严重/高危/中危/低危/无（与 adjusted_severity 一一对应）。
- `auth_required`：none/user/admin（取所有可达路径中权限最低的一条）。
{auth}
- `auth_reason`：鉴权判定理由（中文，简短）。
- `reason`：评级理由（中文）。
⚠ 严格 JSON：引号转义、无尾逗号、不要 markdown 包裹。

# 评级尺度
- 严重：未授权即可完全接管/大规模脱库/未授权 RCE；高危：有严重危害但需一定前置（如登录低权/后台 RCE）；中危：有真实危害但范围或条件受限；低危：危害有限或门槛很高；无：基本无实战价值。
{low}
- 只调整等级、不新增/删除漏洞。

# 结束
写入 `{out_file}` 后，再输出 {{ratings:[...]}} 覆盖本路全部 index 作为兜底。用简体中文汇报本路评了多少条、调整了多少条。"#, auth = auth_rule(), low = low_value())
}

pub fn build_verify_batch(core: &str, dir: &str, batch: &[Value], env_info: &str, spec: Option<&Value>, batch_no: usize, total: usize, include_history: bool, remote_web: bool) -> String {
    let list = list_vulns(batch, true);
    let batch_limit = batch.first().map(|v| remote_verify_batch_size(&text(v, "severity"))).unwrap_or(VERIFY_HIGH);
    let remote_head = if remote_web {
        format!(r#"# 本批：远程 Web 靶机单漏洞验证（无 Skill）
本批是**远程 Web 靶机**上的单漏洞验证。
本批共 {n} 个漏洞（第 {batch_no}/{total} 批；严重/高危每组 {VERIFY_HIGH} 条、中危每组 {VERIFY_MED} 条；本批上限 {batch_limit} 条）。**必须对本批每一个漏洞逐一实测**，不得跳过。**本批不做组合利用链**。

{rules}
"#, n = batch.len(), rules = remote_rules())
    } else {
        "# 本批：单漏洞逐条验证（无 Skill）\n本批是**单个漏洞的逐条验证**：逐条做权限降级（管理员→普通用户→无权限）与假阳性取证。**本批不做组合利用链**（组合链由后续独立阶段处理）。\n".to_string()
    };
    let spec_block = spec.map(|spec| format!("\n# 万一需重搭，必须遵守以下规格（与预搭建一致）\n{}\n", env_spec_block(dir, spec))).unwrap_or_default();
    let history = if include_history { history_guide(dir) } else { NO_HISTORY.to_string() };
    let history_field = if include_history { "historical_verification（必填）、exploitable_versions（受限时）" } else { "historical_verification（留空数组 []）" };
    format!(r#"{core}

{remote_head}

# 待验证目标目录
{dir}

# 靶机环境（已就绪，直接复用，请勿重搭）
靶机已在运行中。先用 `docker ps` 确认本项目容器在跑、用凭据里的地址确认可访问，**直接复用它做利用验证，不要重新搭建**（重搭会打断其它批次共用的同一靶机）。仅当确认靶机已不可用时，才按下面规格重搭。

# ⚠ 并发验证须知（重要）
当前有**多个验证子智能体在并发**对**同一个靶机**做利用验证。为避免互相干扰、污染彼此的测试结果：
- **严禁执行破坏性的全局操作**：不要重启/停止/删除靶机容器（`docker restart/stop/down/rm`）、不要清空或重建数据库、不要做全局配置重置或数据初始化。
- 利用尽量做成**局部、可自愈**：用你自己专属的测试数据（如带随机后缀的用户名/文件名），用完尽量清理；不要依赖"全库只有我一条数据"这种假设。
- 若某个利用**必须**改变全局状态才能验证，请在 local_result 中注明，并尽量在验证后恢复原状。
{spec_block}
{cred}

# 本批待验证漏洞（第 {batch_no}/{total} 批，共 {n} 个）
**必须对下面每一个漏洞逐一登录靶机实打并给出结论，禁止挑选、跳过、合并或只验证其中一部分。**
{list}

{guide}

{auth}

{history}

# 输出要求
严格按指定 JSON Schema，通过 StructuredOutput 提交一个对象：
- exploits 数组必须**覆盖本批上面每一个漏洞**（{n} 条，按顺序一一对应，不得遗漏/新增/合并），每条含 vulnerability_id（原样回填）、vulnerability、local_exploitable（源码/本地证据）、remote_status（远程权威结论）、local_result、**如实填写的 auth_required（必须与 privilege_results/local_result 一致，不得矛盾）**、{history_field}。
- **本阶段不要输出组合链**，chains 留空数组 []（组合链在后续统一阶段处理）。
所有文本用简体中文。"#, n = batch.len(), cred = cred_block(dir, env_info), guide = EXPLOIT_GUIDE, auth = auth_remote(dir))
}

pub fn build_chain_retry(core: &str, dir: &str, target: &Value, env_info: &str, spec: Option<&Value>, artifact: &str) -> String {
    let pretty = serde_json::to_string_pretty(target).unwrap_or_else(|_| "{}".into());
    let chain_id = text(target, "chain_id");
    let spec_block = spec.map(|spec| format!("\n# 万一需重搭，必须遵守以下规格\n{}\n", env_spec_block(dir, spec))).unwrap_or_default();
    format!(r#"{core}

# 你的角色：组合链覆盖门禁补验执行者
本轮组合链验证的候选清单中有一条链未获得有效终态。你只能验证下面指定的这一条链，不要重新枚举候选池、不要验证其它链。

# 指定链
{pretty}

# 目标目录
{dir}

# 靶机环境（已就绪，直接复用，请勿重搭）
{spec_block}
{cred}

# 强制要求
1. 先再对这一条链做真实靶机实测；禁止使用管理员起点。
2. 必须在验证后写入 `{artifact}`，严格合法 JSON，且只含这一个链对象。
3. 顶层必须原样保留 `chain_id: "{chain_id}"`，并包含 `name`、`auth_required`、`status`、`steps`、`detail`。
4. `status` 只能为 `success`、`failed` 或 `restricted`：真实打通 RCE 才能 success；已证伪填 failed；已验证部分但受环境/前置条件限制填 restricted。**禁止 unknown，禁止省略结论。**
5. detail 要记录 HTTP/命令/回显、实际阻断点或受限原因，使后端可归纳结论。

StructuredOutput 兜底：{{ exploits: [], chains: [该链结果], summary: "..." }}。"#, cred = cred_block(dir, env_info))
}

pub fn build_harness_env(dir: &str, spec: &Value) -> String {
    let version = text(spec, "version");
    let system = text(spec, "systemName");
    let ver = if version.is_empty() { "工作目录中现有源码所对应的那个确切版本".into() } else if system.is_empty() { format!("**{version}**") } else { format!("**{system} {version}**") };
    let shown = if version.is_empty() { "当前源码确切版本" } else { version.as_str() };
    format!(r#"为下面的**非 Web 项目**搭建**沙箱验证环境**（形态 B/C/Android）。这一步与代码审计并行，**只搭建沙箱、不做漏洞利用验证**。

# 目标目录
{dir}

# 项目形态（必读）
此项目**不是** PHP/Node Web 站点，**禁止**：
- 强行搭建 HTTP 服务器、nginx/apache 站点
- 使用 AskUserQuestion 等待用户选择（自行按 Android/库/CLI 最佳实践决策）
- 因「没有 Web 入口」而放弃——应编写 Harness 沙箱脚本

# 版本
靶机/沙箱必须针对 {ver} 的现有源码（{dir}），不要 clone 其它版本。允许为跑通沙箱改本工作区文件。

# 任务要求
1. 在 `{dir}/_harness/` 下编写**极简可执行 PoC 沙箱**（任选可行方案）：
   - Android：Robolectric/JUnit 单测、Kotlin main、或 adb/am start DeepLink 脚本（附 README 命令）
   - 库/组件：test_harness.js / Main.java 引入目标库并接收 payload
   - CLI：编译可执行文件 + 示例调用命令
2. 沙箱应能验证常见漏洞类型：exported Activity/DeepLink、Backup 路径穿越、WebView、SSRF(OkHttp mock)、反序列化入口等（按源码实际存在项编写，不必全覆盖）。
3. 执行一次 **smoke 自检**（编译/运行最小用例），确认沙箱可运行。
4. **不要**进行任何漏洞利用验证——那是后续独立阶段。

# 硬性要求：写入 {dir}/TARGET_ENV.json
后续验证会话**看不到你的对话**，只能靠此文件。必须写入（严格合法 JSON）：
```json
{{
  "mode": "harness",
  "url": "harness://local",
  "project_shape": "android",
  "harness_dir": "_harness",
  "smoke_command": "可选：一条可执行的 smoke 命令（如 cd _harness && ...）",
  "entry_commands": ["示例：如何运行某个 PoC"],
  "version": "{version}",
  "source_version": "{shown}",
  "source_commit": "git rev-parse HEAD 完整值；无 Git 时 null",
  "source_fingerprint": "无 Git时源码 SHA-256；有 Git 时 null",
  "build_provenance": "local-source",
  "runtime_version": "{shown}",
  "runtime_version_proof": {{
    "type": "file",
    "target": "_harness/VERSION_PROOF.txt",
    "contains": "源码版本或完整提交"
  }},
  "notes": "沙箱说明、依赖（JDK/Android SDK 等）、限制"
}}
```
- `mode` 必须为 `"harness"`
- `url` 固定 `"harness://local"`（无 HTTP 端口）
- 版本字段尽量填写，缺了也不要为此判定搭建失败
- 不要求 accounts / login_url

# 结束语
完成后用简体中文说明：已在 _harness/ 生成哪些脚本、smoke 是否通过、TARGET_ENV.json 已写入。"#)
}

pub fn build_remote_master(core: &str, dir: &str, vulns: &[Value], _pool: &[String], env_info: &str, spec: Option<&Value>, include_history: bool, results_dir: &str, concurrency: usize, done: &[String]) -> String {
    let list = list_vulns(vulns, true);
    let done_block = if done.is_empty() { String::new() } else { format!("\n# 已在上次验证完成、本轮跳过的漏洞（共 {} 个，不要重复验证）\n{}\n", done.len(), done.iter().enumerate().map(|(i, title)| format!("{}. {title}", i + 1)).collect::<Vec<_>>().join("\n")) };
    let batches = split_remote_batches(vulns);
    let plan = format_remote_batch_plan(&batches);
    let spec_block = spec.map(|spec| format!("\n# 万一需重搭，必须遵守以下规格（与预搭建一致）\n{}\n", env_spec_block(dir, spec))).unwrap_or_default();
    let history_note = if include_history { "必填，逐版本 version/github_url/status/method/fix_commit/reason" } else { "留空数组 []" };
    let history = if include_history { history_guide(dir) } else { NO_HISTORY.into() };
    format!(r#"{core}

# 你的角色：远程验证【主控】——只做阶段一（单漏洞）的派发、编排、汇总，不亲自逐条串行验证
本次**远程 Web 靶机**验证由你（主控）统一编排**阶段一**：
- **阶段一 单漏洞验证**：按下方【强制分组计划】为**每一组各派一个**验证子智能体（一组 = 一个子智能体 = 固定条数）。**禁止**一漏洞一子智能体；**禁止**把多组合并到一个子智能体。
- **组合利用链验证不在本会话进行**：阶段二（组合利用验证 · 一链一子智能体）由**后端**在全部 {n} 个单漏洞均有 success/failed/restricted 结论后**自动启动**。你**禁止**在本会话调用 组合利用验证、禁止写入 `{results_dir}/chains.json`、禁止派发组合链子智能体。
你**绝不**自己一条一条串行验证。所有子智能体**共享同一个已就绪靶机**。

{rules}

# 待验证目标目录
{dir}

# 靶机环境（已就绪，直接复用，请勿重搭）
靶机已在运行中。先用 `docker ps` 确认本项目容器在跑、用凭据里的地址确认可访问，**直接复用它做利用验证，不要重新搭建**（重搭会打断所有子智能体共用的同一靶机）。仅当确认靶机已不可用时，才按下面规格重搭。
{spec_block}
{cred}

# ⚠ 并发验证须知（所有子智能体共用同一靶机，务必在派发指令中逐字转达）
- **严禁破坏性的全局操作**：不要重启/停止/删除靶机容器（`docker restart/stop/down/rm`）、不要清空或重建数据库、不要做全局配置重置或数据初始化。
- 利用尽量做成**局部、可自愈**：用带随机后缀的测试数据（用户名/文件名），用完尽量清理；不要依赖"全库只有我一条数据"的假设。
- 若某利用**必须**改变全局状态才能验证，需在结果 local_result 中注明并尽量恢复原状。
- 历史版本若需另起靶机，**务必用唯一的随机高位端口（20000~60000）与独立 compose 项目名**，绝不动当前复用的靶机、也不要与其它子智能体抢占同一端口，用完即 `down`。

# 待验证漏洞全集（共 {n} 个 严重/高危/中危；每一个都必须被某个子智能体实测，禁止遗漏/跳过/合并）
清单中可能存在**指向同一代码点、但触发条件/参数/利用路径/漏洞类型不同**的多个条目——它们是**同一个点的不同利用面**（一个 sink 可引发多种漏洞情况）。**必须对每一条各自实测其特定利用面与危害**，**严禁**因为"标题相似/同一处代码"就判为重复而跳过、合并、或把某条的结论直接套用到另一条。
{list}
{done_block}

# 📋 强制分组计划（共 {groups} 组 · 每组 = 一个 单漏洞远程验证 子智能体）
/backend 已按严重度拆好组；你派发子智能体时必须**严格按组**执行，不得自行改组或合并：
{plan}

# 🎯 硬性要求：结果必须【落盘到磁盘】，供后端读取汇总
后端**不读你的对话输出**，只读磁盘文件。因此每完成一组后，**必须把结果写入磁盘**：

1. **单漏洞验证结果目录**：`{results_dir}/exploits/`
   - 每完成一个漏洞就立即单独原子落盘，禁止等整组结束才一起写：先写 `{results_dir}/exploits/<vulnerability_id>.json.tmp`，JSON 序列化并读回校验成功后再 rename 为 `{results_dir}/exploits/<vulnerability_id>.json`。后端忽略 `.tmp`，因此不会读到半文件。
   - 每个最终 `.json` 文件是一个**严格合法的单元素 JSON 数组**，元素字段：
     `vulnerability_id`（清单中的稳定 ID，必须原样回填）、`vulnerability`（漏洞标题，须与上面清单一致）、`local_exploitable`（源码/本地证据，只能 success/failed/restricted/unknown）、`remote_status`（**远程权威结论，只能 success/failed/restricted；仅权限矩阵至少一档真实动态触发成功才可填 success；源码确认但无入口、未在 HTTP 靶机触发、环境不满足均填 restricted**）、`local_result`（过程与证据，中文）、`auth_required`（none/user/admin，填**成功利用所需的最低权限**）、`privilege_results`（**权限降级矩阵**，见下）、`impacts`（**多危害能力清单**，见下）、`detail`（技术细节）、`exploitable_versions`（受限时给可利用版本）、`historical_verification`（{history_note}）。
   - **`privilege_results`（务必逐档实测回填）**：对象 `{{ none:{{status,evidence?}}, user:{{status,evidence?}}, admin:{{status,evidence?}} }}`，分别记录在【无权限/匿名】【普通用户(含开放注册自助账号)】【管理员】三种权限下的实测结果；status 取 success/failed/restricted/skipped/unknown。**必须先用无权限打，再依次升级**，如实记录每一档能否成功。`auth_required` 必须等于本矩阵中【success 的最低档】（none<user<admin）。
   - **`impacts`（多危害能力清单）**：数组，逐项列出该漏洞成功后能造成的所有危害/能力（如「任意文件写入」「任意文件读取」「信息泄露」「命令执行」「越权访问」「凭据泄露」「SSRF」等）。一个漏洞往往不止一种危害，务必列全，供后端组合链阶段按能力拼接。
   - ⚠ 严格 JSON：字符串内双引号转义为 \"，换行用 \n，无尾随逗号、不要 markdown 包裹；建议编程序列化后读回校验。
2. **组合链结果文件**：`{results_dir}/chains.json` —— **本会话不要写入**（留空，由后端阶段二处理）。

{guide}

{auth}
（务必把本节全文逐字转达给每个 单漏洞远程验证 子智能体：清单里的 auth_required 只是代码层线索，一律先匿名实打，实测结论覆盖代码层标注。）

# 执行流程（务必按此编排）
1. 确认靶机可用（`docker ps` + 访问首页 + 用凭据登录）。
2. **阶段一（单漏洞远程验证）**：**严格按上方「强制分组计划」**逐组亲自实测（严重/高危每组 **{VERIFY_HIGH}** 条、中危每组 **{VERIFY_MED}** 条；末组不足时验完该组全部即可）。建议同时推进不超过 {concurrency} 组。每组必须覆盖：上方「远程单漏洞验证 · 硬性规则」全文、本组漏洞清单、上面的"登录后实测"要求、"每完成一个漏洞立即按 vulnerability_id 原子落盘"的要求。
3. **阶段一完成门槛（StructuredOutput 前必自检）**：
   - 合并 `{results_dir}/exploits/` 下全部 JSON 后，必须**覆盖清单中的全部 {n} 个漏洞标题**（标题与清单一致，禁止遗漏/合并）。
   - 每个漏洞必须原样回填 `vulnerability_id`；`remote_status` 只能是 **success / failed / restricted**，**禁止** unknown；若有遗漏或 unknown，继续补验，**不得**结束本会话。
   - 可用脚本/读盘核对：`node -e "..."` 或直接统计 JSON 条目数与标题集合。
4. 全部单漏洞落盘且自检通过后，输出 {{exploits, chains: [], summary}} 作为兜底（chains 必须为空数组 []）。

{history}

# 结束语
全部单漏洞落盘并输出 StructuredOutput 后，用简体中文简要汇报：共验证多少漏洞、success/restricted/failed 各多少、共处理 {groups} 组、结果已写入 {results_dir}/exploits（组合链由后端后续按「一链一会话」自动启动）。"#,
        n = vulns.len(), groups = batches.len(), rules = remote_rules(), cred = cred_block(dir, env_info), guide = EXPLOIT_GUIDE, auth = auth_remote(dir))
}

fn done_block(done: &[String]) -> String {
    if done.is_empty() { return String::new(); }
    format!("\n# 已在上次验证完成、本轮跳过的漏洞（共 {} 个，不要重复验证）\n{}\n", done.len(), done.iter().enumerate().map(|(i, title)| format!("{}. {title}", i + 1)).collect::<Vec<_>>().join("\n"))
}

pub fn build_harness_verify_master(core: &str, dir: &str, vulns: &[Value], env_info: &str, results_dir: &str, concurrency: usize, done: &[String]) -> String {
    let list = list_vulns(vulns, false);
    let harness = if !env_info.is_empty() {
        format!("# 沙箱环境（TARGET_ENV.json，直接使用）\n{env_info}\n")
    } else {
        format!("# 沙箱环境\n读取 `{dir}/TARGET_ENV.json` 与 `{dir}/_harness/` 目录，在沙箱脚本上执行 PoC，**禁止** curl HTTP 靶机或搭建 Web 服务。\n")
    };
    format!(r#"{core}

# 你的角色：沙箱验证【主控】——只做派发、编排、汇总
本项目为**非 Web 形态**（Android/库/CLI），在 `_harness/` 沙箱上验证漏洞，**不使用 HTTP 靶机**，**不运行组合链验证**。

{harness}

# 待验证目标目录
{dir}

# 沙箱验证须知
- **禁止** curl/http 访问 localhost 靶机、禁止 docker compose 搭 Web 站
- 在 _harness/ 中编写或调用 PoC：单测、脚本、adb Intent 等
- 每条漏洞必须给出可复核的执行过程与输出证据（写入 local_result）
- 无法在本机运行 Android 模拟器时，可运行 Robolectric/单元级 PoC；仍无法执行则标 restricted 并说明原因

# 待验证漏洞（共 {n} 个 严重/高危/中危）
{list}
{done}

# 落盘要求（后端只读磁盘）
每个子智能体把本组结果写入 `{results_dir}/exploits/<唯一名>.json`（JSON 数组），字段：
`vulnerability`, `local_exploitable`（success/failed/restricted/unknown）, `local_result`, `auth_required`, `detail`, `exploitable_versions`, `historical_verification`（[]）

{guide}

# 执行流程
1. 阅读 TARGET_ENV.json 与 _harness/ 现有脚本。
2. 分组并发验证（建议同时约 {concurrency} 个子智能体，严重/高危每组 ≤{VERIFY_HIGH}、中危 ≤{VERIFY_MED}）。
3. 子智能体必须在沙箱上实测，结果落盘到 `{results_dir}/exploits/`。
4. 完成后 StructuredOutput 输出 {{exploits, chains: [], summary}} 兜底。

# 结束语
用简体中文汇报：共验证多少、success/restricted/failed 各多少，结果目录 {results_dir}。"#, n = vulns.len(), done = done_block(done), guide = EXPLOIT_GUIDE)
}

pub fn build_harness_verify_batch(core: &str, dir: &str, batch: &[Value], env_info: &str, batch_no: usize, total: usize) -> String {
    let list = list_vulns(batch, false);
    let harness = if !env_info.is_empty() {
        format!("# 沙箱环境（TARGET_ENV.json）\n{env_info}\n")
    } else {
        format!("# 沙箱环境\n读取 `{dir}/TARGET_ENV.json` 与 `{dir}/_harness/`，**禁止** curl HTTP 靶机。\n")
    };
    format!(r#"{core}

# 使用的技能：单漏洞远程验证（沙箱单漏洞逐条验证）
本批在 **Harness 沙箱**（非 Web 靶机）上验证，调用 **单漏洞远程验证** 技能。

# 待验证目标目录
{dir}

{harness}

# 本批待验证漏洞（第 {batch_no}/{total} 批，共 {n} 个）
**必须对下面每一个漏洞在沙箱上实测并给出结论。**
{list}

{guide}

# 输出
StructuredOutput：{{ exploits: [...], chains: [], summary }}；同时把结果落盘到 `{dir}/_harness_verify/exploits/`。"#, n = batch.len(), guide = EXPLOIT_GUIDE)
}

pub fn build_chain_prompt(core: &str, dir: &str, verified: &[Value], env_info: &str, spec: Option<&Value>, include_history: bool, pool: &[String], cross: &[String], results_dir: Option<&str>) -> String {
    let list = if verified.is_empty() { "（无已验证的单漏洞）".into() } else { verified.iter().enumerate().map(|(i, item)| { let status = text(item, "local_exploitable"); let status = if status.is_empty() { "unknown".into() } else { status }; format!("{}. [{status}] {}", i + 1, text(item, "vulnerability")) }).collect::<Vec<_>>().join("\n") };
    let pool_text = if pool.is_empty() { "（无）".into() } else { pool.iter().enumerate().map(|(i, item)| format!("{}. {item}", i + 1)).collect::<Vec<_>>().join("\n") };
    let rows: Vec<String> = verified.iter().filter(|item| item.get("impacts").and_then(Value::as_array).is_some_and(|items| !items.is_empty())).map(|item| {
        let impacts = item.get("impacts").and_then(Value::as_array).map(|items| items.iter().filter_map(|v| v.as_str()).collect::<Vec<_>>().join("、")).unwrap_or_default();
        let auth = { let a = text(item, "auth_required"); if a.is_empty() { "?".into() } else { a } };
        let status = { let s = text(item, "local_exploitable"); if s.is_empty() { "unknown".into() } else { s } };
        format!("- [{auth}｜{status}] {} → 提供能力：{impacts}", text(item, "vulnerability"))
    }).collect();
    let capability = if rows.is_empty() { String::new() } else { format!("\n# 🧩 已验证漏洞的【多危害能力清单】（组合拼图·务必据此发散）\n下列是各漏洞远程验证阶段实测确认的**多种危害/能力**（一个漏洞往往不止一种危害）。组合链的本质是**把一个漏洞的某种能力当作另一个漏洞的前置条件**去拼接：例如「漏洞A 的任意文件写入」+「漏洞B 的文件被加载/执行」= RCE，或「漏洞C 的信息泄露拿到凭据/路径」+「漏洞D 的受限写入」= RCE。\n{}\n\n**拼接要求（强制）**：\n- 逐一考察每个能力能作为哪些漏洞的**前置条件**（写入→被加载/执行、泄露→凭据/路径/密钥、越权→拿到本不该有的写权限、SSRF→打内网服务再触达 sink 等），穷尽 A→B、A→B→C 多跳组合。\n- **同一个漏洞的不同危害要分别考虑**，不要因为它\"已被单独验证过\"就只用其中一种能力。\n- 仍需在靶机上**真实实测**每条候选链，禁止仅凭能力清单纸面推断成功；打不通的按 failed/restricted 如实标注。\n", rows.join("\n")) };
    let cross_block = if cross.is_empty() { String::new() } else { format!("\n# 🔗 优先验证：审计阶段已识别的【跨语言候选利用链】（最高优先·多语言融合项目专属）\n下列候选链由跨语言融合审计给出——污点跨越多种语言运行时才达成，是本项目最易被漏掉却危害最高的一类。请**优先为每一条各派一个子智能体**去靶机实测（仍走 组合利用验证），验证其能否真正串通到 RCE / 完全接管：\n{}\n（以上为静态分析的候选线索，需在靶机上实测确认；打不通的按 failed/restricted 如实标注。）\n", cross.iter().enumerate().map(|(i, item)| format!("{}. {item}", i + 1)).collect::<Vec<_>>().join("\n")) };
    let fallback = format!("{dir}/_remote_verify");
    let base = results_dir.unwrap_or(fallback.as_str()).to_string();
    let chains_dir = format!("{base}/chains");
    let spec_block = spec.map(|spec| format!("\n# 万一需重搭，必须遵守以下规格\n{}\n", env_spec_block(dir, spec))).unwrap_or_default();
    let history = if include_history { history_guide(dir) } else { NO_HISTORY.to_string() };
    let history_field = if include_history { "historical_verification（必填）、exploitable_versions" } else { "historical_verification（留空 []）" };
    format!(r#"{core}

# 你的角色：远程组合链验证【主控】——只做派发、编排、汇总（仅远程 Web 靶机验证）
本阶段是**组合利用链**验证。你**绝不**自己一条一条串行验证整条链；你负责从候选池构造候选链，并为**每一条链各派一个**验证子智能体。

# ⛔ 硬性目标限定：只要 RCE / 完全接管 终点的组合链（其余一律不产出）
本阶段**只构造、只验证、只上报以 RCE（命令执行/代码执行/getshell/webshell/写入并执行）或完全接管服务器为最终危害的组合链**。
- **严禁**把"信息泄露链 / 敏感配置泄露 / 源码泄露 / 越权(IDOR) / SSRF 探测 / 权限提升(未到 RCE)"等**非 RCE 终点**的链作为组合链上报——哪怕它验证成功，也**不要写入 chains**。
- 一条链只有当它**真正串到 RCE / 完全接管**才算数：impact 必须明确写清 RCE/getshell/完全接管类危害。
- **没有能打通到 RCE 的组合链就返回空数组 chains: []**，绝不用信息泄露等"凑数链"填充。后端也会强制过滤掉非 RCE 终点的链。

# 组合利用链（只做 none/user → RCE，禁止 admin → RCE；禁止调用 Skill）
# ⚠ 组合链子智能体硬性规则（务必逐字转达每个子智能体）
1. **每条组合利用链 = 恰好一个子智能体**；禁止一条链派多个子智能体，也禁止一个子智能体验证多条链。
2. **必须在靶机上实测该链**；禁止只读源码就判成功；禁止调用 Skill。
3. **本阶段只覆盖两类起点的 RCE 链（都必须穷尽构造并实测）**：
   - **无权限(auth_required=none) → RCE / 完全接管**（最高优先）；
   - **低权限(auth_required=user) → RCE / 完全接管**——**先实测目标是否开放注册/可自助获取普通账号**（访问 /register、/signup 等注册面并尝试走完注册）；若可得，则"普通注册用户"即攻击者零成本可得起点，此类链危害**等价于无权限链**。
4. **⛔ 严禁管理员起点链**：禁止构造、实测、上报「管理员/高权限登录后 → 配置注入/插件上传/模板/反序列化 → RCE」等 `auth_required=admin` 组合链。靶机即便提供了管理员凭据，也**不得**用其起跳组合链；管理员后台功能滥用不算本阶段目标。
5. **穷尽组合**：从总漏洞全集发散所有可串联到 RCE 的路径（多突破口 × 多中间跳 × 多间接触发），凡起点为 none/user 且终点为 RCE 的，一律入候选池并派发实测；禁止只试少数几条就收工。
6. 完成后把**该链 alone** 写入 `{chains_dir}/<唯一名>.json`（严格合法 JSON：**单个 chain 对象**或只含 1 个元素的数组）。
   - `auth_required` **只允许** none 或 user：无需账号=none；需普通账号（含开放注册自助获取）=user（并在 detail 注明是否开放注册）。**出现 admin 起点的链直接丢弃、不落盘。**
7. **链起点权限【不信任代码层标注、以远程实测为准】**：单漏洞清单里的 auth_required 只是代码层线索、可能把"其实未授权可达"的起跳点误标成 user/admin。构造链时**先假设起点无权限并尝试匿名触达首个环节**：若某个被标为 user/admin 的漏洞其实存在未授权旁路（同义/别名入口、路由错位·批处理/合并接口、schema 绕过、公开包装器、注册/回调/webhook/REST 匿名端点），则该链起点按 **none** 计。判起点为 user 前，须确认匿名确实打不通首环节。

# 待验证目标目录
{dir}

# 靶机环境（已就绪，直接复用，请勿重搭）
靶机仍在运行，直接复用做组合链验证。
{spec_block}
{cred}

# ⚠ 并发验证须知（所有链子智能体共用同一靶机）
- **严禁** restart/stop/down/rm 当前复用靶机；利用尽量局部、可自愈；历史版本另起靶机须用随机高位端口与独立 compose 项目名。

# 组合链候选池 = 【总漏洞全集】（不要只从"已验证单漏洞"里找链！）
候选池里可能有**同一代码点的多个利用面**（触发条件/参数/漏洞类型不同的条目）——它们各自都是可入链的独立能力，串链时应逐个考虑，不要因"看着相似"而只取其一。
{pool_text}

# 参考：已完成单漏洞验证的命中状态（仅作参考，不要限制候选池）
{list}
{capability}
{cross_block}
# 任务：构造候选链并逐条亲自实测（穷尽 none/user → RCE）
从**上面的总漏洞全集**里挑选可串联的漏洞，**穷尽**构造多条组合利用链。**只收两类起点，终点必须是 RCE**：
- **无权限起点链**：none → RCE / 完全接管（最高优先）。
- **低权限起点链**：user → RCE / 完全接管。**务必先探测目标是否开放注册/可自助获取普通账号**；只要可得，就把"普通登录用户可触达的上传/导入/配置/模板/反序列化等"漏洞作为链的起跳点，构造并实测 低权限→RCE 链。
- **⛔ 禁止高权限/管理员起点链**：admin → RCE **一律不构造、不派发、不落盘**。不要用靶机管理员账号登录后测后台→shell；那不是本阶段目标。

# 覆盖门禁（绝不可跳过）
1. **先枚举、再验证**：在派发任何验证子智能体前，先穷尽列出本轮全部候选链，立即写入 `{chains_dir}/_manifest.json`。该文件必须是严格合法 JSON 数组，元素格式为 `{{ "chain_id": "chain-01", "name": "...", "impact": "...", "auth_required": "none|user", "steps": [...] }}`，编号连续且唯一。
2. **清单是本轮分母**：清单中的每一项都必须亲自实测并获得一个结果文件；禁止验了部分链后提前结束、禁止只汇总成功链。每条链验证完成后必须落盘。
3. **结果必须三态闭合**：每个 `{chains_dir}/<唯一名>.json` 顶层必须带对应的 `chain_id`、`name`、`auth_required` 和 `status`，其中 status **只能**是：
   - `success`：已在靶机真实打通至 RCE/完全接管，detail 必须给出命令/HTTP/回显证据；
   - `failed`：已实测证伪或确认链路不可行，detail 必须写明阻断步骤与证据；
   - `restricted`：已验证部分链路但受靶机、版本、权限或必要前置条件限制，detail 必须写明已达成部分和限制。
   **禁止**省略 status、禁止 `unknown`、禁止把没有结果的链从清单或输出中删除。
4. 全部链完成后，逐项核对 `{chains_dir}/_manifest.json`：每个 chain_id 都有对应可解析结果且三态之一；发现缺失时先补验该 chain_id，完成对账后才能结束。

对**每一条**候选链（仅 none / user 起点，且终点是 RCE）：
1. 亲自实测该链，指令中覆盖：该链的 name/impact/steps/目标、并发须知、落盘路径 `{chains_dir}/<唯一名>.json`、以及「禁止 admin 起点」。
2. 逐条推进直到穷尽可想到的 none/user→RCE 组合。
3. 全部链落盘后，可选合并写入 `{base}/chains.json`（chain 对象数组）作为兜底。

{history}

# 输出要求
StructuredOutput 兜底：{{ exploits: [], chains: [...], summary }}，chains 必须逐项覆盖 `{chains_dir}/_manifest.json` 中的全部 chain_id；同时以磁盘 `{chains_dir}/` 为准。
每条 chain 含 chain_id、name、impact、**auth_required（仅 none 或 user）**、status（仅 success/failed/restricted）、steps、detail、{history_field}。
- **chains 只放 RCE / 完全接管 终点、且起点为 none/user 的组合链**：信息泄露/越权/SSRF/权限提升(未到 RCE)、以及 **admin → RCE** 等**一律不要写入**（后端会强制丢弃）。没有能到 RCE 的链就 `chains: []`。
- 单个漏洞即可达成的利用**不要**放进 chains。所有文本用简体中文。"#, cred = cred_block(dir, env_info))
}

//! 对比影子 GET 与只读 SQL。设置 CODE_NODE_BASE 时再和正在运行的 Node 对比稳定字段。
//! 不启动 8787，也不 spawn Pi。

use backend_rs::shadow_http::compare_whitelist;
use backend_rs::sqlite_read::{dashboard, open_readonly};
use serde_json::Value;

#[tokio::main]
async fn main() {
    let db = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "backend/data/code.db".into());
    let conn = match open_readonly(std::path::Path::new(&db)) {
        Ok(conn) => conn,
        Err(err) => {
            eprintln!("无法只读打开 {db}：{err}");
            std::process::exit(1);
        }
    };
    let sql = dashboard(&conn).unwrap_or_else(|err| {
        eprintln!("SQL 聚合失败：{err}");
        std::process::exit(1);
    });
    let Some(base) = std::env::var("CODE_NODE_BASE").ok() else {
        println!("只读 SQL 聚合完成：projects={} vulns={}。未设置 CODE_NODE_BASE，跳过和 Node 的字段对比。", sql["totalProjects"], sql["totalVulns"]);
        return;
    };
    let url = format!("{}/api/dashboard", base.trim_end_matches('/'));
    let response = reqwest_get(&url).await.unwrap_or_else(|err| {
        eprintln!("请求 {url} 失败：{err}");
        std::process::exit(1);
    });
    if let Err(err) = compare_whitelist(
        &sql,
        &response,
        &[
            "totalProjects",
            "totalVulns",
            "severityTotals",
            "verifiedVulns",
            "frontendRceVulns",
            "allDoneProjects",
            "auditCategoryTotals",
            "verifiedCategoryTotals",
        ],
    ) {
        eprintln!("和 Node 不一致：{err}");
        std::process::exit(2);
    }
    println!("影子 SQL 与 Node /api/dashboard 的稳定字段一致");
}

async fn reqwest_get(url: &str) -> Result<Value, String> {
    let client = reqwest_lite(url).await?;
    Ok(client)
}

async fn reqwest_lite(url: &str) -> Result<Value, String> {
    // 避免再加 HTTP 客户端依赖：用本机 curl 取 Node 响应。
    let output = tokio::process::Command::new("curl")
        .args(["-fsS", url])
        .output()
        .await
        .map_err(|err| err.to_string())?;
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).to_string());
    }
    serde_json::from_slice(&output.stdout).map_err(|err| err.to_string())
}

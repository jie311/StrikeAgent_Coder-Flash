//! 影子服务。拒绝绑定 8787，避免和正在跑的 Node 后端抢审计。

use backend_rs::shadow_http::{router, state_from_env};
use backend_rs::{NODE_API_PORT, SHADOW_DEFAULT_PORT};
use std::net::SocketAddr;
use std::path::PathBuf;

#[tokio::main]
async fn main() {
    let port = std::env::var("CODE_RS_PORT")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(SHADOW_DEFAULT_PORT);
    if port == NODE_API_PORT {
        eprintln!(
            "拒绝绑定 {NODE_API_PORT}：该端口属于现有 Node 后端，不能再起一个会调度 Pi 的进程。"
        );
        std::process::exit(1);
    }
    let db = std::env::var("CODE_RS_DB")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("backend/data/code.db"));
    let state = state_from_env(db);
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .unwrap_or_else(|err| {
            eprintln!("影子端口 {port} 绑定失败：{err}");
            std::process::exit(1);
        });
    println!(
        "Rust 影子服务 http://127.0.0.1:{port} （写路径 {}，Pi 健康检查 {}）",
        if state.writes { "开" } else { "关" },
        if state.pi_health {
            "开"
        } else {
            "仍由 Node"
        }
    );
    axum::serve(listener, router(state))
        .await
        .unwrap_or_else(|err| {
            eprintln!("影子服务退出：{err}");
            std::process::exit(1);
        });
}

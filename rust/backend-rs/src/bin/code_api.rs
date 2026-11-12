//! 业务 API。静态页与 /api、/ws 由反向代理挂在同一域名，本进程监听 8787。

use backend_rs::http::{router, ApiState};
use backend_rs::worker;
use std::net::SocketAddr;
use std::path::PathBuf;

#[tokio::main]
async fn main() {
    let port = std::env::var("CODE_API_PORT").ok().and_then(|value| value.parse().ok()).unwrap_or(8787);
    let db = std::env::var("CODE_DB").map(PathBuf::from).unwrap_or_else(|_| PathBuf::from("backend/data/code.db"));
    stop_node_worker(&db);
    worker::spawn(db.clone());
    backend_rs::audit_engine::spawn(db.clone());
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let listener = tokio::net::TcpListener::bind(addr).await.unwrap_or_else(|err| {
        eprintln!("端口 {port} 绑定失败：{err}");
        std::process::exit(1);
    });
    println!("Axum API http://127.0.0.1:{port}");
    axum::serve(listener, router(ApiState { db_path: db })).await.unwrap_or_else(|err| {
        eprintln!("API 退出：{err}");
        std::process::exit(1);
    });
}

fn stop_node_worker(db: &std::path::Path) {
    let abs = if db.is_absolute() {
        db.to_path_buf()
    } else {
        std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")).join(db)
    };
    let lock = format!("{}.worker.lock", abs.display());
    let Ok(text) = std::fs::read_to_string(&lock) else { return };
    let Ok(pid) = text.trim().parse::<i32>() else { return };
    if pid > 0 {
        let _ = std::process::Command::new("kill").arg(pid.to_string()).status();
    }
    let _ = std::fs::remove_file(lock);
}

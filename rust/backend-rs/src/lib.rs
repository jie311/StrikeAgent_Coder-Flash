//! StrikeAgent Coder-Flash 后端的 Rust 移植库。
//!
//! 已通过金样的函数由 napi 提供给现有 Node 进程（`backend/src/rs.ts`）。
//! 线上进程仍是 Express :8787。本库不得监听 8787，也不得拉起审计或靶机 Pi。
//! 影子 HTTP 只在显式运行 `backend-rs-shadow` 时绑定其它端口。

#[cfg(feature = "napi")]
mod napi_api;

pub mod audit_artifacts;
pub mod audit_engine;
pub mod github_import;
pub mod audit_io;
pub mod audit_path_guard;
pub mod chain_artifacts;
pub mod chain_rce;
pub mod event_archive;
pub mod http;
pub mod worker;
pub mod frontend_rce;
pub mod lang_mix;
pub mod pi_process;
pub mod project_kind;
pub mod provenance;
pub mod project_shape;
pub mod schema_extra;
pub mod schema_prompts;
pub mod schema_verify_prompts;
pub mod severity_policy;
pub mod shadow_http;
pub mod sqlite_read;
pub mod stream_parser;
pub mod text_encoding;
pub mod time_budget;
pub mod util;
pub mod verification_status;
pub mod verify_mode;
pub mod version_match;
pub mod writes;

/// 线上 API 端口。影子服务拒绝绑定此端口，避免第二个后端把同一项目跑乱。
pub const NODE_API_PORT: u16 = 8787;

/// 影子只读服务的默认端口。
pub const SHADOW_DEFAULT_PORT: u16 = 8791;

pub mod auth;
mod error;
mod live;
mod routes;

use crate::http::auth::DbPath;
use crate::http::routes::AppState;
use axum::extract::{DefaultBodyLimit, FromRequestParts, State, WebSocketUpgrade};
use axum::http::{HeaderValue, Method, Request};
use axum::middleware::Next;
use axum::response::Response;
use axum::routing::{any, get, post, put};
use axum::Router;
use std::sync::Arc;
use tower_http::cors::{AllowOrigin, CorsLayer};

pub use routes::AppState as ApiState;

pub fn router(state: AppState) -> Router {
    let state = Arc::new(state);
    let mut app = Router::new()
        .route("/api/health", get(routes::health))
        .route("/api/session", post(routes::login).get(routes::session_get).delete(routes::logout))
        .route("/api/dashboard", get(routes::dashboard))
        .route("/api/pi/health", get(routes::pi_health))
        .route("/api/claude/health", get(routes::pi_health))
        .route("/api/projects", get(routes::projects))
        .route("/api/projects/check-name", get(routes::check_name))
        .merge(
            Router::new()
                .route("/api/projects/upload", post(routes::upload))
                .layer(DefaultBodyLimit::max(2 * 1024 * 1024 * 1024)),
        )
        .route("/api/projects/github/preview", post(routes::github_preview))
        .route("/api/projects/github", post(routes::github_create))
        .route("/api/projects/prescreen/status", get(routes::empty_ok))
        .route("/api/projects/prescreen/cancel", post(routes::empty_ok))
        .route("/api/projects/classify-web/start", post(routes::admin_status))
        .route("/api/projects/classify-web/status", get(routes::admin_status))
        .route("/api/projects/classify-web/cancel", post(routes::admin_status))
        .route("/api/projects/classify-web/confirm-delete", post(routes::admin_status))
        .route("/api/projects/bulk/{action}", post(routes::bulk))
        .route("/api/projects/reconcile-idle-containers", post(routes::reconcile_idle))
        .route("/api/projects/{id}", get(routes::project_detail).patch(routes::patch_project).delete(routes::delete_project))
        .route("/api/projects/{id}/env/{action}", post(routes::env_action))
        .route("/api/projects/{id}/{action}", post(routes::transition_body))
        .route("/api/projects/{id}/vulnerabilities/{vulnerability_id}", get(routes::project_vulnerability))
        .route("/api/projects/{id}/events", get(routes::events))
        .route("/api/projects/{id}/events/anchors", get(routes::events))
        .route("/api/projects/{id}/verification-progress", get(routes::verification_progress))
        .route("/api/projects/{id}/verification-items", get(routes::verification_items))
        .route("/api/projects/{id}/exploit-report", get(routes::exploit_report))
        .route("/api/projects/{id}/report", get(routes::html_report))
        .route("/api/vulnerabilities", get(routes::vulnerabilities))
        .route("/api/vulnerabilities/{id}", get(routes::vulnerability))
        .route("/api/version-groups", get(routes::version_groups))
        .route("/api/version-diff", get(routes::version_diff))
        .route("/api/settings", get(routes::settings_get).put(routes::settings_put))
        .route("/api/settings/llm-test", post(routes::llm_test))
        .route("/api/recycle", get(routes::recycle).delete(routes::recycle_clear))
        .route("/api/monitors", get(routes::monitors).post(routes::monitor_create))
        .route("/api/monitors/{id}", put(routes::monitor_update).delete(routes::monitor_delete))
        .route("/api/monitors/{id}/check", post(routes::monitor_check))
        .route("/api/cve/library", get(routes::cve_library))
        .route("/api/cve/submit", post(routes::empty_ok))
        .route("/api/github-report/submit", post(routes::empty_ok))
        .route("/ws", any(ws_entry))
        .with_state(state.clone())
        .layer(axum::middleware::from_fn_with_state(state, attach_db));
    if std::env::var("CODE_ENV").ok().as_deref() != Some("production") {
        let origins = [
            HeaderValue::from_static("http://127.0.0.1:3000"),
            HeaderValue::from_static("http://localhost:3000"),
        ];
        app = app.layer(
            CorsLayer::new()
                .allow_origin(AllowOrigin::list(origins))
                .allow_credentials(true)
                .allow_methods([Method::GET, Method::POST, Method::PUT, Method::PATCH, Method::DELETE, Method::OPTIONS])
                .allow_headers([axum::http::header::CONTENT_TYPE, axum::http::header::AUTHORIZATION, axum::http::header::COOKIE]),
        );
    }
    app
}

async fn attach_db(State(state): State<Arc<AppState>>, mut request: Request<axum::body::Body>, next: Next) -> Response {
    request.extensions_mut().insert(DbPath(state.db_path.clone()));
    next.run(request).await
}

async fn ws_entry(State(state): State<Arc<AppState>>, req: Request<axum::body::Body>) -> Response {
    let (mut parts, body) = req.into_parts();
    match WebSocketUpgrade::from_request_parts(&mut parts, &state).await {
        Ok(ws) => {
            let db = state.db_path.clone();
            ws.on_upgrade(move |socket| live::handle(socket, db)).into_response()
        }
        Err(rejection) => {
            let _ = body;
            rejection.into_response()
        }
    }
}

use axum::response::IntoResponse;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::auth::{hash_password, Role};
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use tower::ServiceExt;

    fn test_app() -> (Router, std::path::PathBuf) {
        let path = std::env::temp_dir().join(format!("code-api-{}.db", uuid::Uuid::new_v4()));
        std::env::set_var("CODE_ADMIN_PASSWORD", "admin");
        (router(AppState { db_path: path.clone() }), path)
    }

    async fn json_body(response: axum::response::Response) -> serde_json::Value {
        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
        serde_json::from_slice(&bytes).unwrap_or(serde_json::json!({}))
    }

    #[tokio::test]
    async fn anonymous_dashboard_is_open_and_viewer_cannot_write_settings() {
        let (app, path) = test_app();
        let response = app.clone().oneshot(Request::builder().uri("/api/dashboard").body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let conn = rusqlite::Connection::open(&path).unwrap();
        crate::http::auth::ensure_auth_schema(&conn).unwrap();
        let salt = "viewer-salt";
        conn.execute(
            "INSERT INTO users (id, username, password_hash, salt, role, created_at) VALUES ('viewer','viewer',?1,?2,'viewer',1)",
            rusqlite::params![hash_password(salt, "viewer"), salt],
        ).unwrap();
        conn.execute("INSERT INTO sessions (token, user_id, expires_at) VALUES ('viewer-token','viewer',?1)", [i64::MAX]).unwrap();
        let _ = Role::Viewer;

        let denied = app.oneshot(
            Request::builder().method("PUT").uri("/api/settings").header("content-type", "application/json").header("cookie", "code_session=viewer-token").body(Body::from("{}")).unwrap(),
        ).await.unwrap();
        assert_eq!(denied.status(), StatusCode::FORBIDDEN);
        assert_eq!(json_body(denied).await["code"], "forbidden");
        let _ = std::fs::remove_file(path);
    }
}

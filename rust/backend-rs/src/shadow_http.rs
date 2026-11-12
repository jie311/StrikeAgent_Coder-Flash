//! 影子 HTTP。只在非 8787 端口提供已对齐的 GET；写接口默认 403。

use crate::pi_process::{pi_health, pi_health_enabled};
use crate::sqlite_read::{
    dashboard, list_projects, list_vulnerabilities, open_readonly, settings_document,
};
use crate::writes::{self, writes_enabled};
use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{get, put};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Clone)]
pub struct ShadowState {
    pub db_path: PathBuf,
    pub writes: bool,
    pub pi_health: bool,
}

pub fn router(state: ShadowState) -> Router {
    Router::new()
        .route("/api/health", get(health))
        .route("/api/dashboard", get(dashboard_route))
        .route(
            "/api/projects",
            get(projects_route).post(create_project_route),
        )
        .route(
            "/api/projects/{id}",
            put(update_project_route).delete(recycle_route),
        )
        .route("/api/vulnerabilities", get(vulns_route))
        .route("/api/settings", get(settings_route).put(settings_put))
        .route("/api/pi/health", get(pi_health_route))
        .with_state(Arc::new(state))
}

async fn health() -> Json<Value> {
    Json(json!({"ok": true, "engine": "rust-shadow", "port_policy": "never-8787"}))
}

fn read_db(state: &ShadowState) -> Result<rusqlite::Connection, (StatusCode, Json<Value>)> {
    open_readonly(&state.db_path).map_err(|err| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"ok": false, "error": err.to_string()})),
        )
    })
}

async fn dashboard_route(
    State(state): State<Arc<ShadowState>>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let conn = read_db(&state)?;
    dashboard(&conn).map(Json).map_err(sql_err)
}

#[derive(Deserialize, Default)]
struct ProjectQuery {
    search: Option<String>,
}

async fn projects_route(
    State(state): State<Arc<ShadowState>>,
    Query(query): Query<ProjectQuery>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let conn = read_db(&state)?;
    list_projects(&conn, query.search.unwrap_or_default().trim())
        .map(Json)
        .map_err(sql_err)
}

#[derive(Deserialize, Default)]
struct VulnQuery {
    page: Option<i64>,
    #[serde(rename = "pageSize")]
    page_size: Option<i64>,
    severity: Option<String>,
}

async fn vulns_route(
    State(state): State<Arc<ShadowState>>,
    Query(query): Query<VulnQuery>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let conn = read_db(&state)?;
    list_vulnerabilities(
        &conn,
        query.page.unwrap_or(1),
        query.page_size.unwrap_or(50),
        query.severity.as_deref().unwrap_or("all"),
    )
    .map(Json)
    .map_err(sql_err)
}

async fn settings_route(
    State(state): State<Arc<ShadowState>>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let conn = read_db(&state)?;
    settings_document(&conn).map(Json).map_err(sql_err)
}

async fn pi_health_route(State(state): State<Arc<ShadowState>>) -> Json<Value> {
    Json(pi_health(state.pi_health, "pi"))
}

fn require_writes(state: &ShadowState) -> Result<(), (StatusCode, Json<Value>)> {
    if state.writes {
        Ok(())
    } else {
        Err((
            StatusCode::FORBIDDEN,
            Json(
                json!({"ok": false, "error": "写路径默认关闭，仍由 Node 处理", "enqueued": false}),
            ),
        ))
    }
}

async fn settings_put(
    State(state): State<Arc<ShadowState>>,
    Json(body): Json<Value>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    require_writes(&state)?;
    writes::update_settings(&state.db_path, &body)
        .map(Json)
        .map_err(|err| (StatusCode::BAD_REQUEST, Json(json!({"error": err}))))
}

async fn create_project_route(
    State(state): State<Arc<ShadowState>>,
    Json(body): Json<Value>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    require_writes(&state)?;
    writes::create_project_metadata(&state.db_path, &body)
        .map(Json)
        .map_err(|err| (StatusCode::BAD_REQUEST, Json(json!({"error": err}))))
}

async fn update_project_route(
    State(state): State<Arc<ShadowState>>,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    require_writes(&state)?;
    writes::update_project_meta(&state.db_path, &id, &body)
        .map(Json)
        .map_err(|err| (StatusCode::BAD_REQUEST, Json(json!({"error": err}))))
}

async fn recycle_route(
    State(state): State<Arc<ShadowState>>,
    Path(id): Path<String>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    require_writes(&state)?;
    writes::recycle_project(&state.db_path, &id, "manual")
        .map(Json)
        .map_err(|err| (StatusCode::BAD_REQUEST, Json(json!({"error": err}))))
}

fn sql_err(err: rusqlite::Error) -> (StatusCode, Json<Value>) {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(json!({"error": err.to_string()})),
    )
}

pub fn state_from_env(db: PathBuf) -> ShadowState {
    ShadowState {
        db_path: db,
        writes: writes_enabled(),
        pi_health: pi_health_enabled(),
    }
}

pub async fn body_json(body: Body) -> Value {
    use http_body_util::BodyExt;
    let bytes = body.collect().await.unwrap_or_default().to_bytes();
    serde_json::from_slice(&bytes).unwrap_or(Value::Null)
}

pub fn compare_whitelist(left: &Value, right: &Value, keys: &[&str]) -> Result<(), String> {
    for key in keys {
        if left.get(*key) != right.get(*key) {
            return Err(format!(
                "{key}: sql={} http={}",
                left.get(*key).unwrap_or(&Value::Null),
                right.get(*key).unwrap_or(&Value::Null)
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sqlite_read::{dashboard, list_projects, open_writable, FIXTURE_SQL};
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    #[tokio::test]
    async fn shadow_get_matches_sql_and_writes_stay_closed() {
        let path = std::env::temp_dir().join(format!("shadow-{}.db", uuid::Uuid::new_v4()));
        let conn = open_writable(&path).unwrap();
        conn.execute_batch(FIXTURE_SQL).unwrap();
        conn.execute("INSERT INTO projects (id, project_name, archive_name, source_type, source_ref, status, verify_status, count_critical, created_at) VALUES ('p1','demo','a.zip','zip','up','running','none',2,1)", []).unwrap();
        let sql_dash = dashboard(&conn).unwrap();
        let sql_projects = list_projects(&conn, "").unwrap();
        let app = router(ShadowState {
            db_path: path.clone(),
            writes: false,
            pi_health: false,
        });
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/dashboard")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let http_dash = body_json(response.into_body()).await;
        compare_whitelist(
            &sql_dash,
            &http_dash,
            &[
                "totalProjects",
                "totalVulns",
                "severityTotals",
                "allDoneProjects",
                "running",
            ],
        )
        .unwrap();
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/projects")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let http_projects = body_json(response.into_body()).await;
        assert_eq!(
            sql_projects[0]["project_name"],
            http_projects[0]["project_name"]
        );
        let denied = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/projects")
                    .header("content-type", "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(denied.status(), StatusCode::FORBIDDEN);
        let health = router(ShadowState {
            db_path: path.clone(),
            writes: false,
            pi_health: false,
        })
        .oneshot(
            Request::builder()
                .uri("/api/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
        let health_json = body_json(health.into_body()).await;
        assert_eq!(health_json["ok"], true);
        assert_eq!(health_json["port_policy"], "never-8787");
        let _ = std::fs::remove_file(path);
    }
}

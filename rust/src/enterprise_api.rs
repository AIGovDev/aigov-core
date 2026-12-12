//! Enterprise team API: `/api/me`, `/api/assessments`, `/api/compliance-workflow*`.
//!
//! - Authentication: a Supabase-issued JWT, verified by `auth::require_user`. A deployment without `SUPABASE_URL` refuses these
//!   routes with 503. Core ledger routes keep their own authentication (API keys and OIDC rules) and are not affected.
//! - Team scope: the user is resolved from the verified token. The team comes only from a stored `team_members` row. The
//!   `x-aigov-team-id` header selects among the caller's own memberships and never proves membership. One membership is used by
//!   default; several memberships without a selector are refused; no membership is refused. Nothing creates teams or
//!   memberships.
//! - Authorization: `rbac::permissions_for_db_role` on the membership's role. Each route names the permission it needs.
//! - Boundary: nothing here writes the audit ledger or changes a compliance verdict. Workflow rows are a team review queue;
//!   the only authoritative compliance decision remains `GET /compliance-summary`.

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::aigov_api::AppState;
use crate::api_error::api_error;
use crate::auth::{require_user, AuthConfig, CurrentUser};
use crate::db::{self, ComplianceWorkflowRow, DbPool};
use crate::rbac::{permissions_for_db_role, ProductPermissions};

pub const TEAM_HEADER: &str = "x-aigov-team-id";

pub const WORKFLOW_STATES: [&str; 5] = [
    "pending_review",
    "approved",
    "rejected",
    "promotion_allowed",
    "promotion_blocked",
];

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/me", get(get_me))
        .route(
            "/api/assessments",
            get(list_assessments_h).post(create_assessment_h),
        )
        .route(
            "/api/compliance-workflow",
            get(list_workflow_h).post(register_workflow_h),
        )
        .route(
            "/api/compliance-workflow/{run_id}/review",
            post(review_workflow_h),
        )
        .route(
            "/api/compliance-workflow/{run_id}/promotion",
            post(promotion_workflow_h),
        )
}

/// Target state of a review decision from `pending_review`. Anything else is not a review decision.
pub fn review_target(decision: &str) -> Option<&'static str> {
    match decision {
        "approve" => Some("approved"),
        "reject" => Some("rejected"),
        _ => None,
    }
}

/// Target state of a promotion decision from `approved`.
pub fn promotion_target(decision: &str) -> Option<&'static str> {
    match decision {
        "allow" => Some("promotion_allowed"),
        "block" => Some("promotion_blocked"),
        _ => None,
    }
}

/// The team selector header, if present. A malformed value is refused rather than ignored.
pub fn requested_team(headers: &HeaderMap) -> Result<Option<Uuid>, &'static str> {
    match headers.get(TEAM_HEADER) {
        None => Ok(None),
        Some(value) => {
            let text = value.to_str().map_err(|_| "malformed")?.trim();
            Uuid::parse_str(text).map(Some).map_err(|_| "malformed")
        }
    }
}

fn error(status: StatusCode, code: &str, message: &str, hint: &str) -> Response {
    api_error(status, code, message, hint, None).into_response()
}

/// A rejection, boxed so that `Result` error variants stay small.
type Rejection = Box<Response>;

fn boxed(status: StatusCode, code: &str, message: &str, hint: &str) -> Rejection {
    Box::new(error(status, code, message, hint))
}

async fn authenticate(headers: &HeaderMap) -> Result<CurrentUser, Rejection> {
    let cfg = AuthConfig::from_env().map_err(|_| {
        boxed(
            StatusCode::SERVICE_UNAVAILABLE,
            "ENTERPRISE_AUTH_NOT_CONFIGURED",
            "The team API is not configured for this deployment.",
            "Set SUPABASE_URL for the Core process.",
        )
    })?;
    require_user(&cfg, headers)
        .await
        .map_err(|rejection| Box::new(IntoResponse::into_response(rejection)))
}

/// The caller's team and role for this request.
pub struct Scope {
    pub team_id: Uuid,
    pub role: String,
    pub permissions: ProductPermissions,
}

fn scope_for(team_id: Uuid, role: String) -> Scope {
    let permissions = permissions_for_db_role(&role);
    Scope {
        team_id,
        role,
        permissions,
    }
}

fn database_error(_: sqlx::Error) -> Rejection {
    boxed(
        StatusCode::SERVICE_UNAVAILABLE,
        "DATABASE_UNAVAILABLE",
        "The team store could not be read.",
        "Retry shortly.",
    )
}

async fn resolve_scope(
    pool: &DbPool,
    user: &CurrentUser,
    headers: &HeaderMap,
) -> Result<Scope, Rejection> {
    let selector = requested_team(headers).map_err(|_| {
        boxed(
            StatusCode::BAD_REQUEST,
            "INVALID_TEAM_ID",
            "x-aigov-team-id must be a team UUID.",
            "Send the id of a team you belong to, or omit the header when you belong to one team.",
        )
    })?;
    match selector {
        Some(team_id) => match db::get_team_member_role(pool, team_id, user.user_id)
            .await
            .map_err(database_error)?
        {
            Some(role) => Ok(scope_for(team_id, role)),
            None => Err(boxed(
                StatusCode::FORBIDDEN,
                "NOT_A_TEAM_MEMBER",
                "You are not a member of the requested team.",
                "Ask a team administrator to add you to that team.",
            )),
        },
        None => {
            let teams = db::list_user_teams(pool, &user.user_id)
                .await
                .map_err(database_error)?;
            match teams.len() {
                0 => Err(boxed(
                    StatusCode::FORBIDDEN,
                    "NO_TEAM_MEMBERSHIP",
                    "You do not belong to any team.",
                    "Ask a team administrator to add you to a team.",
                )),
                1 => Ok(scope_for(teams[0].team_id, teams[0].role.clone())),
                _ => Err(boxed(
                    StatusCode::BAD_REQUEST,
                    "TEAM_SELECTION_REQUIRED",
                    "You belong to several teams. Send x-aigov-team-id with the team you want.",
                    "Use GET /api/me to list your teams.",
                )),
            }
        }
    }
}

fn require(scope: &Scope, allowed: bool, permission: &str) -> Result<(), Rejection> {
    if allowed {
        return Ok(());
    }
    Err(Box::new(
        (
            StatusCode::FORBIDDEN,
            Json(json!({
                "error": {
                    "code": "INSUFFICIENT_ROLE",
                    "message": format!("Your role in this team does not allow {permission}."),
                    "hint": "Ask a team administrator for a role with this permission.",
                    "details": { "role": scope.role, "required": permission },
                }
            })),
        )
            .into_response(),
    ))
}

fn workflow_json(row: &ComplianceWorkflowRow) -> Value {
    json!({
        "id": row.id,
        "team_id": row.team_id,
        "run_id": row.run_id,
        "state": row.state,
        "created_at": row.created_at,
        "updated_at": row.updated_at,
        "created_by": row.created_by,
        "updated_by": row.updated_by,
        "ledger_authoritative": false,
    })
}

async fn get_me(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let user = match authenticate(&headers).await {
        Ok(u) => u,
        Err(r) => return *r,
    };
    match db::list_user_teams(&st.pool, &user.user_id).await {
        Ok(teams) => {
            let teams: Vec<Value> = teams
                .iter()
                .map(|t| {
                    json!({
                        "id": t.team_id,
                        "name": t.team_name,
                        "role": t.role,
                        "permissions": permissions_for_db_role(&t.role),
                    })
                })
                .collect();
            Json(json!({ "user_id": user.user_id, "teams": teams })).into_response()
        }
        Err(e) => *database_error(e),
    }
}

async fn list_assessments_h(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let user = match authenticate(&headers).await {
        Ok(u) => u,
        Err(r) => return *r,
    };
    let scope = match resolve_scope(&st.pool, &user, &headers).await {
        Ok(s) => s,
        Err(r) => return *r,
    };
    if let Err(r) = require(&scope, scope.permissions.artifact_view, "artifact_view") {
        return *r;
    }
    match db::list_assessments(&st.pool, scope.team_id).await {
        Ok(rows) => {
            let items: Vec<Value> = rows
                .iter()
                .map(|a| {
                    json!({
                        "id": a.id,
                        "team_id": a.team_id,
                        "created_by": a.created_by,
                        "created_at": a.created_at,
                        "status": a.status,
                        "system_name": a.system_name,
                        "intended_purpose": a.intended_purpose,
                        "risk_class": a.risk_class,
                    })
                })
                .collect();
            Json(json!({ "team_id": scope.team_id, "assessments": items })).into_response()
        }
        Err(e) => *database_error(e),
    }
}

#[derive(Deserialize)]
struct CreateAssessment {
    system_name: String,
    intended_purpose: String,
    risk_class: String,
}

fn bounded(text: &str, max: usize) -> bool {
    let t = text.trim();
    !t.is_empty() && t.chars().count() <= max
}

async fn create_assessment_h(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<CreateAssessment>,
) -> Response {
    let user = match authenticate(&headers).await {
        Ok(u) => u,
        Err(r) => return *r,
    };
    let scope = match resolve_scope(&st.pool, &user, &headers).await {
        Ok(s) => s,
        Err(r) => return *r,
    };
    if let Err(r) = require(&scope, scope.permissions.decision_submit, "decision_submit") {
        return *r;
    }
    if !bounded(&body.system_name, 200)
        || !bounded(&body.intended_purpose, 2000)
        || !bounded(&body.risk_class, 100)
    {
        return error(
            StatusCode::BAD_REQUEST,
            "INVALID_ASSESSMENT",
            "system_name, intended_purpose and risk_class are required and must be within their length limits.",
            "Send non-empty values: system_name (200 characters), intended_purpose (2000), risk_class (100).",
        );
    }
    match db::insert_assessment(
        &st.pool,
        scope.team_id,
        user.user_id,
        body.system_name.trim().to_string(),
        body.intended_purpose.trim().to_string(),
        body.risk_class.trim().to_string(),
    )
    .await
    {
        Ok(a) => (
            StatusCode::CREATED,
            Json(json!({
                "id": a.id,
                "team_id": a.team_id,
                "created_by": a.created_by,
                "created_at": a.created_at,
                "status": a.status,
                "system_name": a.system_name,
                "intended_purpose": a.intended_purpose,
                "risk_class": a.risk_class,
            })),
        )
            .into_response(),
        Err(e) => *database_error(e),
    }
}

#[derive(Deserialize)]
struct RunBody {
    run_id: String,
}

fn valid_run_id(run_id: &str) -> bool {
    bounded(run_id, 128)
        && run_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':'))
}

async fn register_workflow_h(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<RunBody>,
) -> Response {
    let user = match authenticate(&headers).await {
        Ok(u) => u,
        Err(r) => return *r,
    };
    let scope = match resolve_scope(&st.pool, &user, &headers).await {
        Ok(s) => s,
        Err(r) => return *r,
    };
    if let Err(r) = require(&scope, scope.permissions.decision_submit, "decision_submit") {
        return *r;
    }
    if !valid_run_id(&body.run_id) {
        return error(
            StatusCode::BAD_REQUEST,
            "INVALID_RUN_ID",
            "run_id is required (letters, digits, - _ . :; max 128).",
            "Use the run_id of an existing evidence run.",
        );
    }
    // Idempotent: a repeated registration returns the existing row unchanged.
    match db::upsert_workflow_pending(&st.pool, scope.team_id, body.run_id.trim(), user.user_id)
        .await
    {
        Ok(row) => Json(workflow_json(&row)).into_response(),
        Err(e) => *database_error(e),
    }
}

#[derive(Deserialize)]
struct WorkflowFilter {
    state: Option<String>,
}

async fn list_workflow_h(
    State(st): State<AppState>,
    headers: HeaderMap,
    Query(filter): Query<WorkflowFilter>,
) -> Response {
    let user = match authenticate(&headers).await {
        Ok(u) => u,
        Err(r) => return *r,
    };
    let scope = match resolve_scope(&st.pool, &user, &headers).await {
        Ok(s) => s,
        Err(r) => return *r,
    };
    if let Err(r) = require(
        &scope,
        scope.permissions.review_queue_view,
        "review_queue_view",
    ) {
        return *r;
    }
    if let Some(state) = filter.state.as_deref() {
        if !WORKFLOW_STATES.contains(&state) {
            return error(StatusCode::BAD_REQUEST, "INVALID_STATE_FILTER", "state is not a workflow state.", "Use one of: pending_review, approved, rejected, promotion_allowed, promotion_blocked.");
        }
    }
    match db::list_compliance_workflow(&st.pool, scope.team_id, filter.state.as_deref()).await {
        Ok(rows) => {
            let items: Vec<Value> = rows.iter().map(workflow_json).collect();
            Json(json!({ "team_id": scope.team_id, "workflow": items })).into_response()
        }
        Err(e) => *database_error(e),
    }
}

#[derive(Deserialize)]
struct DecisionBody {
    decision: String,
}

/// Shared transition for review and promotion: permission, then decision, then one conditional update. A missing row is 404;
/// a row in the wrong state is 409 `INVALID_STATE`.
async fn transition(
    st: &AppState,
    headers: &HeaderMap,
    run_id: &str,
    decision: &str,
    permission: &'static str,
    from: &'static str,
    target_for: fn(&str) -> Option<&'static str>,
) -> Response {
    let user = match authenticate(headers).await {
        Ok(u) => u,
        Err(r) => return *r,
    };
    let scope = match resolve_scope(&st.pool, &user, headers).await {
        Ok(s) => s,
        Err(r) => return *r,
    };
    let allowed = match permission {
        "decision_submit" => scope.permissions.decision_submit,
        _ => scope.permissions.promotion_action,
    };
    if let Err(r) = require(&scope, allowed, permission) {
        return *r;
    }
    let Some(to) = target_for(decision) else {
        return error(
            StatusCode::BAD_REQUEST,
            "INVALID_DECISION",
            "The decision is not allowed for this step.",
            "Review accepts approve or reject; promotion accepts allow or block.",
        );
    };
    match db::transition_workflow(&st.pool, scope.team_id, run_id, from, to, user.user_id).await {
        Ok(Some(row)) => Json(workflow_json(&row)).into_response(),
        Ok(None) => match db::get_compliance_workflow(&st.pool, scope.team_id, run_id).await {
            Ok(Some(row)) => error(
                StatusCode::CONFLICT,
                "INVALID_STATE",
                &format!("The workflow is in state {} and cannot move to {to}.", row.state),
                "Only the documented next step is allowed; read the current state with GET /api/compliance-workflow.",
            ),
            Ok(None) => error(StatusCode::NOT_FOUND, "WORKFLOW_NOT_FOUND", "No workflow exists for this run in your team.", "Register the run with POST /api/compliance-workflow first."),
            Err(e) => *database_error(e),
        },
        Err(e) => *database_error(e),
    }
}

async fn review_workflow_h(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(run_id): Path<String>,
    Json(body): Json<DecisionBody>,
) -> Response {
    transition(
        &st,
        &headers,
        &run_id,
        &body.decision,
        "decision_submit",
        "pending_review",
        review_target,
    )
    .await
}

async fn promotion_workflow_h(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(run_id): Path<String>,
    Json(body): Json<DecisionBody>,
) -> Response {
    transition(
        &st,
        &headers,
        &run_id,
        &body.decision,
        "promotion_action",
        "approved",
        promotion_target,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn review_decisions_map_only_to_approve_or_reject() {
        assert_eq!(review_target("approve"), Some("approved"));
        assert_eq!(review_target("reject"), Some("rejected"));
        assert_eq!(review_target("allow"), None);
        assert_eq!(review_target(""), None);
    }

    #[test]
    fn promotion_decisions_map_only_to_allow_or_block() {
        assert_eq!(promotion_target("allow"), Some("promotion_allowed"));
        assert_eq!(promotion_target("block"), Some("promotion_blocked"));
        assert_eq!(promotion_target("approve"), None);
    }

    #[test]
    fn every_target_state_is_a_documented_workflow_state() {
        for t in [
            review_target("approve"),
            review_target("reject"),
            promotion_target("allow"),
            promotion_target("block"),
        ] {
            assert!(WORKFLOW_STATES.contains(&t.unwrap()));
        }
    }

    #[test]
    fn team_selector_must_be_a_uuid_when_present() {
        let none = HeaderMap::new();
        assert_eq!(requested_team(&none), Ok(None));
        let mut ok = HeaderMap::new();
        ok.insert(
            TEAM_HEADER,
            "7c9e6679-7425-40de-944b-e07fc1f90ae7".parse().unwrap(),
        );
        assert!(matches!(requested_team(&ok), Ok(Some(_))));
        let mut bad = HeaderMap::new();
        bad.insert(TEAM_HEADER, "not-a-team".parse().unwrap());
        assert_eq!(requested_team(&bad), Err("malformed"));
    }

    #[test]
    fn run_ids_are_bounded_and_restricted() {
        assert!(valid_run_id("run-2026_12.1:a"));
        assert!(!valid_run_id(""));
        assert!(!valid_run_id("run 1"));
        assert!(!valid_run_id("run/../x"));
        assert!(!valid_run_id(&"a".repeat(129)));
    }
}

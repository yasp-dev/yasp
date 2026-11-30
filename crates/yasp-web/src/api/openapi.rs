//! The OpenAPI 3.1 description of `/api/v1`, served at `/api/v1/openapi.json` for code
//! generators, Postman and API explorers.

use axum::extract::State;
use axum::http::{HeaderValue, header};
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};

use crate::AppState;

fn op(summary: &str, role: &str, body: Option<&str>, ok: &str) -> Value {
    let mut o = json!({
        "summary": summary,
        "description": format!("Needs a token with the **{role}** role or higher."),
        "responses": {
            ok: { "description": "Success", "content": { "application/json": { "schema": { "type": "object" } } } },
            "401": { "$ref": "#/components/responses/Error" },
            "403": { "$ref": "#/components/responses/Error" },
            "404": { "$ref": "#/components/responses/Error" },
            "422": { "$ref": "#/components/responses/Error" },
            "429": { "$ref": "#/components/responses/Error" },
        },
    });
    if let Some(schema) = body {
        o["requestBody"] = json!({ "required": true, "content": { "application/json": { "schema": { "$ref": format!("#/components/schemas/{schema}") } } } });
    }
    o
}

fn id_param() -> Value {
    json!([{ "name": "id", "in": "path", "required": true, "schema": { "type": "string", "format": "uuid" } }])
}

pub(super) async fn spec(State(st): State<AppState>) -> Response {
    let mut paths = serde_json::Map::new();
    let mut add = |p: &str, v: Value| {
        paths.insert(p.to_owned(), v);
    };
    add(
        "/me",
        json!({ "get": op("The token making the request", "viewer", None, "200") }),
    );
    add(
        "/monitors",
        json!({
            "get": op("List monitors with their current state", "viewer", None, "200"),
            "post": op("Create a monitor (and assign it to every active probe unless `probes` is given)", "editor", Some("MonitorIn"), "201"),
        }),
    );
    add(
        "/monitors/{id}",
        json!({
            "parameters": id_param(),
            "get": op("One monitor", "viewer", None, "200"),
            "patch": op("Change a monitor; fields you leave out stay as they are", "editor", Some("MonitorIn"), "200"),
            "delete": op("Delete a monitor", "editor", None, "204"),
        }),
    );
    add(
        "/components",
        json!({
            "get": op("List components with their public status", "viewer", None, "200"),
            "post": op("Create a component", "editor", Some("ComponentIn"), "201"),
        }),
    );
    add(
        "/components/{id}",
        json!({
            "parameters": id_param(),
            "get": op("One component", "viewer", None, "200"),
            "patch": op("Change a component", "editor", Some("ComponentIn"), "200"),
            "delete": op("Delete a component", "editor", None, "204"),
        }),
    );
    add(
        "/components/{id}/status",
        json!({
            "parameters": id_param(),
            "put": op("Set the status by hand (wins over monitors, incidents and maintenance)", "editor", Some("StatusIn"), "200"),
            "delete": op("Clear the manual status", "editor", None, "204"),
        }),
    );
    add(
        "/incidents",
        json!({
            "get": {
                "summary": "List incidents and maintenance",
                "parameters": [{ "name": "state", "in": "query", "schema": { "type": "string", "enum": ["open", "drafts", "recent"], "default": "open" } }],
                "responses": { "200": { "description": "Success" }, "401": { "$ref": "#/components/responses/Error" } },
            },
            "post": op("Declare an incident (published or as a draft)", "editor", Some("IncidentIn"), "201"),
        }),
    );
    add(
        "/incidents/{id}",
        json!({ "parameters": id_param(), "get": op("One incident with its timeline", "viewer", None, "200") }),
    );
    add(
        "/incidents/{id}/updates",
        json!({ "parameters": id_param(), "post": op("Post an update", "editor", Some("UpdateIn"), "200") }),
    );
    add(
        "/incidents/{id}/publish",
        json!({ "parameters": id_param(), "post": op("Publish a draft", "editor", None, "200") }),
    );
    add(
        "/maintenance",
        json!({ "post": op("Schedule maintenance", "editor", Some("MaintenanceIn"), "201") }),
    );
    add(
        "/subscribers",
        json!({ "get": op("Subscriber counts and list", "admin", None, "200"), "parameters": [{ "name": "page", "in": "query", "description": "A status page's slug; the main page if left out", "schema": { "type": "string" } }] }),
    );
    add(
        "/subscribers/{id}",
        json!({ "parameters": id_param(), "delete": op("Remove a subscriber and their data", "admin", None, "204") }),
    );
    add(
        "/metrics",
        json!({ "get": op("Public metrics on the status pages", "viewer", None, "200") }),
    );
    add(
        "/metrics/{id}/points",
        json!({ "parameters": id_param(), "post": op("Add points to a pushed metric: `{\"value\": 12.5}`, optionally with `\"timestamp\"`, or `{\"points\": [...]}` (up to 1000)", "editor", None, "202") }),
    );
    add(
        "/audit",
        json!({ "get": op("The audit log, newest first (`before` and `limit` page through it)", "admin", None, "200") }),
    );

    let status_enum = json!([
        "operational",
        "degraded_performance",
        "partial_outage",
        "major_outage",
        "under_maintenance"
    ]);
    let doc = json!({
        "openapi": "3.1.0",
        "info": {
            "title": "yasp API",
            "version": env!("CARGO_PKG_VERSION"),
            "description": "Automate monitors, components, incidents and maintenance. Create a token under Settings → API tokens and send it as `Authorization: Bearer yasp_api_…`. Every change is recorded in the audit log. Times are RFC 3339. The Statuspage-compatible public read API lives under `/api/v2`.",
        },
        "servers": [{ "url": format!("{}/api/v1", st.probe_api.base_url) }],
        "security": [{ "token": [] }],
        "paths": paths,
        "components": {
            "securitySchemes": { "token": { "type": "http", "scheme": "bearer", "bearerFormat": "yasp_api_…" } },
            "responses": {
                "Error": {
                    "description": "An error",
                    "content": { "application/json": { "schema": { "type": "object", "properties": { "error": { "type": "object", "properties": { "code": { "type": "string" }, "message": { "type": "string" } } } } } } },
                },
            },
            "schemas": {
                "MonitorIn": {
                    "type": "object",
                    "properties": {
                        "name": { "type": "string" }, "slug": { "type": "string" },
                        "kind": { "type": "string", "enum": ["heartbeat"], "description": "Only for heartbeat monitors; other kinds come from `check`." },
                        "check": { "type": "object", "description": "A check: `{\"kind\":\"http\",\"url\":\"https://…\"}`, `{\"kind\":\"tcp\",\"host\":\"…\",\"port\":5432}`, `{\"kind\":\"dns\",\"name\":\"…\",\"record_type\":\"A\"}`, `{\"kind\":\"icmp\",\"host\":\"…\"}`, `{\"kind\":\"tls\",\"host\":\"…\",\"port\":443}`, `{\"kind\":\"statuspage\",\"url\":\"https://www.githubstatus.com\"}` (optional `component`, `region`, and `provider`: statuspage, statusio, aws, gcp, azure, slack or stripe) or `{\"kind\":\"domain\",\"domain\":\"example.com\",\"warn_days\":30}`." },
                        "interval_s": { "type": "integer" }, "timeout_ms": { "type": "integer" }, "retries": { "type": "integer" },
                        "degraded_ms": { "type": "integer" }, "enabled": { "type": "boolean" },
                        "probes": { "type": "array", "items": { "type": "string", "format": "uuid" } },
                        "quorum": { "type": "string", "examples": ["majority", "any", "all", "n:2"] },
                        "down_after": { "type": "integer" }, "up_after": { "type": "integer" },
                    },
                },
                "ComponentIn": {
                    "type": "object",
                    "properties": {
                        "name": { "type": "string" }, "slug": { "type": "string" }, "description": { "type": "string" },
                        "combine": { "type": "string", "enum": ["worst", "best", "redundant"] },
                        "auto_incident": { "type": "string", "enum": ["off", "draft", "publish"] },
                        "show_uptime": { "type": "boolean" }, "show_response_time": { "type": "boolean" }, "show_regions": { "type": "boolean" },
                        "monitors": { "type": "array", "items": { "type": "string", "format": "uuid" } },
                    },
                },
                "StatusIn": {
                    "type": "object", "required": ["status"],
                    "properties": { "status": { "type": "string", "enum": status_enum }, "reason": { "type": "string" }, "expires_in_s": { "type": "integer" } },
                },
                "IncidentIn": {
                    "type": "object", "required": ["title", "body"],
                    "properties": {
                        "title": { "type": "string" }, "body": { "type": "string", "description": "Markdown" },
                        "status": { "type": "string", "enum": ["investigating", "identified", "monitoring", "resolved"] },
                        "impact": { "type": "string", "enum": ["none", "minor", "major", "critical"] },
                        "components": { "type": "array", "items": { "type": "object", "properties": { "id": { "type": "string", "format": "uuid" }, "status": { "type": "string", "enum": status_enum } } } },
                        "publish": { "type": "boolean", "default": true }, "notify": { "type": "boolean", "default": true },
                    },
                },
                "UpdateIn": {
                    "type": "object", "required": ["status", "body"],
                    "properties": { "status": { "type": "string" }, "body": { "type": "string" }, "notify": { "type": "boolean", "default": true } },
                },
                "MaintenanceIn": {
                    "type": "object", "required": ["title", "starts_at", "ends_at"],
                    "properties": {
                        "title": { "type": "string" }, "body": { "type": "string" },
                        "starts_at": { "type": "string", "format": "date-time" }, "ends_at": { "type": "string", "format": "date-time" },
                        "components": { "type": "array", "items": { "type": "string", "format": "uuid" } },
                        "auto_start": { "type": "boolean" }, "auto_complete": { "type": "boolean" }, "notify": { "type": "boolean" },
                    },
                },
            },
        },
    });
    let mut r = axum::Json(doc).into_response();
    r.headers_mut().insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    r
}

//! SCIM 2.0 provisioning (RFC 7643/7644) at `/scim/v2`, so an identity provider (Okta,
//! Entra ID, Google, Authentik, Keycloak…) creates, updates and removes dashboard users and
//! pushes groups. Groups pushed here count for role mapping and for pages' allowed groups,
//! the same as the groups claim at sign-in.
//!
//! Authenticated with an admin API token (`Authorization: Bearer yasp_api_…`). Every change
//! is audited.

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use serde::Deserialize;
use serde_json::{Value, json};
use yasp_db::repo::scim::{self, Group, UserInput};
use yasp_db::repo::users::{self, User};
use yasp_model::{Role, UserId};

use crate::AppState;
use crate::api::{Caller, iso};

const USER: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
const GROUP: &str = "urn:ietf:params:scim:schemas:core:2.0:Group";
const LIST: &str = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
const ERROR: &str = "urn:ietf:params:scim:api:messages:2.0:Error";
const MAX_PAGE: u64 = 200;

pub(crate) fn router() -> Router<AppState> {
    Router::new()
        .route("/ServiceProviderConfig", get(config))
        .route("/ResourceTypes", get(resource_types))
        .route("/Schemas", get(schemas))
        .route("/Users", get(list_users).post(create_user))
        .route(
            "/Users/{id}",
            get(get_user)
                .put(put_user)
                .patch(patch_user)
                .delete(delete_user),
        )
        .route("/Groups", get(list_groups).post(create_group))
        .route(
            "/Groups/{id}",
            get(get_group)
                .put(put_group)
                .patch(patch_group)
                .delete(delete_group),
        )
}

// ------------------------------------------------------------------------ helpers ---

fn scim(status: StatusCode, v: &Value) -> Response {
    let mut r = (status, v.to_string()).into_response();
    let h = r.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/scim+json"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

fn fail(status: StatusCode, detail: impl Into<String>, scim_type: Option<&str>) -> Response {
    let mut v = json!({ "schemas": [ERROR], "status": status.as_u16().to_string(), "detail": detail.into() });
    if let Some(t) = scim_type {
        v["scimType"] = json!(t);
    }
    scim(status, &v)
}

fn db_fail(e: yasp_db::Error) -> Response {
    match e {
        yasp_db::Error::Invalid { field, reason } => fail(
            StatusCode::BAD_REQUEST,
            format!("{field}: {reason}"),
            Some("invalidValue"),
        ),
        yasp_db::Error::NotFound(what) => {
            fail(StatusCode::NOT_FOUND, format!("{what} not found"), None)
        }
        yasp_db::Error::Conflict(what) => fail(
            StatusCode::CONFLICT,
            format!("{what} already exists"),
            Some("uniqueness"),
        ),
        other => {
            tracing::error!(error = %other, "SCIM request failed");
            fail(
                StatusCode::INTERNAL_SERVER_ERROR,
                "something went wrong; see the server log",
                None,
            )
        }
    }
}

/// The caller, as an admin token; SCIM-shaped errors otherwise.
fn admin(caller: Result<Caller, Response>) -> Result<Caller, Response> {
    let c = caller.map_err(|r| {
        let status = r.status();
        fail(
            status,
            "send an admin API token: Authorization: Bearer yasp_api_…",
            None,
        )
    })?;
    if c.token.role < Role::Admin {
        return Err(fail(
            StatusCode::FORBIDDEN,
            "SCIM needs an admin API token",
            None,
        ));
    }
    Ok(c)
}

fn body(b: &Bytes) -> Result<Value, Response> {
    serde_json::from_slice(b).map_err(|e| {
        fail(
            StatusCode::BAD_REQUEST,
            format!("invalid JSON: {e}"),
            Some("invalidSyntax"),
        )
    })
}

fn location(st: &AppState, kind: &str, id: &str) -> String {
    format!("{}/scim/v2/{kind}/{id}", st.probe_api.base_url)
}

#[derive(Deserialize)]
struct ListQuery {
    filter: Option<String>,
    #[serde(rename = "startIndex")]
    start_index: Option<u64>,
    count: Option<u64>,
}

/// `attr eq "value"`: the only filter IdPs send for provisioning.
fn eq_filter(f: Option<&str>) -> Result<Option<(String, String)>, Response> {
    let Some(f) = f.map(str::trim).filter(|f| !f.is_empty()) else {
        return Ok(None);
    };
    let bad = || {
        fail(
            StatusCode::BAD_REQUEST,
            "only `attribute eq \"value\"` filters are supported",
            Some("invalidFilter"),
        )
    };
    let mut parts = f.splitn(3, ' ');
    let (Some(attr), Some(op), Some(val)) = (parts.next(), parts.next(), parts.next()) else {
        return Err(bad());
    };
    if !op.eq_ignore_ascii_case("eq") {
        return Err(bad());
    }
    let val = val.trim().trim_matches('"').replace("\\\"", "\"");
    Ok(Some((attr.to_ascii_lowercase(), val)))
}

fn list(total: u64, start: u64, resources: Vec<Value>) -> Response {
    scim(
        StatusCode::OK,
        &json!({ "schemas": [LIST], "totalResults": total, "startIndex": start, "itemsPerPage": resources.len(), "Resources": resources }),
    )
}

fn as_bool(v: &Value) -> Option<bool> {
    match v {
        Value::Bool(b) => Some(*b),
        // Entra ID sends "True"/"False"
        Value::String(s) => {
            s.parse::<bool>()
                .ok()
                .or_else(|| match s.to_ascii_lowercase().as_str() {
                    "true" => Some(true),
                    "false" => Some(false),
                    _ => None,
                })
        }
        _ => None,
    }
}

// -------------------------------------------------------------------------- users ---

fn user_json(st: &AppState, u: &User, groups: &[(uuid::Uuid, String)]) -> Value {
    let id = u.id.to_string();
    let email = u.email.clone().unwrap_or_default();
    json!({
        "schemas": [USER],
        "id": id,
        "externalId": u.external_id,
        "userName": email,
        "displayName": u.name,
        "name": { "formatted": u.name },
        "active": !u.disabled,
        "emails": [{ "value": email, "primary": true, "type": "work" }],
        "groups": groups.iter().map(|(gid, name)| json!({ "value": gid.to_string(), "display": name, "$ref": location(st, "Groups", &gid.to_string()) })).collect::<Vec<_>>(),
        "meta": {
            "resourceType": "User",
            "created": iso(u.created_at),
            "lastModified": iso(u.last_login_at.unwrap_or(u.created_at)),
            "location": location(st, "Users", &id),
        },
    })
}

async fn groups_for(st: &AppState, user: UserId) -> yasp_db::Result<Vec<(uuid::Uuid, String)>> {
    let (_, all) = scim::list_groups(&st.db, None, None, 1, 10_000).await?;
    Ok(all
        .into_iter()
        .filter(|g| g.members.contains(&user))
        .map(|g| (g.id, g.display_name))
        .collect())
}

async fn render_user(st: &AppState, u: &User, status: StatusCode) -> Response {
    match groups_for(st, u.id).await {
        Ok(g) => {
            let mut r = scim(status, &user_json(st, u, &g));
            if status == StatusCode::CREATED
                && let Ok(v) = HeaderValue::from_str(&location(st, "Users", &u.id.to_string()))
            {
                r.headers_mut().insert(header::LOCATION, v);
            }
            r
        }
        Err(e) => db_fail(e),
    }
}

/// Reads a user resource (POST/PUT body) over `base`.
fn read_user(v: &Value, base: UserInput) -> UserInput {
    let mut out = base;
    if let Some(n) = v.get("userName").and_then(Value::as_str) {
        out.user_name = n.to_owned();
    } else if out.user_name.is_empty()
        && let Some(e) = primary_email(v)
    {
        out.user_name = e;
    }
    if let Some(n) = display_name(v) {
        out.name = Some(n);
    }
    if let Some(x) = v.get("externalId") {
        out.external_id = x.as_str().map(str::to_owned);
    }
    if let Some(a) = v.get("active").and_then(as_bool) {
        out.active = a;
    }
    out
}

fn primary_email(v: &Value) -> Option<String> {
    let emails = v.get("emails")?.as_array()?;
    emails
        .iter()
        .find(|e| e.get("primary").and_then(as_bool) == Some(true))
        .or_else(|| emails.first())
        .and_then(|e| e.get("value")?.as_str().map(str::to_owned))
}

fn display_name(v: &Value) -> Option<String> {
    if let Some(d) = v
        .get("displayName")
        .and_then(Value::as_str)
        .filter(|d| !d.is_empty())
    {
        return Some(d.to_owned());
    }
    let name = v.get("name")?;
    if let Some(f) = name
        .get("formatted")
        .and_then(Value::as_str)
        .filter(|f| !f.is_empty())
    {
        return Some(f.to_owned());
    }
    let parts: Vec<&str> = ["givenName", "familyName"]
        .iter()
        .filter_map(|k| name.get(*k)?.as_str())
        .filter(|s| !s.is_empty())
        .collect();
    (!parts.is_empty()).then(|| parts.join(" "))
}

fn input_of(u: &User) -> UserInput {
    UserInput {
        user_name: u.email.clone().unwrap_or_default(),
        name: u.name.clone(),
        external_id: u.external_id.clone(),
        active: !u.disabled,
    }
}

async fn find_user(st: &AppState, raw: &str) -> Result<User, Response> {
    let Ok(id) = raw.parse::<UserId>() else {
        return Err(fail(StatusCode::NOT_FOUND, "user not found", None));
    };
    match users::get(&st.db, id).await {
        Ok(Some(u)) => Ok(u),
        Ok(None) => Err(fail(StatusCode::NOT_FOUND, "user not found", None)),
        Err(e) => Err(db_fail(e)),
    }
}

fn issuer(st: &AppState) -> String {
    st.auth
        .as_ref()
        .and_then(|a| {
            a.oidc
                .as_ref()
                .map(|o| o.issuer().to_owned())
                .or_else(|| a.saml.as_ref().map(|s| s.issuer().to_owned()))
        })
        .unwrap_or_else(|| "scim".to_owned())
}

async fn list_users(
    State(st): State<AppState>,
    caller: Result<Caller, Response>,
    Query(q): Query<ListQuery>,
) -> Response {
    if let Err(r) = admin(caller) {
        return r;
    }
    let (name, ext) = match eq_filter(q.filter.as_deref()) {
        Ok(Some((a, v))) if a == "username" || a == "emails.value" || a == "emails" => {
            (Some(v), None)
        }
        Ok(Some((a, v))) if a == "externalid" => (None, Some(v)),
        Ok(Some(_)) => {
            return fail(
                StatusCode::BAD_REQUEST,
                "filter on userName or externalId",
                Some("invalidFilter"),
            );
        }
        Ok(None) => (None, None),
        Err(r) => return r,
    };
    let start = q.start_index.unwrap_or(1).max(1);
    let count = q.count.unwrap_or(100).min(MAX_PAGE);
    match scim::list_users(&st.db, name.as_deref(), ext.as_deref(), start, count).await {
        Ok((total, list_)) => {
            let mut out = Vec::new();
            for u in &list_ {
                match groups_for(&st, u.id).await {
                    Ok(g) => out.push(user_json(&st, u, &g)),
                    Err(e) => return db_fail(e),
                }
            }
            list(total, start, out)
        }
        Err(e) => db_fail(e),
    }
}

async fn get_user(
    State(st): State<AppState>,
    caller: Result<Caller, Response>,
    Path(id): Path<String>,
) -> Response {
    if let Err(r) = admin(caller) {
        return r;
    }
    match find_user(&st, &id).await {
        Ok(u) => render_user(&st, &u, StatusCode::OK).await,
        Err(r) => r,
    }
}

async fn create_user(
    State(st): State<AppState>,
    caller: Result<Caller, Response>,
    b: Bytes,
) -> Response {
    let caller = match admin(caller) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let v = match body(&b) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let input = read_user(
        &v,
        UserInput {
            active: true,
            ..UserInput::default()
        },
    );
    match scim::create_user(&st.db, &issuer(&st), &input, yasp_db::now_ms()).await {
        Ok(u) => {
            caller
                .audit(
                    &st,
                    "scim.user.create",
                    "user",
                    Some(u.id.to_string()),
                    Some(json!({ "userName": input.user_name })),
                )
                .await;
            render_user(&st, &u, StatusCode::CREATED).await
        }
        Err(e) => db_fail(e),
    }
}

async fn put_user(
    State(st): State<AppState>,
    caller: Result<Caller, Response>,
    Path(id): Path<String>,
    b: Bytes,
) -> Response {
    let caller = match admin(caller) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let (u, v) = match (find_user(&st, &id).await, body(&b)) {
        (Ok(u), Ok(v)) => (u, v),
        (Err(r), _) | (_, Err(r)) => return r,
    };
    // a PUT replaces: absent `active` means active
    let input = read_user(
        &v,
        UserInput {
            active: true,
            ..input_of(&u)
        },
    );
    save_user(&st, &caller, &u, &input).await
}

async fn save_user(st: &AppState, caller: &Caller, u: &User, input: &UserInput) -> Response {
    match scim::update_user(&st.db, u.id, input).await {
        Ok(updated) => {
            let action = if u.disabled != updated.disabled {
                if updated.disabled {
                    "scim.user.deactivate"
                } else {
                    "scim.user.activate"
                }
            } else {
                "scim.user.update"
            };
            caller
                .audit(
                    st,
                    action,
                    "user",
                    Some(u.id.to_string()),
                    Some(json!({ "userName": input.user_name })),
                )
                .await;
            render_user(st, &updated, StatusCode::OK).await
        }
        Err(e) => db_fail(e),
    }
}

async fn patch_user(
    State(st): State<AppState>,
    caller: Result<Caller, Response>,
    Path(id): Path<String>,
    b: Bytes,
) -> Response {
    let caller = match admin(caller) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let (u, v) = match (find_user(&st, &id).await, body(&b)) {
        (Ok(u), Ok(v)) => (u, v),
        (Err(r), _) | (_, Err(r)) => return r,
    };
    let mut input = input_of(&u);
    for op in operations(&v) {
        let value = op.get("value").cloned().unwrap_or(Value::Null);
        match op
            .get("path")
            .and_then(Value::as_str)
            .map(str::to_ascii_lowercase)
        {
            None => input = read_user(&value, input),
            Some(p) => match p.as_str() {
                "active" => {
                    if let Some(a) = as_bool(&value) {
                        input.active = a;
                    }
                }
                "username" => {
                    if let Some(n) = value.as_str() {
                        n.clone_into(&mut input.user_name);
                    }
                }
                "displayname" | "name.formatted" => input.name = value.as_str().map(str::to_owned),
                "externalid" => input.external_id = value.as_str().map(str::to_owned),
                _ => {} // attributes yasp doesn't keep
            },
        }
    }
    save_user(&st, &caller, &u, &input).await
}

async fn delete_user(
    State(st): State<AppState>,
    caller: Result<Caller, Response>,
    Path(id): Path<String>,
) -> Response {
    let caller = match admin(caller) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let u = match find_user(&st, &id).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    match scim::delete_user(&st.db, u.id).await {
        Ok(_) => {
            caller
                .audit(
                    &st,
                    "scim.user.delete",
                    "user",
                    Some(u.id.to_string()),
                    Some(json!({ "userName": u.email })),
                )
                .await;
            StatusCode::NO_CONTENT.into_response()
        }
        Err(e) => db_fail(e),
    }
}

/// The `Operations` of a PATCH request.
fn operations(v: &Value) -> Vec<Value> {
    v.get("Operations")
        .or_else(|| v.get("operations"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
}

// ------------------------------------------------------------------------- groups ---

async fn group_json(st: &AppState, g: &Group) -> Value {
    let id = g.id.to_string();
    let mut members = Vec::new();
    for m in &g.members {
        let display = users::get(&st.db, *m)
            .await
            .ok()
            .flatten()
            .and_then(|u| u.email);
        members.push(json!({ "value": m.to_string(), "display": display, "$ref": location(st, "Users", &m.to_string()) }));
    }
    json!({
        "schemas": [GROUP],
        "id": id,
        "displayName": g.display_name,
        "externalId": g.external_id,
        "members": members,
        "meta": { "resourceType": "Group", "created": iso(g.created_at), "lastModified": iso(g.updated_at), "location": location(st, "Groups", &id) },
    })
}

async fn render_group(st: &AppState, g: &Group, status: StatusCode) -> Response {
    let mut r = scim(status, &group_json(st, g).await);
    if status == StatusCode::CREATED
        && let Ok(v) = HeaderValue::from_str(&location(st, "Groups", &g.id.to_string()))
    {
        r.headers_mut().insert(header::LOCATION, v);
    }
    r
}

fn member_ids(v: &Value) -> Vec<UserId> {
    v.as_array()
        .map(|a| {
            a.iter()
                .filter_map(|m| m.get("value")?.as_str()?.parse().ok())
                .collect()
        })
        .unwrap_or_default()
}

async fn find_group(st: &AppState, raw: &str) -> Result<Group, Response> {
    let Ok(id) = raw.parse::<uuid::Uuid>() else {
        return Err(fail(StatusCode::NOT_FOUND, "group not found", None));
    };
    match scim::get_group(&st.db, id).await {
        Ok(Some(g)) => Ok(g),
        Ok(None) => Err(fail(StatusCode::NOT_FOUND, "group not found", None)),
        Err(e) => Err(db_fail(e)),
    }
}

async fn list_groups(
    State(st): State<AppState>,
    caller: Result<Caller, Response>,
    Query(q): Query<ListQuery>,
) -> Response {
    if let Err(r) = admin(caller) {
        return r;
    }
    let (name, ext) = match eq_filter(q.filter.as_deref()) {
        Ok(Some((a, v))) if a == "displayname" => (Some(v), None),
        Ok(Some((a, v))) if a == "externalid" => (None, Some(v)),
        Ok(Some(_)) => {
            return fail(
                StatusCode::BAD_REQUEST,
                "filter on displayName or externalId",
                Some("invalidFilter"),
            );
        }
        Ok(None) => (None, None),
        Err(r) => return r,
    };
    let start = q.start_index.unwrap_or(1).max(1);
    let count = q.count.unwrap_or(100).min(MAX_PAGE);
    match scim::list_groups(&st.db, name.as_deref(), ext.as_deref(), start, count).await {
        Ok((total, groups)) => {
            let mut out = Vec::new();
            for g in &groups {
                out.push(group_json(&st, g).await);
            }
            list(total, start, out)
        }
        Err(e) => db_fail(e),
    }
}

async fn get_group(
    State(st): State<AppState>,
    caller: Result<Caller, Response>,
    Path(id): Path<String>,
) -> Response {
    if let Err(r) = admin(caller) {
        return r;
    }
    match find_group(&st, &id).await {
        Ok(g) => render_group(&st, &g, StatusCode::OK).await,
        Err(r) => r,
    }
}

async fn create_group(
    State(st): State<AppState>,
    caller: Result<Caller, Response>,
    b: Bytes,
) -> Response {
    let caller = match admin(caller) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let v = match body(&b) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let name = v
        .get("displayName")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let ext = v.get("externalId").and_then(Value::as_str);
    let members = member_ids(v.get("members").unwrap_or(&Value::Null));
    match scim::create_group(&st.db, name, ext, &members, yasp_db::now_ms()).await {
        Ok(g) => {
            caller
                .audit(
                    &st,
                    "scim.group.create",
                    "group",
                    Some(g.id.to_string()),
                    Some(json!({ "displayName": g.display_name, "members": g.members.len() })),
                )
                .await;
            render_group(&st, &g, StatusCode::CREATED).await
        }
        Err(e) => db_fail(e),
    }
}

async fn put_group(
    State(st): State<AppState>,
    caller: Result<Caller, Response>,
    Path(id): Path<String>,
    b: Bytes,
) -> Response {
    let caller = match admin(caller) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let (g, v) = match (find_group(&st, &id).await, body(&b)) {
        (Ok(g), Ok(v)) => (g, v),
        (Err(r), _) | (_, Err(r)) => return r,
    };
    let name = v.get("displayName").and_then(Value::as_str);
    let ext = v.get("externalId").map(|x| x.as_str());
    let members = member_ids(v.get("members").unwrap_or(&Value::Null));
    match scim::update_group(&st.db, g.id, name, ext, Some(&members), yasp_db::now_ms()).await {
        Ok(g) => {
            caller
                .audit(
                    &st,
                    "scim.group.update",
                    "group",
                    Some(g.id.to_string()),
                    Some(json!({ "displayName": g.display_name, "members": g.members.len() })),
                )
                .await;
            render_group(&st, &g, StatusCode::OK).await
        }
        Err(e) => db_fail(e),
    }
}

/// `members[value eq "…"]` → the id.
fn member_in_path(path: &str) -> Option<UserId> {
    let inner = path.strip_prefix("members[")?.strip_suffix(']')?;
    let (_, val) = inner.split_once(" eq ")?;
    val.trim().trim_matches('"').parse().ok()
}

async fn patch_group(
    State(st): State<AppState>,
    caller: Result<Caller, Response>,
    Path(id): Path<String>,
    b: Bytes,
) -> Response {
    let caller = match admin(caller) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let (g, v) = match (find_group(&st, &id).await, body(&b)) {
        (Ok(g), Ok(v)) => (g, v),
        (Err(r), _) | (_, Err(r)) => return r,
    };
    let now = yasp_db::now_ms();
    let mut members = g.members.clone();
    let mut name: Option<String> = None;
    let mut ext: Option<Option<String>> = None;
    for op in operations(&v) {
        let kind = op
            .get("op")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_ascii_lowercase();
        let value = op.get("value").cloned().unwrap_or(Value::Null);
        let path = op.get("path").and_then(Value::as_str).unwrap_or_default();
        let lower = path.to_ascii_lowercase();
        match (kind.as_str(), lower.as_str()) {
            ("add", "members") => {
                for m in member_ids(&value) {
                    if !members.contains(&m) {
                        members.push(m);
                    }
                }
            }
            ("replace", "members") => members = member_ids(&value),
            ("remove", "members") => {
                if value.is_null() {
                    members.clear();
                } else {
                    let gone = member_ids(&value);
                    members.retain(|m| !gone.contains(m));
                }
            }
            ("remove", p) if p.starts_with("members[") => {
                if let Some(m) = member_in_path(path) {
                    members.retain(|x| *x != m);
                }
            }
            (_, "displayname") => name = value.as_str().map(str::to_owned),
            (_, "externalid") => ext = Some(value.as_str().map(str::to_owned)),
            (_, "") => {
                if let Some(n) = value.get("displayName").and_then(Value::as_str) {
                    name = Some(n.to_owned());
                }
                if let Some(x) = value.get("externalId") {
                    ext = Some(x.as_str().map(str::to_owned));
                }
                if let Some(m) = value.get("members") {
                    let ids = member_ids(m);
                    if kind == "add" {
                        for i in ids {
                            if !members.contains(&i) {
                                members.push(i);
                            }
                        }
                    } else {
                        members = ids;
                    }
                }
            }
            _ => {}
        }
    }
    match scim::update_group(
        &st.db,
        g.id,
        name.as_deref(),
        ext.as_ref().map(Option::as_deref),
        Some(&members),
        now,
    )
    .await
    {
        Ok(updated) => {
            caller.audit(&st, "scim.group.update", "group", Some(g.id.to_string()), Some(json!({ "displayName": updated.display_name, "members": updated.members.len() }))).await;
            render_group(&st, &updated, StatusCode::OK).await
        }
        Err(e) => db_fail(e),
    }
}

async fn delete_group(
    State(st): State<AppState>,
    caller: Result<Caller, Response>,
    Path(id): Path<String>,
) -> Response {
    let caller = match admin(caller) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let g = match find_group(&st, &id).await {
        Ok(g) => g,
        Err(r) => return r,
    };
    match scim::delete_group(&st.db, g.id).await {
        Ok(_) => {
            caller
                .audit(
                    &st,
                    "scim.group.delete",
                    "group",
                    Some(g.id.to_string()),
                    Some(json!({ "displayName": g.display_name })),
                )
                .await;
            StatusCode::NO_CONTENT.into_response()
        }
        Err(e) => db_fail(e),
    }
}

// ---------------------------------------------------------------- discovery ---

async fn config(State(st): State<AppState>) -> Response {
    scim(
        StatusCode::OK,
        &json!({
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
            "documentationUri": format!("{}/api/v1/docs", st.probe_api.base_url),
            "patch": { "supported": true },
            "bulk": { "supported": false, "maxOperations": 0, "maxPayloadSize": 0 },
            "filter": { "supported": true, "maxResults": MAX_PAGE },
            "changePassword": { "supported": false },
            "sort": { "supported": false },
            "etag": { "supported": false },
            "authenticationSchemes": [{
                "type": "oauthbearertoken",
                "name": "API token",
                "description": "An admin API token from Dashboard → API: Authorization: Bearer yasp_api_…",
                "primary": true,
            }],
            "meta": { "resourceType": "ServiceProviderConfig", "location": format!("{}/scim/v2/ServiceProviderConfig", st.probe_api.base_url) },
        }),
    )
}

async fn resource_types(State(st): State<AppState>) -> Response {
    let base = &st.probe_api.base_url;
    let rt = |name: &str, endpoint: &str, schema: &str| {
        json!({
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"],
            "id": name, "name": name, "endpoint": endpoint, "schema": schema,
            "meta": { "resourceType": "ResourceType", "location": format!("{base}/scim/v2/ResourceTypes/{name}") },
        })
    };
    list(
        2,
        1,
        vec![rt("User", "/Users", USER), rt("Group", "/Groups", GROUP)],
    )
}

async fn schemas() -> Response {
    let attr = |name: &str, kind: &str, required: bool| json!({ "name": name, "type": kind, "multiValued": false, "required": required, "mutability": "readWrite", "returned": "default", "uniqueness": if name == "userName" { "server" } else { "none" } });
    list(
        2,
        1,
        vec![
            json!({ "id": USER, "name": "User", "attributes": [attr("userName", "string", true), attr("displayName", "string", false), attr("active", "boolean", false), attr("externalId", "string", false)] }),
            json!({ "id": GROUP, "name": "Group", "attributes": [attr("displayName", "string", true), attr("externalId", "string", false), json!({ "name": "members", "type": "complex", "multiValued": true, "required": false, "mutability": "readWrite", "returned": "default" })] }),
        ],
    )
}

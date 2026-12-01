//! Monitors: list, create, edit, assign probes, delete.

use askama::Template;
use axum::Router;
use axum::extract::{Path, Query, State};
use axum::response::Response;
use axum::routing::{get, post};
use yasp_db::repo::monitors::{self, Monitor, MonitorDef};
use yasp_db::repo::{probes, results, state};
use yasp_model::{
    CheckSpec, HttpCheck, HttpHeader, HttpMethod, MonitorId, MonitorKind, MonitorState, ProbeId,
    Quorum, Role, TcpCheck,
};

use super::{FormData, Nav, Notice, ago, done, render, render_invalid, user_error, when};
use crate::AppState;
use crate::auth::{CurrentUser, internal_error};
use crate::filters;

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/monitors", get(list).post(create))
        .route("/monitors/new", get(new_form))
        .route("/monitors/{id}", get(detail).post(update))
        .route("/monitors/{id}/edit", get(edit_form))
        .route("/monitors/{id}/probes", post(assign))
        .route("/monitors/{id}/channels", post(set_channels))
        .route("/monitors/{id}/delete", post(delete))
        .route("/monitors/{id}/heartbeat-token", post(rotate_token))
        .route("/monitors/{id}/alerts/clear", post(clear_alerts))
        .route("/monitors/test", post(super::probe_test::from_form))
        .route("/monitors/{id}/test", post(super::probe_test::saved))
}

/// Form field values (strings), shared by "new" and "edit".
#[derive(Clone, Debug, Default)]
pub(crate) struct Fields {
    kind: String,
    slug: String,
    name: String,
    url: String,
    method: String,
    expect_status: String,
    body_contains: String,
    headers: String,
    secret_header_name: String,
    has_secret_header: bool,
    host: String,
    port: String,
    interval_s: String,
    timeout_ms: String,
    retries: String,
    degraded_ms: String,
    down_after: String,
    up_after: String,
    quorum: String,
    grace_s: String,
    enabled: bool,
    /// DNS: name, record type, expected values (one per line), custom resolver.
    dns_name: String,
    record_type: String,
    expect: String,
    resolver: String,
    /// TLS: server name; TLS and HTTPS: warning window in days.
    sni: String,
    warn_days: String,
    /// ICMP: echo requests per check.
    ping_count: String,
    /// Third-party status page: the component to watch (empty: the whole service).
    sp_component: String,
    /// Third-party status page: region or location (AWS, Google Cloud, Azure).
    sp_region: String,
    /// Third-party status page format: empty to detect from the address.
    sp_provider: String,
    /// Domain expiry: the domain.
    domain: String,
    /// Probes picked to run it (new monitors) or to test from.
    probes: Vec<String>,
    /// Process: name or command-line text, how to match, how many.
    proc_name: String,
    match_cmdline: bool,
    min_count: String,
    max_count: String,
    /// SMTP: TLS mode.
    smtp_tls: String,
    /// Database: engine.
    db_engine: String,
}

impl Fields {
    fn blank(kind: MonitorKind) -> Self {
        let d = if kind == MonitorKind::Heartbeat {
            MonitorDef::heartbeat("x", "x", 3_600)
        } else if kind == MonitorKind::Alerts {
            MonitorDef::alerts("x", "x")
        } else {
            MonitorDef::new("x", "x", CheckSpec::Http(HttpCheck::get("https://")))
        };
        let mut f = Self::from_def(&d);
        f.kind = kind.to_string();
        f.slug.clear();
        f.name.clear();
        f.url = "https://".into();
        if kind == MonitorKind::Statuspage {
            f.interval_s = "300".into();
        }
        if kind == MonitorKind::Domain {
            f.interval_s = "21600".into();
            f.warn_days = "30".into();
        }
        if kind == MonitorKind::Tls {
            f.port = "443".into();
        }
        if kind == MonitorKind::Smtp {
            f.port = "587".into();
            f.smtp_tls = "starttls".into();
        }
        if kind == MonitorKind::Database {
            f.db_engine = "postgres".into();
        }
        if kind == MonitorKind::Process {
            f.min_count = "1".into();
        }
        f
    }

    fn from_def(d: &MonitorDef) -> Self {
        let mut f = Self {
            kind: d.kind.to_string(),
            slug: d.slug.clone(),
            name: d.name.clone(),
            method: "GET".into(),
            expect_status: "200-399".into(),
            interval_s: d.schedule.interval_s.to_string(),
            timeout_ms: d.schedule.timeout_ms.to_string(),
            retries: d.schedule.retries.to_string(),
            degraded_ms: d
                .schedule
                .degraded_ms
                .map(|v| v.to_string())
                .unwrap_or_default(),
            down_after: d.thresholds.down_after.to_string(),
            up_after: d.thresholds.up_after.to_string(),
            quorum: d.quorum.to_string(),
            grace_s: d
                .heartbeat_grace_s
                .map(|v| v.to_string())
                .unwrap_or_default(),
            enabled: d.enabled,
            record_type: "A".into(),
            warn_days: "14".into(),
            ping_count: "3".into(),
            ..Self::default()
        };
        match &d.spec {
            Some(CheckSpec::Http(h)) => {
                f.url.clone_from(&h.url);
                f.method = h.method.to_string();
                f.expect_status = h.expect_status.to_string();
                f.body_contains = h.body_contains.clone().unwrap_or_default();
                f.headers = h
                    .headers
                    .iter()
                    .filter(|x| !x.sensitive)
                    .map(|x| format!("{}: {}", x.name, x.value))
                    .collect::<Vec<_>>()
                    .join("\n");
                if let Some(s) = h.headers.iter().find(|x| x.sensitive) {
                    f.secret_header_name.clone_from(&s.name);
                    f.has_secret_header = true;
                }
                f.warn_days = h.cert_warn_days.to_string();
                f.resolver = h.resolver.clone().unwrap_or_default();
            }
            Some(CheckSpec::Tls(t)) => {
                f.resolver = t.resolver.clone().unwrap_or_default();
                f.host.clone_from(&t.host);
                f.port = t.port.to_string();
                f.sni = t.sni.clone().unwrap_or_default();
                f.warn_days = t.warn_days.to_string();
            }
            Some(CheckSpec::Dns(c)) => {
                f.dns_name.clone_from(&c.name);
                f.record_type = c.record_type.to_string();
                f.expect = c.expect.join("\n");
                f.resolver = c.resolver.clone().unwrap_or_default();
            }
            Some(CheckSpec::Icmp(c)) => {
                f.host.clone_from(&c.host);
                f.ping_count = c.count.to_string();
                f.resolver = c.resolver.clone().unwrap_or_default();
            }
            Some(CheckSpec::Tcp(t)) => {
                f.host.clone_from(&t.host);
                f.port = t.port.to_string();
                f.resolver = t.resolver.clone().unwrap_or_default();
            }
            Some(CheckSpec::Statuspage(c)) => {
                f.url.clone_from(&c.url);
                f.sp_component = c.component.clone().unwrap_or_default();
                f.sp_region = c.region.clone().unwrap_or_default();
                // a format the address implies stays implicit, so changing the address
                // re-detects it
                if yasp_model::StatusProvider::for_url(&c.url).unwrap_or_default() != c.provider {
                    f.sp_provider = c.provider.to_string();
                }
            }
            Some(CheckSpec::Domain(c)) => {
                f.domain.clone_from(&c.domain);
                f.warn_days = c.warn_days.to_string();
            }
            Some(CheckSpec::Process(c)) => {
                f.proc_name.clone_from(&c.name);
                f.match_cmdline = c.match_cmdline;
                f.min_count = c.min_count.to_string();
                f.max_count = c.max_count.map(|m| m.to_string()).unwrap_or_default();
            }
            Some(CheckSpec::Smtp(c)) => {
                f.host.clone_from(&c.host);
                f.port = c.port.to_string();
                f.smtp_tls = c.tls.to_string();
                f.warn_days = c.warn_days.to_string();
                f.resolver = c.resolver.clone().unwrap_or_default();
            }
            Some(CheckSpec::Database(c)) => {
                f.host.clone_from(&c.host);
                f.port = c.port.map(|p| p.to_string()).unwrap_or_default();
                f.db_engine = c.engine.to_string();
                f.resolver = c.resolver.clone().unwrap_or_default();
            }
            _ => {}
        }
        f
    }

    fn from_form(form: &FormData) -> Self {
        let g = |k: &str| form.get(k).unwrap_or_default().trim().to_owned();
        Self {
            kind: g("kind"),
            slug: g("slug"),
            name: g("name"),
            url: g("url"),
            method: g("method"),
            expect_status: g("expect_status"),
            body_contains: g("body_contains"),
            headers: form.get("headers").unwrap_or_default().to_owned(),
            secret_header_name: g("secret_header_name"),
            has_secret_header: false,
            host: g("host"),
            port: g("port"),
            sp_component: g("sp_component"),
            sp_region: g("sp_region"),
            sp_provider: g("sp_provider"),
            domain: g("domain"),
            probes: form.all("probe").into_iter().map(str::to_owned).collect(),
            proc_name: g("proc_name"),
            match_cmdline: form.checked("match_cmdline"),
            min_count: g("min_count"),
            max_count: g("max_count"),
            smtp_tls: g("smtp_tls"),
            db_engine: g("db_engine"),
            interval_s: g("interval_s"),
            timeout_ms: g("timeout_ms"),
            retries: g("retries"),
            degraded_ms: g("degraded_ms"),
            down_after: g("down_after"),
            up_after: g("up_after"),
            quorum: g("quorum"),
            grace_s: g("grace_s"),
            enabled: form.checked("enabled"),
            dns_name: g("dns_name"),
            record_type: g("record_type"),
            expect: form.get("expect").unwrap_or_default().to_owned(),
            resolver: g("resolver"),
            sni: g("sni"),
            warn_days: g("warn_days"),
            ping_count: g("ping_count"),
        }
    }
}

fn num<T: std::str::FromStr>(v: &str, field: &str) -> Result<T, String> {
    v.trim()
        .parse()
        .map_err(|_| format!("{field}: {v:?} is not a valid number"))
}

/// Builds a definition from the form. A blank secret header value keeps the stored one.
pub(super) fn def_from(form: &FormData) -> Result<MonitorDef, String> {
    let mut f = Fields::from_form(form);
    if f.slug.is_empty() {
        f.slug = yasp_db::repo::slugify(&f.name);
    }
    let kind: MonitorKind = f
        .kind
        .parse()
        .map_err(|_| "pick a monitor type".to_owned())?;
    let mut def = match kind {
        MonitorKind::Heartbeat => {
            MonitorDef::heartbeat(&f.slug, &f.name, num(&f.interval_s, "period")?)
        }
        MonitorKind::Alerts => MonitorDef::alerts(&f.slug, &f.name),
        MonitorKind::Http => {
            let mut h = HttpCheck::get(&f.url);
            h.method = f.method.parse::<HttpMethod>().unwrap_or_default();
            if !f.expect_status.is_empty() {
                h.expect_status = f
                    .expect_status
                    .parse()
                    .map_err(|e: yasp_model::SpecError| e.to_string())?;
            }
            h.body_contains = Some(f.body_contains.clone()).filter(|b| !b.is_empty());
            for line in f.headers.lines().map(str::trim).filter(|l| !l.is_empty()) {
                let (n, v) = line
                    .split_once(':')
                    .ok_or_else(|| format!("header line {line:?} needs \"Name: value\""))?;
                h.headers.push(HttpHeader {
                    name: n.trim().into(),
                    value: v.trim().into(),
                    sensitive: false,
                });
            }
            if !f.secret_header_name.is_empty() {
                h.headers.push(HttpHeader {
                    name: f.secret_header_name.clone(),
                    value: form
                        .get("secret_header_value")
                        .unwrap_or_default()
                        .trim()
                        .to_owned(),
                    sensitive: true,
                });
            }
            if !f.warn_days.is_empty() {
                h.cert_warn_days = num(&f.warn_days, "certificate warning")?;
            }
            h.resolver = Some(f.resolver.clone()).filter(|s| !s.is_empty());
            MonitorDef::new(&f.slug, &f.name, CheckSpec::Http(h))
        }
        MonitorKind::Statuspage => {
            let url = f.url.trim_end_matches('/').to_owned();
            let provider = if f.sp_provider.is_empty() {
                yasp_model::StatusProvider::for_url(&url).unwrap_or_default()
            } else {
                f.sp_provider
                    .parse()
                    .map_err(|_| "pick a page format".to_owned())?
            };
            MonitorDef::new(
                &f.slug,
                &f.name,
                CheckSpec::Statuspage(yasp_model::StatuspageCheck {
                    url,
                    component: Some(f.sp_component.clone()).filter(|c| !c.is_empty()),
                    region: Some(f.sp_region.clone())
                        .filter(|c| !c.is_empty() && provider.has_regions()),
                    provider,
                }),
            )
        }
        MonitorKind::Domain => {
            let domain = f
                .domain
                .trim()
                .trim_start_matches("https://")
                .trim_start_matches("http://")
                .split(['/', '?', '#'])
                .next()
                .unwrap_or_default()
                .to_lowercase();
            MonitorDef::new(
                &f.slug,
                &f.name,
                CheckSpec::Domain(yasp_model::DomainCheck {
                    domain,
                    warn_days: if f.warn_days.is_empty() {
                        30
                    } else {
                        num(&f.warn_days, "warning")?
                    },
                }),
            )
        }
        MonitorKind::Tls => MonitorDef::new(
            &f.slug,
            &f.name,
            CheckSpec::Tls(yasp_model::TlsCheck {
                host: f.host.clone(),
                port: if f.port.is_empty() {
                    443
                } else {
                    num(&f.port, "port")?
                },
                sni: Some(f.sni.clone()).filter(|s| !s.is_empty()),
                warn_days: if f.warn_days.is_empty() {
                    14
                } else {
                    num(&f.warn_days, "warning")?
                },
                ca_pem: None,
                ip_version: Default::default(),
                resolver: Some(f.resolver.clone()).filter(|s| !s.is_empty()),
            }),
        ),
        MonitorKind::Dns => MonitorDef::new(
            &f.slug,
            &f.name,
            CheckSpec::Dns(yasp_model::DnsCheck {
                name: f.dns_name.clone(),
                record_type: f
                    .record_type
                    .parse()
                    .map_err(|_| "pick a record type".to_owned())?,
                resolver: Some(f.resolver.clone()).filter(|s| !s.is_empty()),
                expect: f
                    .expect
                    .lines()
                    .flat_map(|l| l.split(','))
                    .map(str::trim)
                    .filter(|v| !v.is_empty())
                    .map(str::to_owned)
                    .collect(),
            }),
        ),
        MonitorKind::Icmp => MonitorDef::new(
            &f.slug,
            &f.name,
            CheckSpec::Icmp(yasp_model::IcmpCheck {
                host: f.host.clone(),
                count: if f.ping_count.is_empty() {
                    3
                } else {
                    num(&f.ping_count, "pings per check")?
                },
                ip_version: Default::default(),
                resolver: Some(f.resolver.clone()).filter(|s| !s.is_empty()),
            }),
        ),
        MonitorKind::Process => MonitorDef::new(
            &f.slug,
            &f.name,
            CheckSpec::Process(yasp_model::ProcessCheck {
                name: f.proc_name.clone(),
                match_cmdline: f.match_cmdline,
                min_count: if f.min_count.is_empty() {
                    1
                } else {
                    num(&f.min_count, "at least")?
                },
                max_count: Some(f.max_count.clone())
                    .filter(|m| !m.is_empty())
                    .map(|m| num(&m, "at most"))
                    .transpose()?,
            }),
        ),
        MonitorKind::Smtp => MonitorDef::new(
            &f.slug,
            &f.name,
            CheckSpec::Smtp(yasp_model::SmtpCheck {
                host: f.host.clone(),
                port: if f.port.is_empty() {
                    587
                } else {
                    num(&f.port, "port")?
                },
                tls: f.smtp_tls.parse().unwrap_or_default(),
                warn_days: if f.warn_days.is_empty() {
                    14
                } else {
                    num(&f.warn_days, "warning")?
                },
                ip_version: Default::default(),
                resolver: Some(f.resolver.clone()).filter(|s| !s.is_empty()),
            }),
        ),
        MonitorKind::Database => MonitorDef::new(
            &f.slug,
            &f.name,
            CheckSpec::Database(yasp_model::DatabaseCheck {
                engine: f
                    .db_engine
                    .parse()
                    .map_err(|()| "pick a database".to_owned())?,
                host: f.host.clone(),
                port: Some(f.port.clone())
                    .filter(|p| !p.is_empty())
                    .map(|p| num(&p, "port"))
                    .transpose()?,
                ip_version: Default::default(),
                resolver: Some(f.resolver.clone()).filter(|s| !s.is_empty()),
            }),
        ),
        MonitorKind::Tcp => MonitorDef::new(
            &f.slug,
            &f.name,
            CheckSpec::Tcp(TcpCheck {
                host: f.host.clone(),
                port: num(&f.port, "port")?,
                ip_version: Default::default(),
                resolver: Some(f.resolver.clone()).filter(|s| !s.is_empty()),
            }),
        ),
    };
    if kind == MonitorKind::Alerts {
        // nothing to schedule or damp: the tool already decided it is an alert
        def.enabled = f.enabled;
        return Ok(def);
    }
    def.schedule.interval_s = num(&f.interval_s, "interval")?;
    if kind != MonitorKind::Heartbeat {
        def.schedule.timeout_ms = num(&f.timeout_ms, "timeout")?;
        def.schedule.retries = num(&f.retries, "retries")?;
        def.schedule.degraded_ms = Some(f.degraded_ms.clone())
            .filter(|v| !v.is_empty())
            .map(|v| num(&v, "degraded threshold"))
            .transpose()?;
        def.quorum = f
            .quorum
            .parse::<Quorum>()
            .map_err(|_| format!("quorum: {:?} is not majority, any, all or n:K", f.quorum))?;
    } else {
        def.heartbeat_grace_s = Some(f.grace_s.clone())
            .filter(|v| !v.is_empty())
            .map(|v| num(&v, "grace"))
            .transpose()?;
    }
    def.thresholds.down_after = num(&f.down_after, "down after")?;
    def.thresholds.up_after = num(&f.up_after, "up after")?;
    def.enabled = f.enabled;
    Ok(def)
}

#[derive(Template)]
#[template(path = "admin/monitor_form.html")]
struct FormTpl {
    nav: Nav,
    title: String,
    action: String,
    f: Fields,
    error: Option<String>,
    editing: bool,
    intervals: Vec<(String, String)>,
    heartbeat_periods: Vec<(String, String)>,
    components: Vec<(String, String)>,
    show_advanced: bool,
    /// Probes that can run checks: (id, name, picked, where it is).
    probe_choices: Vec<(String, String, bool, String)>,
    /// The monitor being edited (empty for a new one).
    monitor_id: String,
}

/// Active probes to pick from: the ones in `picked`, or the built-in one when none are.
async fn probe_choices(st: &AppState, picked: &[String]) -> Vec<(String, String, bool, String)> {
    let all = probes::list(&st.db).await.unwrap_or_default();
    all.into_iter()
        .filter(|p| p.status == yasp_model::ProbeStatus::Active)
        .map(|p| {
            let id = p.id.to_string();
            let on = if picked.is_empty() {
                p.is_local
            } else {
                picked.contains(&id)
            };
            let place = if p.is_local {
                String::new()
            } else {
                p.location.clone().unwrap_or_default()
            };
            (id, p.name, on, place)
        })
        .collect()
}

const INTERVALS: &[(u32, &str)] = &[
    (10, "10 seconds"),
    (30, "30 seconds"),
    (60, "1 minute"),
    (120, "2 minutes"),
    (300, "5 minutes"),
    (600, "10 minutes"),
    (900, "15 minutes"),
    (1800, "30 minutes"),
    (3600, "1 hour"),
];
/// Domain registrations change slowly; registries rate-limit lookups.
const DOMAIN_INTERVALS: &[(u32, &str)] = &[
    (3600, "1 hour"),
    (21600, "6 hours"),
    (43200, "12 hours"),
    (86400, "1 day"),
];
const PERIODS: &[(u32, &str)] = &[
    (60, "1 minute"),
    (300, "5 minutes"),
    (900, "15 minutes"),
    (1800, "30 minutes"),
    (3600, "1 hour"),
    (21600, "6 hours"),
    (43200, "12 hours"),
    (86400, "1 day"),
    (604800, "1 week"),
];

/// Select options, keeping a custom current value selectable.
fn options(list: &[(u32, &str)], current: &str) -> Vec<(String, String)> {
    let mut v: Vec<(String, String)> = list
        .iter()
        .map(|(n, l)| (n.to_string(), (*l).to_owned()))
        .collect();
    if !current.is_empty() && !v.iter().any(|(n, _)| n == current) {
        v.push((current.to_owned(), format!("{current} seconds")));
    }
    v
}

async fn component_choices(st: &AppState) -> Vec<(String, String)> {
    yasp_db::repo::components::list(&st.db)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|c| (c.id.to_string(), c.def.name))
        .collect()
}

async fn form_tpl(st: &AppState, user: &CurrentUser, f: Fields, error: Option<String>) -> FormTpl {
    FormTpl {
        nav: Nav::new(user, "monitors", None),
        title: "Add monitor".into(),
        action: "/admin/monitors".into(),
        intervals: options(
            if f.kind == "domain" {
                DOMAIN_INTERVALS
            } else {
                INTERVALS
            },
            &f.interval_s,
        ),
        heartbeat_periods: options(PERIODS, &f.interval_s),
        components: component_choices(st).await,
        show_advanced: false,
        probe_choices: probe_choices(st, &f.probes).await,
        monitor_id: String::new(),
        f,
        error,
        editing: false,
    }
}

#[derive(serde::Deserialize)]
struct KindQuery {
    kind: Option<String>,
}

async fn new_form(
    State(st): State<AppState>,
    user: CurrentUser,
    Query(q): Query<KindQuery>,
) -> Response {
    if let Err(r) = user.require(Role::Editor) {
        return r;
    }
    let kind = q
        .kind
        .and_then(|k| k.parse().ok())
        .unwrap_or(MonitorKind::Http);
    render(&form_tpl(&st, &user, Fields::blank(kind), None).await)
}

async fn create(State(st): State<AppState>, user: CurrentUser, form: FormData) -> Response {
    if let Err(r) = user.require(Role::Editor) {
        return r;
    }
    let mut def = match def_from(&form) {
        Ok(d) => d,
        Err(e) => {
            return render_invalid(&form_tpl(&st, &user, Fields::from_form(&form), Some(e)).await);
        }
    };
    let auto_slug = form.text("slug").is_none();
    let base = def.slug.clone();
    let now = yasp_db::now_ms();
    let mut attempt = 1;
    let created = loop {
        match monitors::create(&st.db, &st.keyring, def.clone(), now).await {
            Err(yasp_db::Error::Conflict(_)) if auto_slug && attempt < 20 => {
                attempt += 1;
                def.slug = format!("{base}-{attempt}");
            }
            other => break other,
        }
    };
    let m = match created {
        Ok(m) => m,
        Err(e) => {
            return match user_error(e) {
                Ok(msg) => {
                    render_invalid(&form_tpl(&st, &user, Fields::from_form(&form), Some(msg)).await)
                }
                Err(r) => r,
            };
        }
    };
    // the probes picked in the form, else the built-in one
    if !m.def.kind.is_push() {
        let mut chosen: Vec<yasp_model::ProbeId> = form
            .all("probe")
            .into_iter()
            .filter_map(|p| p.parse().ok())
            .collect();
        if chosen.is_empty()
            && let Ok(Some(local)) = probes::get_by_slug(&st.db, "local").await
        {
            chosen.push(local.id);
        }
        if let Err(e) = monitors::set_probes(&st.db, m.id, &chosen).await {
            tracing::warn!(error = %e, "assigning probes failed");
        }
    }
    if let Err(e) = show_on_page(&st, &m, form.get("show_on").unwrap_or("new"), now).await {
        tracing::warn!(error = %e, "adding the monitor to the status page failed");
    }
    done(&format!("/admin/monitors/{}", m.id), "Monitoring started")
}

/// Puts a new monitor on the status page: as a new component named after it, as part of an
/// existing component, or not at all.
async fn show_on_page(st: &AppState, m: &Monitor, choice: &str, now: i64) -> yasp_db::Result<()> {
    use yasp_db::repo::components::{self, ComponentDef};
    let target = match choice {
        "none" => return Ok(()),
        "new" => {
            let base = yasp_db::repo::slugify(&m.def.name);
            let mut slug = base.clone();
            let mut n = 1;
            loop {
                match components::create(&st.db, ComponentDef::new(&slug, &m.def.name), now).await {
                    Ok(c) => break c.id,
                    Err(yasp_db::Error::Conflict(_)) if n < 20 => {
                        n += 1;
                        slug = format!("{base}-{n}");
                    }
                    Err(e) => return Err(e),
                }
            }
        }
        id => match id.parse() {
            Ok(id) => id,
            Err(_) => return Ok(()),
        },
    };
    let mut links = components::monitors_of(&st.db, target).await?;
    links.push((m.id, yasp_model::DownAs::MajorOutage));
    components::set_monitors(&st.db, target, &links).await
}

struct ResultLine {
    when: String,
    probe: String,
    outcome: String,
    duration_ms: u32,
    detail: String,
}

struct ProbeChoice {
    id: String,
    name: String,
    checked: bool,
    /// The probe can't run this kind of check (it didn't advertise the capability).
    unable: bool,
}

#[derive(Template)]
#[template(path = "admin/monitor.html")]
struct DetailTpl {
    nav: Nav,
    channels: Vec<ProbeChoice>,
    m: Monitor,
    state: MonitorState,
    since: String,
    heartbeat_url: Option<String>,
    /// Alert monitors: where tools send alerts, and what is firing.
    alerts_url: Option<String>,
    firing: Vec<(String, String, bool)>,
    probes: Vec<ProbeChoice>,
    results: Vec<ResultLine>,
    can_edit: bool,
    metrics: Metrics,
    /// Probes are assigned, but none of them can run this kind of check.
    no_capable_probe: bool,
    kind_icon: &'static str,
    kind_label: &'static str,
    /// Minutes before escalating (0: off), and the channels it escalates to.
    escalate_after: u32,
    escalate_to: Vec<ProbeChoice>,
    /// What it checks, in one line (URL, host:port, record).
    target: String,
    /// Probes that disagree with the monitor's state.
    agree: Option<String>,
}

/// One line saying what a check targets.
fn target_of(spec: Option<&yasp_model::CheckSpec>) -> String {
    use yasp_model::CheckSpec as C;
    match spec {
        Some(C::Http(h)) => format!("{} {}", h.method, h.url),
        Some(C::Tcp(t)) => format!("{}:{}", t.host, t.port),
        Some(C::Tls(t)) => format!("{}:{}", t.host, t.port),
        Some(C::Statuspage(c)) => {
            let only: Vec<&str> = [c.component.as_deref(), c.region.as_deref()]
                .into_iter()
                .flatten()
                .collect();
            if only.is_empty() {
                c.url.clone()
            } else {
                format!("{} ({})", c.url, only.join(", "))
            }
        }
        Some(C::Domain(d)) => d.domain.clone(),
        Some(C::Dns(d)) => format!("{} {}", d.name, d.record_type),
        Some(C::Icmp(i)) => i.host.clone(),
        Some(C::Process(p)) => {
            if p.match_cmdline {
                format!("command line contains {:?}", p.name)
            } else {
                format!("process {}", p.name)
            }
        }
        Some(C::Smtp(s)) => format!("smtp://{}:{}", s.host, s.port),
        Some(C::Database(d)) => format!(
            "{}://{}:{}",
            d.engine,
            d.host,
            d.port.unwrap_or_else(|| d.engine.default_port())
        ),
        None => String::new(),
    }
}

/// One chart column: a time bucket with its hover card.
struct Col {
    class: &'static str,
    title: String,
    checks: u32,
    p50: String,
    p95: String,
    uptime: String,
    down: u32,
}

struct ProbeStat {
    id: String,
    /// The chart is showing only this probe.
    selected: bool,
    /// Median response over the range, as a small line.
    spark: String,
    name: String,
    checks: u32,
    uptime: String,
    p50: String,
    p95: String,
    p99: String,
}

/// Charts and statistics for the selected range.
struct Metrics {
    range: &'static str,
    ranges: Vec<&'static str>,
    uptime: String,
    p50: String,
    p95: String,
    p99: String,
    checks: u32,
    failures: u32,
    svg: String,
    y_max: String,
    y_mid: String,
    cols: Vec<Col>,
    x_from: String,
    x_to: String,
    probes: Vec<ProbeStat>,
    /// The probe the chart shows (empty: all of them together).
    probe: String,
    /// Probes to pick from when two or more ran checks: (id, label).
    regions: Vec<(String, String)>,
    /// Certificate expiry from the newest result that has one: (class, headline, date).
    cert: Option<(&'static str, String, String)>,
}

fn outcome_class(o: Option<yasp_model::Outcome>) -> &'static str {
    match o {
        Some(yasp_model::Outcome::Up) => "o",
        Some(yasp_model::Outcome::Degraded) => "d",
        Some(yasp_model::Outcome::Down) => "m",
        Some(yasp_model::Outcome::Inconclusive) | None => "n",
    }
}

async fn metrics(
    st: &AppState,
    id: MonitorId,
    range: Option<&str>,
    probe: Option<ProbeId>,
    names: &std::collections::HashMap<ProbeId, String>,
    kind: MonitorKind,
    now: i64,
) -> yasp_db::Result<Metrics> {
    use crate::stats::{self, ms, percent};
    let r = stats::range(range);
    let from = now - r.span_ms;
    let every = results::samples(&st.db, id, from, now).await?;
    // one region's view, when picked and it has results in the range
    let probe = probe.filter(|p| every.iter().any(|x| x.probe_id == Some(*p)));
    let samples: Vec<_> = match probe {
        Some(p) => every
            .iter()
            .copied()
            .filter(|x| x.probe_id == Some(p))
            .collect(),
        None => every.clone(),
    };
    let all = stats::summarize(&samples);
    let cert = results::latest(&st.db, id, 5)
        .await?
        .into_iter()
        .find_map(|r| r.result.cert_expires_at)
        .map(|exp| {
            let days = (exp - now).div_euclid(86_400_000);
            let (what, soon) = if kind == MonitorKind::Domain {
                ("Domain registration", 30)
            } else {
                ("Certificate", 14)
            };
            let class = match days {
                ..0 => "bad",
                d if d < soon => "warn",
                _ => "",
            };
            let headline = match days {
                ..0 => format!("{what} expired"),
                0 => format!("{what} expires today"),
                1 => format!("{what} expires tomorrow"),
                d => format!("{what} valid for {d} more days"),
            };
            let date = jiff::Timestamp::from_millisecond(exp)
                .map(|t| t.strftime("expires %Y-%m-%d %H:%M UTC").to_string())
                .unwrap_or_default();
            (class, headline, date)
        });
    let buckets = stats::buckets(&samples, from, now, r.buckets);
    let peak = buckets
        .iter()
        .filter_map(|b| b.summary.p95)
        .max()
        .unwrap_or(0);
    let y_max = stats::nice_max(peak);
    let mut by_probe: std::collections::BTreeMap<(String, String), Vec<_>> = Default::default();
    for x in &every {
        let name = x.probe_id.map_or_else(
            || push_source(kind).to_owned(),
            |p| names.get(&p).cloned().unwrap_or_else(|| p.to_string()),
        );
        let key = x.probe_id.map(|p| p.to_string()).unwrap_or_default();
        by_probe.entry((name, key)).or_default().push(*x);
    }
    let regions: Vec<(String, String)> =
        if by_probe.keys().filter(|(_, k)| !k.is_empty()).count() >= 2 {
            by_probe
                .keys()
                .filter(|(_, k)| !k.is_empty())
                .map(|(n, k)| (k.clone(), n.clone()))
                .collect()
        } else {
            Vec::new()
        };
    let probes = by_probe
        .into_iter()
        .map(|((name, key), xs)| {
            let s = stats::summarize(&xs);
            let points: Vec<Option<i64>> = stats::buckets(&xs, from, now, 24)
                .iter()
                .map(|b| b.summary.p50.map(i64::from))
                .collect();
            ProbeStat {
                selected: probe.is_some_and(|p| p.to_string() == key),
                spark: stats::spark_svg(&points),
                id: key,
                name,
                checks: s.checks,
                uptime: percent(s.uptime()),
                p50: ms(s.p50),
                p95: ms(s.p95),
                p99: ms(s.p99),
            }
        })
        .collect();
    let cols = buckets
        .iter()
        .map(|b| Col {
            class: outcome_class(b.worst()),
            title: format!(
                "{} – {} UTC",
                stats::label(b.start, r.span_ms),
                stats::label(b.end, r.span_ms.min(86_400_000))
            ),
            checks: b.summary.checks,
            p50: ms(b.summary.p50),
            p95: ms(b.summary.p95),
            uptime: percent(b.summary.uptime()),
            down: b.summary.down,
        })
        .collect();
    Ok(Metrics {
        range: r.key,
        ranges: stats::RANGES.iter().map(|r| r.key).collect(),
        uptime: percent(all.uptime()),
        p50: ms(all.p50),
        p95: ms(all.p95),
        p99: ms(all.p99),
        checks: all.checks,
        failures: all.down,
        svg: stats::chart_svg(&buckets, y_max),
        y_max: ms(Some(y_max)),
        y_mid: ms(Some(y_max / 2)),
        cols,
        x_from: stats::label(from, r.span_ms),
        x_to: "now".into(),
        probes,
        probe: probe.map(|p| p.to_string()).unwrap_or_default(),
        regions,
        cert,
    })
}

async fn load_detail(
    st: &AppState,
    user: &CurrentUser,
    id: MonitorId,
    notice: Option<String>,
    range: Option<&str>,
    probe: Option<&str>,
) -> Result<Option<DetailTpl>, yasp_db::Error> {
    let Some(m) = monitors::get(&st.db, id).await? else {
        return Ok(None);
    };
    let now = yasp_db::now_ms();
    let (s, since) = state::load_monitor_state(&st.db, id)
        .await?
        .unwrap_or((MonitorState::Unknown, m.created_at));
    let assigned = monitors::probes_of(&st.db, id).await?;
    let all_probes = probes::list(&st.db).await?;
    let regions = super::regions::regions(&all_probes, now);
    let names: std::collections::HashMap<ProbeId, String> = regions
        .iter()
        .map(|(id, r)| (*id, r.label.clone()))
        .collect();
    let tracks: Vec<(ProbeId, MonitorState)> = state::load_tracks(&st.db, id)
        .await?
        .into_iter()
        .map(|(p, t)| (p, t.state))
        .collect();
    let agree = super::regions::disagreement(s, &tracks, &regions);
    let editor = user.role >= Role::Editor;
    let results = results::latest(&st.db, id, 25)
        .await?
        .into_iter()
        .map(|r| ResultLine {
            when: when(r.result.started_at),
            probe: r
                .result
                .probe_id
                .and_then(|p| names.get(&p).cloned())
                .unwrap_or_else(|| push_source(m.def.kind).into()),
            outcome: r.result.outcome.to_string(),
            duration_ms: r.result.duration_ms,
            detail: match (editor, r.result.error_kind) {
                (_, None) => r
                    .result
                    .http_status
                    .map(|s| format!("HTTP {s}"))
                    .unwrap_or_default(),
                (true, Some(k)) => format!("{k}: {}", r.result.message.unwrap_or_default()),
                (false, Some(k)) => k.to_string(),
            },
        })
        .collect();
    // demo visitors see where pushes go, not a token that would let them change the page
    let push_token = if !editor || !m.def.kind.is_push() {
        String::new()
    } else if user.demo {
        "token-hidden-in-the-demo".to_owned()
    } else {
        monitors::heartbeat_token(&st.db, &st.keyring, id).await?
    };
    let alerts_url = if m.def.kind == MonitorKind::Alerts && editor {
        Some(format!(
            "{}/hooks/alerts/{push_token}",
            st.probe_api.base_url,
        ))
    } else {
        None
    };
    let firing = if m.def.kind == MonitorKind::Alerts {
        yasp_db::repo::firing::list(&st.db, id)
            .await?
            .into_iter()
            .map(|f| (f.title, ago(Some(f.started_at), now), f.degraded))
            .collect()
    } else {
        Vec::new()
    };
    let heartbeat_url = if m.def.kind == MonitorKind::Heartbeat && editor {
        Some(format!("{}/hb/{push_token}", st.probe_api.base_url,))
    } else {
        None
    };
    let linked = yasp_db::repo::channels::of_monitor(&st.db, id).await?;
    let channels = yasp_db::repo::channels::list(&st.db)
        .await?
        .into_iter()
        .map(|c| ProbeChoice {
            checked: linked.contains(&c.id),
            id: c.id.to_string(),
            name: c.name,
            unable: false,
        })
        .collect();
    let metrics = metrics(
        st,
        id,
        range,
        probe.and_then(|p| p.parse().ok()),
        &names,
        m.def.kind,
        now,
    )
    .await?;
    let can = |caps: &[yasp_proto::Capability]| {
        m.def
            .spec
            .as_ref()
            .is_none_or(|s| yasp_proto::Capability::can_run(caps, s))
    };
    let no_capable_probe = {
        let assigned: Vec<_> = all_probes
            .iter()
            .filter(|p| assigned.contains(&p.id))
            .collect();
        !assigned.is_empty() && assigned.iter().all(|p| !can(&p.capabilities))
    };
    let esc = yasp_db::repo::alerts::escalation(&st.db, id).await?;
    let escalate_to = yasp_db::repo::channels::list(&st.db)
        .await?
        .into_iter()
        .map(|c| ProbeChoice {
            checked: esc.as_ref().is_some_and(|e| e.channels.contains(&c.id)),
            id: c.id.to_string(),
            name: c.name,
            unable: false,
        })
        .collect();
    Ok(Some(DetailTpl {
        agree,
        escalate_after: esc.as_ref().map_or(0, |e| e.after_s / 60),
        escalate_to,
        kind_icon: super::kind_icon(m.def.kind),
        kind_label: super::kind_label(m.def.kind),
        target: target_of(m.def.spec.as_ref()),
        no_capable_probe,
        metrics,
        nav: Nav::new(user, "monitors", notice),
        channels,
        state: s,
        since: super::lasting(since, now),
        heartbeat_url,
        alerts_url,
        firing,
        probes: all_probes
            .into_iter()
            .filter(|p| p.status != yasp_model::ProbeStatus::Revoked)
            .map(|p| ProbeChoice {
                checked: assigned.contains(&p.id),
                unable: !can(&p.capabilities),
                id: p.id.to_string(),
                name: p.name,
            })
            .collect(),
        results,
        can_edit: editor,
        m,
    }))
}

fn parse_id(id: &str) -> Option<MonitorId> {
    id.parse().ok()
}

async fn detail(
    State(st): State<AppState>,
    user: CurrentUser,
    Path(id): Path<String>,
    Query(n): Query<Notice>,
) -> Response {
    let Some(id) = parse_id(&id) else {
        return crate::public_not_found();
    };
    match load_detail(&st, &user, id, n.ok, n.range.as_deref(), n.probe.as_deref()).await {
        Ok(Some(t)) => render(&t),
        Ok(None) => crate::public_not_found(),
        Err(e) => internal_error(e),
    }
}

async fn update(
    State(st): State<AppState>,
    user: CurrentUser,
    Path(id): Path<String>,
    form: FormData,
) -> Response {
    if let Err(r) = user.require(Role::Editor) {
        return r;
    }
    let Some(id) = parse_id(&id) else {
        return crate::public_not_found();
    };
    let result = match def_from(&form) {
        Ok(def) => monitors::update(&st.db, &st.keyring, id, def, yasp_db::now_ms())
            .await
            .map_err(user_error),
        Err(msg) => Err(Ok(msg)),
    };
    match result {
        Ok(_) => done(&format!("/admin/monitors/{id}"), "Monitor saved"),
        Err(Err(r)) => r,
        Err(Ok(msg)) => match monitors::get(&st.db, id).await {
            Ok(Some(m)) => {
                render_invalid(&edit_tpl(&st, &user, &m, Fields::from_form(&form), Some(msg)).await)
            }
            Ok(None) => crate::public_not_found(),
            Err(e) => internal_error(e),
        },
    }
}

async fn edit_tpl(
    st: &AppState,
    user: &CurrentUser,
    m: &Monitor,
    f: Fields,
    error: Option<String>,
) -> FormTpl {
    let mut t = form_tpl(st, user, f, error).await;
    t.title = format!("Edit {}", m.def.name);
    t.action = format!("/admin/monitors/{}", m.id);
    t.editing = true;
    t.monitor_id = m.id.to_string();
    t.show_advanced = t.error.is_some();
    if t.f.probes.is_empty() {
        let assigned: Vec<String> = monitors::probes_of(&st.db, m.id)
            .await
            .unwrap_or_default()
            .iter()
            .map(ToString::to_string)
            .collect();
        t.probe_choices = probe_choices(st, &assigned).await;
    }
    t
}

/// The settings form on its own page (the monitor page opens it in a modal).
async fn edit_form(
    State(st): State<AppState>,
    user: CurrentUser,
    Path(id): Path<String>,
) -> Response {
    if let Err(r) = user.require(Role::Editor) {
        return r;
    }
    let Some(id) = parse_id(&id) else {
        return crate::public_not_found();
    };
    match monitors::get(&st.db, id).await {
        Ok(Some(m)) => {
            let f = Fields::from_def(&m.def);
            render(&edit_tpl(&st, &user, &m, f, None).await)
        }
        Ok(None) => crate::public_not_found(),
        Err(e) => internal_error(e),
    }
}

async fn assign(
    State(st): State<AppState>,
    user: CurrentUser,
    Path(id): Path<String>,
    form: FormData,
) -> Response {
    if let Err(r) = user.require(Role::Editor) {
        return r;
    }
    let Some(id) = parse_id(&id) else {
        return crate::public_not_found();
    };
    let chosen: Vec<ProbeId> = form
        .all("probe")
        .into_iter()
        .filter_map(|p| p.parse().ok())
        .collect();
    match monitors::set_probes(&st.db, id, &chosen).await {
        Ok(()) => done(&format!("/admin/monitors/{id}"), "Probes updated"),
        Err(e) => match user_error(e) {
            Ok(msg) => done(&format!("/admin/monitors/{id}"), &msg),
            Err(r) => r,
        },
    }
}

async fn set_channels(
    State(st): State<AppState>,
    user: CurrentUser,
    Path(id): Path<String>,
    form: FormData,
) -> Response {
    if let Err(r) = user.require(Role::Editor) {
        return r;
    }
    let Some(id) = parse_id(&id) else {
        return crate::public_not_found();
    };
    let chosen: Vec<uuid::Uuid> = form
        .all("channel")
        .into_iter()
        .filter_map(|c| c.parse().ok())
        .collect();
    let degraded = form.get("alert_degraded").is_some();
    let saved = async {
        yasp_db::repo::channels::set_for_monitor(&st.db, id, &chosen).await?;
        monitors::set_alert_degraded(&st.db, id, degraded).await
    };
    match saved.await {
        Ok(()) => done(&format!("/admin/monitors/{id}"), "Alerts updated"),
        Err(e) => match user_error(e) {
            Ok(msg) => done(&format!("/admin/monitors/{id}"), &msg),
            Err(r) => r,
        },
    }
}

async fn delete(State(st): State<AppState>, user: CurrentUser, Path(id): Path<String>) -> Response {
    if let Err(r) = user.require(Role::Editor) {
        return r;
    }
    let Some(id) = parse_id(&id) else {
        return crate::public_not_found();
    };
    match monitors::delete(&st.db, id).await {
        Ok(_) => done("/admin/monitors", "Monitor deleted"),
        Err(e) => internal_error(e),
    }
}

async fn rotate_token(
    State(st): State<AppState>,
    user: CurrentUser,
    Path(id): Path<String>,
) -> Response {
    if let Err(r) = user.require(Role::Editor) {
        return r;
    }
    let Some(id) = parse_id(&id) else {
        return crate::public_not_found();
    };
    match monitors::rotate_heartbeat_token(&st.db, &st.keyring, id, yasp_db::now_ms()).await {
        Ok(_) => done(
            &format!("/admin/monitors/{id}"),
            "New URL created; the old one no longer works",
        ),
        Err(e) => internal_error(e),
    }
}

/// Forgets an alert monitor's firing alerts, for a tool that never sent the resolution.
async fn clear_alerts(
    State(st): State<AppState>,
    user: CurrentUser,
    Path(id): Path<String>,
) -> Response {
    if let Err(r) = user.require(Role::Editor) {
        return r;
    }
    let Some(id) = parse_id(&id) else {
        return crate::public_not_found();
    };
    let now = yasp_db::now_ms();
    let res = async {
        let txn = yasp_db::migrate::begin_write(&st.db).await?;
        yasp_db::repo::firing::clear(&txn, id).await?;
        yasp_db::repo::results::insert_batch(
            &txn,
            &[yasp_db::repo::results::NewResult {
                monitor_id: id,
                probe_id: None,
                seq: None,
                started_at: now,
                received_at: now,
                duration_ms: 0,
                outcome: yasp_model::Outcome::Up,
                error_kind: None,
                message: Some("alerts marked resolved in the dashboard".into()),
                http_status: None,
                cert_expires_at: None,
                late: false,
            }],
        )
        .await?;
        txn.commit().await?;
        Ok::<_, yasp_db::Error>(())
    };
    match res.await {
        Ok(()) => done(&format!("/admin/monitors/{id}"), "Alerts marked resolved"),
        Err(e) => internal_error(e),
    }
}

/// What results without a probe came from.
fn push_source(kind: MonitorKind) -> &'static str {
    if kind == MonitorKind::Alerts {
        "alerts"
    } else {
        "heartbeat"
    }
}

struct ListLine {
    id: String,
    name: String,
    kind: &'static str,
    icon: &'static str,
    state: MonitorState,
    since: String,
    enabled: bool,
    /// Probes that disagree with the monitor's state.
    agree: Option<String>,
}

#[derive(Template)]
#[template(path = "admin/monitors.html")]
struct ListTpl {
    nav: Nav,
    monitors: Vec<ListLine>,
    can_edit: bool,
}

async fn list(State(st): State<AppState>, user: CurrentUser, Query(n): Query<Notice>) -> Response {
    let built: yasp_db::Result<ListTpl> = async {
        let now = yasp_db::now_ms();
        let mut lines = Vec::new();
        let regions = super::regions::regions(&probes::list(&st.db).await?, now);
        let mut tracks = super::regions::tracks_by_monitor(&st.db).await?;
        for m in monitors::list(&st.db).await? {
            let (s, since) = state::load_monitor_state(&st.db, m.id)
                .await?
                .unwrap_or((MonitorState::Unknown, m.created_at));
            lines.push(ListLine {
                agree: super::regions::disagreement(
                    s,
                    &tracks.remove(&m.id).unwrap_or_default(),
                    &regions,
                ),
                id: m.id.to_string(),
                name: m.def.name,
                kind: super::kind_label(m.def.kind),
                icon: super::kind_icon(m.def.kind),
                state: s,
                since: ago(Some(since), now),
                enabled: m.def.enabled,
            });
        }
        Ok(ListTpl {
            nav: Nav::new(&user, "monitors", n.ok),
            monitors: lines,
            can_edit: user.role >= Role::Editor,
        })
    }
    .await;
    match built {
        Ok(t) => render(&t),
        Err(e) => internal_error(e),
    }
}

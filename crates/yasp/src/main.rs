//! `yasp`: the command center binary.

use std::path::PathBuf;

use anyhow::Context;
use clap::{Parser, Subcommand};
use yasp::config::Config;
use yasp::serve;

#[derive(Debug, Parser)]
#[command(name = "yasp", version, about = "yasp: Yet Another Status Page")]
struct Cli {
    /// Log format.
    #[arg(long, global = true, env = "YASP_LOG_FORMAT", default_value = "json")]
    log_format: LogFormat,

    /// Config file. Default: ./yasp.toml if present. Environment variables override it.
    #[arg(long, short, global = true, env = "YASP_CONFIG")]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Clone, Copy, clap::ValueEnum)]
enum LogFormat {
    Json,
    Pretty,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the command center: migrate, then serve HTTP and (as leader) run the engine.
    Serve,
    /// Validate the configuration and print a summary (secrets are never printed).
    CheckConfig,
    /// Apply pending database migrations (also done automatically by `serve`).
    Migrate {
        /// sqlite://path/to/yasp.db or postgres://user:pass@host/db. Default: from config.
        #[arg(long)]
        database_url: Option<String>,
    },
    /// Manage encryption keys.
    #[command(subcommand)]
    Keys(KeysCommand),
    /// Create, list or revoke probes.
    #[command(subcommand)]
    Probe(ProbeCommand),
    /// Grant or revoke dashboard roles directly in the database (lockout recovery).
    #[command(subcommand)]
    Admin(AdminCommand),
    /// Export or import configuration as JSON (monitors, components, groups, templates,
    /// channels, page settings). Secrets are never exported.
    #[command(subcommand)]
    Config(ConfigCommand),
    /// Write a consistent copy of the database to a file (SQLite: a database file;
    /// Postgres: a pg_dump archive). The encryption key is not in it: keep it separately.
    Backup {
        /// Where to write the backup.
        file: std::path::PathBuf,
    },
    /// Replace the database with a backup. Stop yasp first.
    Restore {
        /// The backup to restore.
        file: std::path::PathBuf,
        /// Confirm that the current database will be replaced.
        #[arg(long)]
        yes: bool,
    },
    /// Add demo components and monitors that check this yasp server itself (for trying yasp).
    DemoSeed,
    /// Add sample status pages for checking themes: one page per fixture and theme.
    ThemeFixtures {
        /// The folder of fixtures (`fixtures/` in the themes repository)
        dir: std::path::PathBuf,
        /// Themes to make pages for (every built-in theme if left out)
        #[arg(long, value_delimiter = ',')]
        themes: Vec<String>,
    },
    /// Print version information.
    Version,
}

#[derive(Debug, Subcommand)]
enum ConfigCommand {
    /// Print the configuration as JSON (or write it to a file).
    Export {
        /// Write here instead of standard output.
        #[arg(long)]
        out: Option<std::path::PathBuf>,
    },
    /// Apply a configuration file. Matches by slug: updates what exists, creates what's
    /// new, deletes nothing.
    Import {
        /// The JSON file (`-` for standard input).
        file: std::path::PathBuf,
        /// Only show what would change.
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Debug, Subcommand)]
enum KeysCommand {
    /// Print a new random key, ready for `encryption.keys` in yasp.toml.
    Generate {
        /// Id for the key; use a new id each time you rotate.
        #[arg(long, default_value = "k1")]
        id: String,
    },
    /// Re-encrypt every stored secret with the first (primary) key in `encryption.keys`,
    /// so the other keys can be removed. Safe while yasp runs.
    Rotate,
}

#[derive(Debug, Subcommand)]
enum ProbeCommand {
    /// Create a probe and print its one-time enrollment token (valid 24 hours).
    Create {
        /// Stable identifier, e.g. `fra-1`.
        #[arg(long)]
        slug: String,
        /// Display name.
        #[arg(long)]
        name: String,
        /// Location label.
        #[arg(long)]
        location: Option<String>,
    },
    /// Issue a fresh enrollment token for a probe that hasn't enrolled yet.
    Token {
        /// Probe slug.
        slug: String,
    },
    /// Revoke a probe: its requests are refused and it stops.
    Revoke {
        /// Probe slug.
        slug: String,
    },
    /// List probes.
    List,
}

#[derive(Debug, Subcommand)]
enum AdminCommand {
    /// Grant a local role to the user(s) with this email. They must have signed in once.
    Grant {
        /// Email the user signed in with.
        #[arg(long)]
        email: String,
        /// Role to grant.
        #[arg(long, value_parser = ["viewer", "editor", "admin"])]
        role: String,
    },
    /// Remove the local role of the user(s) with this email (their IdP role still applies).
    Revoke {
        /// Email the user signed in with.
        #[arg(long)]
        email: String,
    },
    /// List users and their roles.
    List,
    /// Let someone sign in with emailed links (needs `[email_login] enabled = true`), and
    /// print a one-time sign-in link for them, so the first admin needs no mail server.
    Invite {
        /// Their email address.
        #[arg(long)]
        email: String,
        /// Role to grant.
        #[arg(long, value_parser = ["viewer", "editor", "admin"])]
        role: String,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let tracer = init_logging(cli.log_format)?;
    let result = run(cli).await;
    // flush spans still in the batch
    if let Some(p) = tracer
        && let Err(e) = tokio::task::spawn_blocking(move || p.shutdown()).await
    {
        eprintln!("trace export didn't shut down cleanly: {e}");
    }
    result
}

async fn run(cli: Cli) -> anyhow::Result<()> {
    let load = || Config::load(cli.config.as_deref()).context("invalid configuration");

    match cli.command {
        Command::Serve => {
            let running = serve::start(load()?, serve::Options::default()).await?;
            let stop = running.shutdown_token();
            tokio::spawn(async move {
                serve::shutdown_signal().await;
                stop.cancel();
            });
            running.wait().await?;
        }
        Command::CheckConfig => {
            let c = load()?;
            let keyring = c.keyring()?;
            println!("configuration OK");
            println!("  base_url:        {}", c.base_url());
            println!("  listen:          {}", c.listen);
            println!(
                "  database:        {:?}",
                yasp_db::Backend::from_url(secrecy::ExposeSecret::expose_secret(&c.database.url))?
            );
            println!(
                "  encryption keys: {} (primary {})",
                keyring.ids().count(),
                keyring.primary_id()
            );
            let mut sign_in: Vec<String> = Vec::new();
            if let Some(o) = &c.oidc {
                sign_in.push(format!("OIDC ({})", o.issuer));
            }
            if c.saml.is_some() {
                sign_in.push("SAML".into());
            }
            if c.email_login.enabled {
                sign_in.push("email links".into());
            }
            if c.demo.enabled {
                sign_in.push("read-only demo".into());
            }
            println!(
                "  sign-in:         {}",
                if sign_in.is_empty() {
                    "none (the dashboard is off)".to_owned()
                } else {
                    sign_in.join(", ")
                }
            );
        }
        Command::Migrate { database_url } => {
            let url = match database_url {
                Some(u) => u,
                None => secrecy::ExposeSecret::expose_secret(&load()?.database.url).to_owned(),
            };
            let db = yasp_db::connect(&url)
                .await
                .context("connecting to the database")?;
            let report = yasp_db::migrate::run(&db).await?;
            if report.applied.is_empty() {
                tracing::info!("database schema is up to date");
            } else {
                tracing::info!(count = report.applied.len(), "migrations applied");
            }
            db.close().await?;
        }
        Command::Keys(KeysCommand::Generate { id }) => {
            let key = yasp_crypto::MasterKey::generate(&id)?;
            println!("[[encryption.keys]]");
            println!("id = \"{}\"", key.id());
            println!("key = \"{}\"", key.encode().as_str());
            eprintln!(
                "Store this key safely and separately from your backups: without it, \
                 encrypted settings in the database can't be read."
            );
        }
        Command::Keys(KeysCommand::Rotate) => {
            let c = load()?;
            let keyring = c.keyring()?;
            let db = yasp_db::connect(secrecy::ExposeSecret::expose_secret(&c.database.url))
                .await
                .context("connecting to the database")?;
            yasp_db::migrate::run(&db).await?;
            yasp_db::repo::secrets::ensure_key_check(&db, &keyring)
                .await
                .context("the configured keys can't read this database")?;
            let n =
                yasp_db::repo::secrets::rotate_all(&db, &keyring, 200, yasp_db::now_ms()).await?;
            yasp_db::repo::secrets::refresh_key_check(&db, &keyring).await?;
            db.close().await?;
            println!(
                "re-encrypted {n} secret(s) with key {:?}; the database now needs only that key",
                keyring.primary_id()
            );
            if keyring.ids().count() > 1 {
                println!(
                    "You can remove the other keys from encryption.keys. Links in emails sent \
                     before now (manage or unsubscribe) stop working once the key they were \
                     signed with is gone, so you may want to keep the old keys a while."
                );
            }
        }
        Command::Probe(cmd) => {
            let c = load()?;
            let db = yasp_db::connect(secrecy::ExposeSecret::expose_secret(&c.database.url))
                .await
                .context("connecting to the database")?;
            yasp_db::migrate::run(&db).await?;
            probe_cmd(&db, c.base_url(), cmd).await?;
            db.close().await?;
        }
        Command::Admin(cmd) => {
            let c = load()?;
            let db = yasp_db::connect(secrecy::ExposeSecret::expose_secret(&c.database.url))
                .await
                .context("connecting to the database")?;
            yasp_db::migrate::run(&db).await?;
            admin(&db, c.base_url(), cmd).await?;
            db.close().await?;
        }
        Command::Config(cmd) => {
            let c = load()?;
            let db = yasp_db::connect(secrecy::ExposeSecret::expose_secret(&c.database.url))
                .await
                .context("connecting to the database")?;
            yasp_db::migrate::run(&db).await?;
            let now = yasp_db::now_ms();
            match cmd {
                ConfigCommand::Export { out } => {
                    let cfg = yasp_db::repo::config::export(&db, now).await?;
                    let json = serde_json::to_string_pretty(&cfg)?;
                    match out {
                        Some(path) => {
                            std::fs::write(&path, json + "\n")
                                .with_context(|| format!("writing {}", path.display()))?;
                            eprintln!("configuration written to {}", path.display());
                        }
                        None => println!("{json}"),
                    }
                }
                ConfigCommand::Import { file, dry_run } => {
                    let text = if file.as_os_str() == "-" {
                        std::io::read_to_string(std::io::stdin())?
                    } else {
                        std::fs::read_to_string(&file)
                            .with_context(|| format!("reading {}", file.display()))?
                    };
                    let cfg: yasp_db::repo::config::Config =
                        serde_json::from_str(&text).context("reading the configuration")?;
                    let report =
                        yasp_db::repo::config::import(&db, &c.keyring()?, &cfg, dry_run, now)
                            .await?;
                    for ch in &report.changes {
                        if ch.action != "unchanged" {
                            println!("{:<9} {:<10} {}", ch.action, ch.kind, ch.key);
                        }
                    }
                    let unchanged = report
                        .changes
                        .iter()
                        .filter(|c| c.action == "unchanged")
                        .count();
                    println!("{unchanged} unchanged");
                    for w in &report.warnings {
                        eprintln!("warning: {w}");
                    }
                    if dry_run {
                        eprintln!("dry run: nothing was changed");
                    } else {
                        record_cli(
                            &db,
                            "config.import",
                            serde_json::json!({ "changes": report.changes.len() }),
                        )
                        .await;
                    }
                }
            }
            db.close().await?;
        }
        Command::Backup { file } => {
            let c = load()?;
            let url = secrecy::ExposeSecret::expose_secret(&c.database.url).to_owned();
            backup(&url, &file).await?;
            eprintln!(
                "backup written to {}. It doesn't contain the encryption key; without the key, \
                 stored secrets (SMTP password, webhook secrets) can't be read after a restore.",
                file.display()
            );
        }
        Command::Restore { file, yes } => {
            let c = load()?;
            let url = secrecy::ExposeSecret::expose_secret(&c.database.url).to_owned();
            if !yes {
                anyhow::bail!(
                    "this replaces the current database with {}; stop yasp, then run again with --yes",
                    file.display()
                );
            }
            restore(&url, &file).await?;
            eprintln!("restored from {}; start yasp again", file.display());
        }
        Command::DemoSeed => {
            let c = load()?;
            let db = yasp_db::connect(secrecy::ExposeSecret::expose_secret(&c.database.url))
                .await
                .context("connecting to the database")?;
            yasp_db::migrate::run(&db).await?;
            yasp::demo::seed(&db, &c.keyring()?, c.base_url(), c.listen).await?;
            db.close().await?;
            println!("demo data added; open {}", c.base_url());
        }
        Command::ThemeFixtures { dir, themes } => {
            let c = load()?;
            let db = yasp_db::connect(secrecy::ExposeSecret::expose_secret(&c.database.url))
                .await
                .context("connecting to the database")?;
            yasp_db::migrate::run(&db).await?;
            yasp::theme_fixtures::seed(&db, &dir, &themes).await?;
            db.close().await?;
            println!(
                "sample pages added; open {}/p/<theme>--<fixture>",
                c.base_url()
            );
        }
        Command::Version => println!("yasp {}", env!("CARGO_PKG_VERSION")),
    }
    Ok(())
}

async fn issue_token(
    db: &yasp_db::DatabaseConnection,
    base_url: &str,
    p: &yasp_db::repo::probes::Probe,
) -> anyhow::Result<()> {
    let token = yasp_crypto::token::random_token(yasp_proto::ENROLL_TOKEN_PREFIX)?;
    let expires = yasp_db::now_ms() + 24 * 3_600_000;
    yasp_db::repo::probes::set_enrollment(
        db,
        p.id,
        &yasp_crypto::token::sha256_hex(token.as_bytes()),
        expires,
    )
    .await?;
    println!(
        "Enrollment token for {} (single use, valid 24 hours):\n\n  {}\n",
        p.slug,
        token.as_str()
    );
    println!("Start the probe with:\n");
    println!(
        "  yasp-probe --center {base_url} --token {} --data-dir /var/lib/yasp-probe\n",
        token.as_str()
    );
    println!("or with Docker:\n");
    println!(
        "  docker run -d --name yasp-probe -v yasp-probe:/data -e YASP_PROBE_CENTER={base_url} \\\n    -e YASP_PROBE_TOKEN={} -e YASP_PROBE_DATA_DIR=/data ghcr.io/yasp-dev/yasp-probe",
        token.as_str()
    );
    Ok(())
}

async fn probe_cmd(
    db: &yasp_db::DatabaseConnection,
    base_url: &str,
    cmd: ProbeCommand,
) -> anyhow::Result<()> {
    use yasp_db::repo::probes::{self, NewProbe};
    match cmd {
        ProbeCommand::Create {
            slug,
            name,
            location,
        } => {
            let p = probes::create(
                db,
                NewProbe {
                    slug,
                    name,
                    location,
                    is_local: false,
                },
                yasp_db::now_ms(),
            )
            .await?;
            issue_token(db, base_url, &p).await?;
        }
        ProbeCommand::Token { slug } => {
            let p = probes::get_by_slug(db, &slug)
                .await?
                .ok_or_else(|| anyhow::anyhow!("no probe {slug:?}"))?;
            issue_token(db, base_url, &p).await?;
        }
        ProbeCommand::Revoke { slug } => {
            let p = probes::get_by_slug(db, &slug)
                .await?
                .ok_or_else(|| anyhow::anyhow!("no probe {slug:?}"))?;
            probes::set_status(db, p.id, yasp_model::ProbeStatus::Revoked).await?;
            probes::bump_revs(db, &[p.id]).await?;
            println!("revoked {slug}");
        }
        ProbeCommand::List => {
            let now = yasp_db::now_ms();
            for p in probes::list(db).await? {
                let seen = p.last_seen_at.map_or("never".to_owned(), |t| {
                    format!("{} s ago", (now - t) / 1000)
                });
                println!(
                    "{:<16} {:<8} version={:<10} last_seen={:<12} offset={}ms{}",
                    p.slug,
                    p.status,
                    p.version.as_deref().unwrap_or("-"),
                    seen,
                    p.clock_offset_ms.map_or("-".to_owned(), |o| o.to_string()),
                    if p.is_local { " (local)" } else { "" }
                );
            }
        }
    }
    Ok(())
}

async fn admin(
    db: &yasp_db::DatabaseConnection,
    base_url: &str,
    cmd: AdminCommand,
) -> anyhow::Result<()> {
    use yasp_db::repo::users;
    match cmd {
        AdminCommand::Invite { email, role } => {
            let role: yasp_model::Role = role.parse()?;
            let now = yasp_db::now_ms();
            let u = users::invite_email(db, &email, role, now).await?;
            let token = yasp_db::repo::email_logins::create(db, &email, None, "/admin", now)
                .await?
                .context("too many sign-in links for this address in the last hour")?;
            println!(
                "{} can sign in as {role} with emailed links.\n\
                 One-time sign-in link (valid 15 minutes):\n{}/signin/link/{token}",
                u.email.unwrap_or(email),
                base_url.trim_end_matches('/')
            );
        }
        AdminCommand::Grant { email, role } => {
            let role: yasp_model::Role = role.parse()?;
            let found = users::find_by_email(db, &email).await?;
            anyhow::ensure!(
                !found.is_empty(),
                "no user with email {email}; they must sign in once first"
            );
            for u in found {
                users::set_local_role(db, u.id, Some(role)).await?;
                println!("granted {role} to {email} ({})", u.issuer);
            }
        }
        AdminCommand::Revoke { email } => {
            let found = users::find_by_email(db, &email).await?;
            anyhow::ensure!(!found.is_empty(), "no user with email {email}");
            for u in found {
                users::set_local_role(db, u.id, None).await?;
                println!("revoked the local role of {email} ({})", u.issuer);
            }
        }
        AdminCommand::List => {
            for u in users::list(db).await? {
                println!(
                    "{:<32} role={:<7} claim={:<7} local={:<7}{}",
                    u.email.as_deref().unwrap_or(&u.subject),
                    u.role().map_or("-", |r| r.as_str()),
                    u.claim_role.map_or("-", |r| r.as_str()),
                    u.local_role.map_or("-", |r| r.as_str()),
                    if u.disabled { " disabled" } else { "" }
                );
            }
        }
    }
    Ok(())
}

/// Logs to stdout, and spans to an OpenTelemetry collector when one is configured.
fn init_logging(
    format: LogFormat,
) -> anyhow::Result<Option<opentelemetry_sdk::trace::SdkTracerProvider>> {
    use opentelemetry::trace::TracerProvider as _;
    use tracing_subscriber::Layer as _;
    use tracing_subscriber::layer::SubscriberExt as _;
    use tracing_subscriber::util::SubscriberInitExt as _;

    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        // sea-orm-migration re-runs `CREATE TABLE IF NOT EXISTS` for its bookkeeping table;
        // Postgres reports each as a NOTICE, which is noise at info level.
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info,sqlx::postgres::notice=warn"));
    let fmt = match format {
        LogFormat::Json => tracing_subscriber::fmt::layer().json().boxed(),
        LogFormat::Pretty => tracing_subscriber::fmt::layer().boxed(),
    };
    let provider = yasp::telemetry::provider().context("setting up OpenTelemetry export")?;
    let otel = provider
        .as_ref()
        .map(|p| tracing_opentelemetry::layer().with_tracer(p.tracer("yasp")));
    tracing_subscriber::registry()
        .with(filter)
        .with(fmt)
        .with(otel)
        .init();
    if provider.is_some() {
        tracing::info!("exporting traces over OTLP");
    }
    Ok(provider)
}

/// Records a command-line change in the audit log.
async fn record_cli(db: &yasp_db::DatabaseConnection, action: &str, detail: serde_json::Value) {
    let entry = yasp_db::repo::audit::NewEntry {
        actor_kind: yasp_db::repo::audit::ActorKind::Cli,
        actor_id: std::env::var("USER").ok(),
        action: action.into(),
        entity_type: action.split('.').next().unwrap_or("settings").into(),
        entity_id: None,
        detail: Some(detail),
        ip: None,
    };
    if let Err(e) = yasp_db::repo::audit::record(db, entry, yasp_db::now_ms()).await {
        tracing::warn!(error = %e, "could not write the audit log");
    }
}

fn sqlite_path(url: &str) -> Option<std::path::PathBuf> {
    let rest = url
        .strip_prefix("sqlite://")
        .or_else(|| url.strip_prefix("sqlite:"))?;
    let path = rest.split('?').next()?;
    (!path.is_empty() && path != ":memory:").then(|| std::path::PathBuf::from(path))
}

async fn backup(url: &str, file: &std::path::Path) -> anyhow::Result<()> {
    if file.exists() {
        anyhow::bail!("{} already exists; choose a new file name", file.display());
    }
    if sqlite_path(url).is_some() {
        let db = yasp_db::connect(url)
            .await
            .context("connecting to the database")?;
        yasp_db::sqlite_backup(&db, file)
            .await
            .context("writing the backup")?;
        db.close().await?;
        Ok(())
    } else if url.starts_with("postgres") {
        let status = match std::process::Command::new("pg_dump")
            .args(["--format=custom", "--no-owner", "--file"])
            .arg(file)
            .arg(url)
            .status()
        {
            Ok(s) => s,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => anyhow::bail!(
                "pg_dump isn't installed here (the yasp image doesn't include it). Run it \
                 from a machine or container that has it, for example:\n  docker run --rm \
                 -v \"$PWD\":/backup postgres:17 pg_dump --format=custom --no-owner \
                 --file /backup/yasp.dump 'postgres://…'\nusing the same address as \
                 database.url. Keep the encryption key separately; it isn't in the dump."
            ),
            Err(e) => return Err(e).context("running pg_dump"),
        };
        anyhow::ensure!(status.success(), "pg_dump failed");
        Ok(())
    } else {
        anyhow::bail!("unsupported database URL")
    }
}

async fn restore(url: &str, file: &std::path::Path) -> anyhow::Result<()> {
    anyhow::ensure!(file.exists(), "{} doesn't exist", file.display());
    if let Some(path) = sqlite_path(url) {
        // check it really is a yasp database before replacing anything
        let probe = format!("sqlite://{}?mode=ro", file.display());
        let db = yasp_db::connect(&probe)
            .await
            .context("opening the backup")?;
        yasp_db::repo::meta::get(&db, "key_check")
            .await
            .ok()
            .flatten()
            .context("the file isn't a yasp backup")?;
        db.close().await?;
        for suffix in ["-wal", "-shm"] {
            let side = std::path::PathBuf::from(format!("{}{suffix}", path.display()));
            if side.exists() {
                std::fs::remove_file(&side)
                    .with_context(|| format!("removing {}", side.display()))?;
            }
        }
        std::fs::copy(file, &path).with_context(|| format!("copying over {}", path.display()))?;
        Ok(())
    } else if url.starts_with("postgres") {
        let status = match std::process::Command::new("pg_restore")
            .args(["--clean", "--if-exists", "--no-owner", "--dbname"])
            .arg(url)
            .arg(file)
            .status()
        {
            Ok(s) => s,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => anyhow::bail!(
                "pg_restore isn't installed here (the yasp image doesn't include it). Run it \
                 from a machine or container that has it, for example the postgres:17 image, \
                 against the same address as database.url"
            ),
            Err(e) => return Err(e).context("running pg_restore"),
        };
        anyhow::ensure!(status.success(), "pg_restore failed");
        Ok(())
    } else {
        anyhow::bail!("unsupported database URL")
    }
}

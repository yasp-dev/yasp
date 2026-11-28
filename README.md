# yasp: Yet Another Status Page

A clean, fast status page and uptime monitor written in Rust.

> **Status: not released yet.** Everything below works on `main`; v0.1 is the first tagged release.

## What it will be

- **A passive status grid.** Components with a 90-day uptime bar, an uptime percentage and their current status, plus an overall banner, incidents and maintenance. Pages are server-rendered, under 50 KB, work without JavaScript, and meet WCAG AA.
- **Reliable monitoring.** HTTP(S), TCP, DNS, ICMP, TLS-expiry and heartbeat checks, with flap damping, multi-probe agreement, and a clear split between "probe offline" and "target down".
- **Probes you can run anywhere.** `yasp-probe` is one tiny static binary that only makes outbound connections.
- **Notifications.** Visitors subscribe by browser push, email or RSS/Atom. Operators get alerts by email, Web Push, webhooks, Slack, Discord, Telegram or ntfy.
- **Simple to operate.** A single binary on SQLite or PostgreSQL (both first-class), OIDC login, backups, and safe upgrades.
- **Private by default.** No tracking, no analytics, no cookies on public pages, and no telemetry.

## Repository layout

| Path | What |
|---|---|
| `crates/yasp` | Command center binary (CLI, wiring) |
| `crates/yasp-probe` | Probe binary and the library embedded as the center's local probe |
| `crates/yasp-engine` | Pure state engine: damping, quorum, component status, uptime maths |
| `crates/yasp-db` | SeaORM entities, portable migrations, queue, lease (SQLite + Postgres) |
| `crates/yasp-web` | Public pages, dashboard, APIs |
| `crates/yasp-notify` | Event fan-out and notification transports |
| `crates/yasp-checks` | Check executors shared by the probe and the center |
| `crates/yasp-proto`, `yasp-model`, `yasp-crypto` | Wire protocol, domain types, encryption at rest |
| `integrations/terraform-provider-yasp` | Terraform/OpenTofu provider (Go) for monitors and components |
| `docs/` | Operator guides, design notes and spikes |

## Documentation

- [High availability](docs/high-availability.md): active/standby on Postgres, failover, upgrades, backups
- [HTTPS and custom domains](docs/https.md): built-in TLS with automatic certificates
- [User provisioning (SCIM)](docs/scim.md): Okta, Entra ID and others
- [Observability](docs/observability.md): health, Prometheus metrics, OpenTelemetry traces
- [Verifying a release](docs/verifying-releases.md): signatures, provenance and SBOMs

## Development

Requirements: the Rust toolchain pinned in `rust-toolchain.toml` (rustup installs it automatically), and Docker for Postgres tests.

```sh
cargo test                                   # SQLite
docker run -d --name yasp-pg -e POSTGRES_USER=yasp -e POSTGRES_PASSWORD=yasp \
  -p 127.0.0.1:55432:5432 postgres:17-alpine
YASP_TEST_DB=postgres://yasp:yasp@127.0.0.1:55432/yasp cargo test   # Postgres
cargo run -p yasp -- --log-format pretty migrate --database-url sqlite://yasp.db
```

CI runs `cargo fmt --check`, `cargo clippy -D warnings`, the test suite on SQLite and Postgres 15 and 17, and `cargo deny`.

See [CONTRIBUTING.md](CONTRIBUTING.md) for how to contribute.

## Licence

[Apache-2.0](LICENSE).

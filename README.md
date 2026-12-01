<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="crates/yasp-web/assets/yasp-dark.svg">
    <img src="crates/yasp-web/assets/yasp-light.svg" alt="YASP" height="56">
  </picture>
</p>

<p align="center"><b>Yet Another Status Page</b>: a self-hosted status page and uptime monitor in Rust.<br>
One binary on SQLite or Postgres, from a homelab to a company with hundreds of services.</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/status-dark.png">
    <img src="docs/screenshots/status-light.png" alt="A yasp status page: all systems operational, a scheduled maintenance, and components with 90-day uptime bars" width="820">
  </picture>
</p>

<p align="center">
  <a href="https://yasp.akshit.me"><b>Live demo</b></a> ·
  <a href="#docker">Docker</a> ·
  <a href="#binary">Binary</a> ·
  <a href="#from-source">From source</a> ·
  <a href="https://github.com/yasp-dev/yasp/releases">Releases</a>
</p>

## What it does

**Status pages**
- A banner, active incidents, upcoming maintenance and components with 90-day uptime bars, each
  day split by how long it spent in each status. Groups, descriptions, uptime and response-time
  charts per component.
- Several pages from one install, each with its own components, custom domain (automatic HTTPS
  built in), branding, language (English, German, Spanish, French, Japanese, Brazilian
  Portuguese) and subscribers. Pages can be private to identity-provider groups, and single
  components can be limited to an audience.
- Server-rendered, complete without JavaScript, nineteen themes in light and dark, plus your own
  CSS, header and footer. No cookies or third-party tracking; only anonymous view counts.
- Private pages for customers and partners: viewers sign in with an emailed link, or use a
  shared password, or visit from an allowed network.
- Charts of your own metrics, pushed through the API or taken from a monitor.
- History, incident permalinks with postmortems, RSS/Atom feeds, a maintenance calendar
  (iCal), a Statuspage-compatible
  JSON API, status and uptime badges, an embeddable status card, and a script that shows an
  incident notice on your own site.
- An optional static copy in S3-compatible storage (AWS S3, Cloudflare R2, Backblaze B2,
  MinIO) that stays up when yasp is down.

**Monitoring**
- HTTP(S) with certificate-expiry warnings, TCP, DNS, ping, TLS certificates, databases
  (Postgres, MySQL, Redis), mail servers, processes on a probe's host, domain registration
  expiry, heartbeats for cron jobs, and other companies' status pages (Statuspage,
  status.io, AWS, Google Cloud, Azure, Slack, Stripe).
- **Test now** runs any check once from the probe you pick, before you save it.
- Alerts from Prometheus Alertmanager, Grafana, Datadog, New Relic and Amazon CloudWatch can
  drive components, through a webhook per monitor.
- Flap damping, multi-probe agreement, and a clear line between "the probe's network is down"
  and "the target is down".
- `yasp-probe`: a small static binary for other regions and networks, including private
  ones like NetBird and Tailscale. It only connects out, and blocks private addresses unless
  you allow them.

**Incidents and communication**
- Incidents and maintenance with timelines, templates, changeable severity, automatic
  incidents from monitors, recurring maintenance windows, and a hold-before-send so a mistaken
  post can be taken back.
- Subscribers get updates by email, browser push, Slack, Microsoft Teams or webhook, for the
  whole page or chosen components. Import them from a CSV, e.g. a Statuspage export.
- Insights: time to resolve and to declare, incidents per month and component, and how many
  people read each page during them.

**Alerting and on-call**
- Alerts by email, webhook, Slack, Teams, Discord, Telegram, ntfy, PagerDuty and Opsgenie, with
  escalation steps and acknowledgement.
- On-call rotations with overrides; an alert channel that reaches whoever is on call.

**For organisations**
- Sign-in with OpenID Connect, SAML 2.0 and/or one-time email links for invited people, roles
  mapped from groups, SCIM provisioning, and an audit log of every change.
- A REST API with OpenAPI, scoped API tokens, a Terraform/OpenTofu provider, and config
  export/import.
- SLA targets and monthly uptime reports, retention settings and GDPR export/erase.
- High availability on Postgres (active/standby with a leader lease), backups, Prometheus
  metrics, OpenTelemetry traces, and signed releases with SBOMs.

## Screenshots

<table>
  <tr>
    <td width="50%">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/dashboard-dark.png">
        <img src="docs/screenshots/dashboard-light.png" alt="Dashboard overview: monitors with sparklines, open incidents, components and probes">
      </picture>
      <p align="center">Dashboard</p>
    </td>
    <td width="50%">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/monitor-dark.png">
        <img src="docs/screenshots/monitor-light.png" alt="A monitor's page: status, uptime, percentiles and a 24-hour response-time chart">
      </picture>
      <p align="center">A monitor</p>
    </td>
  </tr>
</table>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/phone-dark.png">
    <img src="docs/screenshots/phone-light.png" alt="The status page on a phone" width="260">
  </picture>
</p>

## Install

There are three ways to run yasp. They all run the same program with the same settings, so
you can switch later without losing anything.

### Docker

Images for linux/amd64 and linux/arm64 are published to GitHub Container Registry with every
release:

| Image | What it is |
|---|---|
| `ghcr.io/yasp-dev/yasp` | The server: status pages, dashboard and a built-in probe |
| `ghcr.io/yasp-dev/yasp-probe` | A remote probe, to run checks from other locations |
| `ghcr.io/yasp-dev/yasp-saml` | The server with [SAML sign-in](docs/saml.md) added |

To try it, one command:

```sh
docker run -d --name yasp -p 8080:8080 -v yasp-data:/data -e YASP_EMAIL_LOGIN__ENABLED=true ghcr.io/yasp-dev/yasp
docker exec yasp yasp admin invite --email you@example.com --role admin   # a one-time sign-in link
```

It makes its own encryption key on first start, in `yasp.key` in the volume. For anything that
matters, generate one and pass it explicitly, so it lives somewhere other than the data, and set
your real address:

```sh
docker run --rm ghcr.io/yasp-dev/yasp keys generate   # prints an encryption key; back it up

docker run -d --name yasp -p 8080:8080 -v yasp-data:/data \
  -e YASP_BASE_URL=https://status.example.com \
  -e 'YASP_ENCRYPTION__KEYS=[{id="k1",key="base64:PASTE_YOUR_KEY_HERE"}]' \
  ghcr.io/yasp-dev/yasp
```

Open <http://localhost:8080>. The SQLite database lives in the `yasp-data` volume. The
dashboard at `/admin` stays off until you configure sign-in: add `YASP_OIDC__ISSUER`,
`YASP_OIDC__CLIENT_ID`, `YASP_OIDC__CLIENT_SECRET` and `YASP_BOOTSTRAP__ADMIN_EMAILS` (or use
the `yasp-saml` image with SAML settings). Without an identity provider, set
`YASP_EMAIL_LOGIN__ENABLED=true` and run `docker exec yasp yasp admin invite --email you@example.com --role admin`:
it prints a one-time sign-in link.

Every setting can be given as a `YASP_` environment variable, with `__` between nested names
(`[oidc] issuer` becomes `YASP_OIDC__ISSUER`). You can also mount a [`yasp.toml`](#configure):
add `-v ./yasp.toml:/etc/yasp/yasp.toml:ro -e YASP_CONFIG=/etc/yasp/yasp.toml`.

With Compose, copy [`deploy/compose/.env.example`](deploy/compose/.env.example) to `.env`,
fill in the key, and run `docker compose -f deploy/compose/sqlite.yml up -d`. It also has an
optional remote probe.

### Binary

Static binaries for Linux on x86_64 and aarch64 are attached to every
[release](https://github.com/yasp-dev/yasp/releases). They run on any distribution and
need no other libraries.

```sh
curl -fLo yasp https://github.com/yasp-dev/yasp/releases/latest/download/yasp-$(uname -m)-unknown-linux-musl
chmod +x yasp && sudo mv yasp /usr/local/bin/
yasp keys generate                         # prints an encryption key; back it up
```

`yasp-probe-<arch>-unknown-linux-musl` is the remote probe. Check downloads against
`SHA256SUMS` in the release, or verify the signatures and build provenance as described in
[verifying a release](docs/verifying-releases.md). A systemd unit is in
[`deploy/systemd`](deploy/systemd).

### From source

The toolchain pinned in `rust-toolchain.toml` installs itself through rustup:

```sh
cargo build --release -p yasp              # the binary is target/release/yasp
cargo build --release -p yasp --features saml   # with SAML (needs libxmlsec1-dev, libxml2-dev, libclang-dev, pkg-config)
```

Or build any of the images: `docker build -f deploy/docker/Dockerfile --target yasp -t yasp .`
(targets `yasp`, `yasp-probe` and `yasp-saml`).

## Configure

Write a `yasp.toml` (or set the same values as `YASP_` environment variables):

```toml
base_url = "https://status.example.com"

[database]
url = "sqlite:///var/lib/yasp/yasp.db?mode=rwc"   # or postgres://user:pass@host/yasp

[[encryption.keys]]
id = "k1"
key = "base64:…"                                   # from `yasp keys generate`; back it up

[email_login]                                      # one-time links by email for invited people
enabled = true

[oidc]                                             # dashboard sign-in (or [saml], or both)
issuer = "https://idp.example.com"
client_id = "yasp"
client_secret = "…"
[oidc.role_map]
admin = ["yasp-admins"]
```

Then run it:

```sh
yasp serve                                 # migrates, then serves on 127.0.0.1:8080 (set `listen` to change)
yasp demo-seed                             # optional: sample monitors, components and history
```

In Docker, use `docker exec yasp yasp demo-seed`. The status page is at `/` and the dashboard
at `/admin`. To try the dashboard without an identity provider, run
`cargo run -p xtask -- dev-idp 8090` from a checkout: it starts a development-only OIDC
provider.

## Documentation

- [High availability](docs/high-availability.md): active/standby on Postgres, failover, upgrades, backups
- [HTTPS and custom domains](docs/https.md): built-in TLS with automatic certificates
- [SAML sign-in](docs/saml.md): building with SAML, registering at your IdP
- [Probes](docs/probes.md): adding probes, testing checks, private networks (NetBird, Tailscale), Docker
- [Alerts from monitoring tools](docs/alerts.md): Alertmanager, Grafana, Datadog, New Relic, CloudWatch
- [User provisioning (SCIM)](docs/scim.md): Okta, Entra ID and others
- [Observability](docs/observability.md): health, Prometheus metrics, OpenTelemetry traces
- [Verifying a release](docs/verifying-releases.md): signatures, provenance and SBOMs
- [Terraform/OpenTofu provider](integrations/terraform-provider-yasp)
- [Changelog](CHANGELOG.md)

## Repository layout

| Path | What |
|---|---|
| `crates/yasp` | Command center binary: CLI, wiring, background tasks |
| `crates/yasp-probe` | Probe binary, and the library embedded as the center's local probe |
| `crates/yasp-engine` | Pure state engine: damping, quorum, component status, uptime maths |
| `crates/yasp-db` | SeaORM entities, portable migrations, repositories (SQLite and Postgres) |
| `crates/yasp-web` | Public pages, dashboard, sign-in, APIs |
| `crates/yasp-notify` | Event fan-out and notification transports |
| `crates/yasp-checks` | Check executors shared by the probe and the center |
| `crates/yasp-proto`, `yasp-model`, `yasp-crypto` | Wire protocol, domain types, encryption at rest |
| `integrations/terraform-provider-yasp` | Terraform/OpenTofu provider (Go) |
| `deploy/` | Dockerfile, Compose and systemd examples |
| `docs/` | Operator guides, design notes and spikes |

## Development

```sh
cargo test                                                     # SQLite
docker run -d --name yasp-pg -e POSTGRES_USER=yasp -e POSTGRES_PASSWORD=yasp \
  -p 127.0.0.1:55432:5432 postgres:17-alpine
YASP_TEST_DB=postgres://yasp:yasp@127.0.0.1:55432/yasp cargo test -p yasp-db   # the database layer on Postgres
cargo test -p yasp-web --features saml --test saml             # SAML (needs libxmlsec1-dev)
```

CI runs `cargo fmt --check`, `cargo clippy -D warnings`, the tests on SQLite and Postgres 15
and 17, a SAML build, and `cargo deny`. See [CONTRIBUTING.md](CONTRIBUTING.md) to contribute.

## History

yasp started as an internal tool at my company, where we still use it to monitor our own
services, and I open-sourced it in November 2026. The
core (the monitoring engine, the database layer and the probe protocol) was written by hand.
Many features added since, along with the docs and the website, were built with an AI coding
assistant (Claude Code), then reviewed and tested before release. The public history starts at
the open-source release.

## Licence

[Apache-2.0](LICENSE).

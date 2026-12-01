# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- Install a theme from a file: admins upload a zipped theme folder under Status pages → Themes. yasp validates it in full, lists every problem when it fails, stores it in the database (new `themes` and `theme_files` tables) and serves its files from `/themes/<id>/<version>/`, cached for a year. Installed themes appear in each page's theme picker marked "Not from the gallery"; removing one puts its pages back on the default theme. Uploads and removals are in the audit log, backups and the static copy include installed themes, and a configuration import naming a theme this server doesn't have keeps the page's theme with a warning.

## [0.1.4] - 2026-12-01

### Added
- `yasp-theme`, the theme validator, as a library and a command (`yasp-theme check`, `build`, `new`), shipped with each release. It implements the [theme specification](https://github.com/yasp-dev/themes/blob/main/SPEC.md): it parses a theme's `theme.toml`, stylesheet, fonts and images, rejects anything the specification doesn't allow, checks contrast, and writes the theme back out from the parsed form. Every built-in theme is a theme package and goes through it when yasp is built.
- Ten new themes: Plain, Swiss, Broadsheet, Arctic, High contrast, Midnight, Blueprint, Sunrise, Grove and Phosphor, each in light and dark and each using the layout options.
- Themes now come from [yasp-dev/themes](https://github.com/yasp-dev/themes): `themes/` holds a copy, `themes/catalogue.toml` lists the built-in ones in picker order, and `cargo xtask sync-themes <checkout>` updates the copy. The dashboard's theme picker and the list of valid themes are generated from it.
- Visitors who ask their system for reduced motion get no theme animations or transitions.
- `yasp theme-fixtures <dir> [--themes …]` adds the sample status pages themes are checked against (`fixtures/` in the themes repository): one page per sample and theme, at `/p/<theme>--<sample>`. The themes repository's CI uses it to render and screenshot every changed theme.
- Layout options for themes (`[layout]` in `theme.toml`): content width, a centred or logo-only header, a block, card or strip banner, the order of the sections, components in rows, a two-column grid or compact rows, the legend above or below them, and a row, centred or stacked footer. They reach the page as `data-y-*` attributes on the root element. The built-in themes keep their current layout.

### Changed
- Status pages use two typefaces instead of three: Chakra Petch for headings and IBM Plex Sans for everything else, including the navigation, labels, badges, the legend and the footer, which were in IBM Plex Mono. Figures line up with tabular numbers.
- The maintenance blue is a shade lighter (#3D76FF, was #2F6BFF) so black text on it meets the 4.5:1 contrast minimum.
- Status pages have stable class names (`y-banner`, `y-component`, `y-badge`, `y-footer`…) with status as words (`data-status="partial"`, `data-impact="major"`), and their CSS variables are renamed to `--y-` names (`--paper` is now `--y-paper`, `--mute` is `--y-ink-muted`, `--o` is `--y-status-operational`…). Custom CSS that set the old variable names needs updating. This is the first step towards installable themes; see the [theme specification](https://github.com/yasp-dev/themes/blob/main/SPEC.md).

### Fixed
- A dashboard address for a status page (or anything else) that doesn't exist, such as `/admin/pages/nope`, showed "Something went wrong" (500). It's now "Not found" (404).
- A browser that opens a malformed address (`/admin/insights?days=abc`) gets an error page with a way back instead of one line of plain text. Scripts still get the text.
- The dashboard said "Up for 23 h ago"; it now says "Up for 23 h". Firing alerts say "started 5 min ago".
- The overview's "Open incidents and drafts" heading has an "All incidents" link, like the other sections.
- In the read-only demo, the Configuration screen no longer offers a download that the demo refuses, and `/metrics` is off unless `server.metrics_token` is set.
- On any page but the main one, incident pages, component day pages, component badges and feeds, subscription confirm and manage links and private-page sign-in links answered with an error (500) instead of the page. Addresses under `/p/<page>/` now work like the main page's. In the request metrics, those routes' label is now `/p/{page}/…` (was `/p/{slug}/…`).
- A word too long for the line, such as a long German compound or a URL in a page name, component name, incident title or update, made the page scroll sideways on phones. It now breaks.
- "Major" incident badges and "Partial outage" status badges were black text on red and black stripes and hard to read. They're now solid red, with the stripes only in the small square.

## [0.1.3] - 2026-11-30

### Security
- Slack, Teams, Discord and ntfy channels now check their URL against the network policy before sending, like webhooks: a URL with a literal private address (such as `169.254.169.254`) was sent.
- Browser push endpoints must be on a public domain name, both when someone subscribes (anyone can) and when sending.
- A SAML sign-in attempt can be used once: a captured response can no longer be posted again while its attempt is fresh.
- A session never has more than its user's current role: demoting or disabling someone (in the dashboard or by SCIM) applies on their next request.
- Rate limits on public forms count an IPv6 client by its /64, so rotating addresses within it no longer gets around them.
- Demo visitors no longer see subscribers, alert channel addresses or the config export, and private pages treat them as anonymous.

### Fixed
- On Postgres with several instances, a check result whose transaction committed after a later one could be skipped by the engine for good. Skipped ids are now watched for a minute and processed when they appear.
- The leader lease is measured against the database's clock on Postgres, so instances with drifting clocks agree on when it runs out.
- The demo's sample page is called "Acme status", and its tab says it's the yasp live demo.

## [0.1.2] - 2026-11-30

### Added
- **Try it with one command.** With SQLite and no `encryption.keys`, yasp makes a key on first start and keeps it in `yasp.key` next to the database, readable only by yasp. `base_url` defaults to `http://localhost:8080`. Postgres still needs a configured key.
- `yasp keys rotate` re-encrypts every stored secret with the primary key and updates the startup check, so old keys can finally be removed.
- **Reopen** a resolved incident from its page ("Happening again?"), with a new update and optional notifications.
- **Also alert when it's degraded**: a switch in a monitor's alert settings (before, only a config import could set it).
- `GET /api/v1/subscribers?page=SLUG` lists any page's subscribers, not just the main page's.
- New docs: getting started, how it works, configuration reference, building from source, monitors, status pages, incidents and maintenance, notifications, API and Terraform, and operations.
- `[vapid] subject` is used for browser push (it was accepted but ignored).

### Fixed
- `YASP_EMAIL_LOGIN__ENABLED` and `YASP_DEMO__ENABLED` were silently ignored: only the file could turn email sign-in and the demo on, although the README told Docker users to use the variable.
- Config import failed on Telegram, PagerDuty and Opsgenie channels, whose secrets aren't exported. They're now created switched off, with a field to add the secret, and can't be turned on without it.
- Heartbeat monitors offered a "1 week" period that couldn't be saved; heartbeats now go up to a week.
- The "identity provider unreachable" page pointed to a `yasp incident` command that doesn't exist.
- `yasp check-config` reported only OIDC and called the dashboard off when SAML or email sign-in was set up.
- `yasp backup` and `yasp restore` on Postgres say how to run `pg_dump`/`pg_restore` elsewhere when they aren't installed (the image doesn't include them).
- The webhook signing secret's copy button overlapped the secret, and demo visitors could see signing secrets.
- Delivery errors pointed to a "Settings → Email" screen that doesn't exist.

## [0.1.1] - 2026-11-29

### Added
- **Read-only demo mode** for public demo installs: with `[demo] enabled = true`, the sign-in page offers "Explore the demo dashboard". Visitors share a demo account that can open every screen, but every change is refused (they're sent back with a notice) and "Test now" runs nothing. The Users screen and audit log are left out, push tokens are hidden, and status pages show a demo bar and take no subscriptions or access-link emails. Turning the demo off signs demo visitors out. See [docs/demo.md](docs/demo.md).
- A `demo` workflow installs each release on a demo server: the server downloads and checks it, restarts yasp and rolls back if it doesn't become ready (`deploy/demo/yasp-demo-deploy`, a forced command for a key that can do nothing else).
- `yasp demo-seed` fills every dashboard screen: two resolved incidents that match the sample history (one with a postmortem), a weekly maintenance window instead of a one-off, a second page in another theme, a private page, subscribers, alert channels (switched off) and an on-call rotation, all at `example.com`.

### Fixed
- The setup commands and docs point at the `yasp-dev` organization's images and releases.

### Security
- curve25519-dalek 5.1.0, for RUSTSEC-2026-0620 (a scalar multiplication bug in its AVX-512 backend), through the OpenID Connect client.

## [0.1.0] - 2026-11-29

### Added
- **Test now**: run a monitor's check once from a chosen probe and see what it saw, from the monitor form before saving or a monitor's page. The built-in probe runs it at once; other probes get it with their next poll (new `tests` in the assignments, results to `POST /probe/v1/tests`; older probes are reported as too old).
- New monitor types: **Database** (Postgres, MySQL/MariaDB, Redis/Valkey readiness through each protocol's opening exchange, no credentials), **Mail server** (SMTP greeting, EHLO, STARTTLS or implicit TLS with certificate expiry) and **Process** (a number of processes matching a name or command line on the probe's own host; Linux and macOS).
- Probe management: **New credentials** for any probe (rebuilt machine, lost data, leaked credential, or bringing back a revoked one), keeping its monitors and history; **Delete**. A probe given a new token re-enrolls by itself when the center refuses its saved credential.
- One-line probe setup on Linux: `curl -fsSL https://status.example.com/probe/install.sh | sudo sh -s -- <token>` installs the matching release (checksum-verified) as a systemd service. The setup page's Docker and Compose commands share the host's network and processes, for VPN hosts and process monitors.
- Monitors choose their probes when created (**Run from**) instead of always starting on the built-in one.
- A per-monitor **DNS server** for HTTP, TCP, TLS, ping, database and mail checks (until now probes refused it), for private networks a containerised probe can't resolve.
- Clearer errors for private networks: a name that doesn't resolve says when it looks like a NetBird, Tailscale, VPN or LAN name; an address the policy refuses names the probe's allowlist, and 100.64.0.0/10 is called out as NetBird's and Tailscale's range. See `docs/probes.md`.
- Alerts from monitoring tools: an "Alerts from your monitoring" monitor gets a URL for Prometheus Alertmanager, Grafana, Datadog, New Relic, Amazon CloudWatch (through SNS, confirmed automatically) or any JSON sender. While an alert fires the monitor is down (degraded when all are warnings) and its components and incidents follow; it recovers when the tool resolves them. The dashboard lists what's firing and can mark everything resolved. See `docs/alerts.md`.
- Email sign-in: with `[email_login] enabled = true`, admins invite people by email from the Users screen and they sign in with one-time links (15 minutes, once, shown behind a button so mail scanners can't use them). Works alongside OIDC and SAML or without either; bootstrap admins can sign in this way, and `yasp admin invite --email --role` prints a link when there's no mail server yet.
- More ways into a private page: viewer email addresses or whole `@domains` (customers and partners sign in with an emailed link), a shared password (Argon2), and allowed networks (office or VPN addresses get in without signing in). Removing a viewer or changing the password ends their access at once. Private pages now offer their own sign-in page, which works on custom domains too.
- A maintenance calendar per page: `/maintenance.ics`, linked from the subscribe page, with upcoming and recent windows (cancelled ones marked cancelled).
- Subscriber import from CSV (Statuspage's export, yasp's own, or a plain list), as already confirmed or sending each a confirmation link; a "components" column picks what they follow.
- Custom CSS, header and footer HTML (sanitised) per page, and for subscriber emails a sender name, a reply-to address and a footer.
- Public metrics: charts of your own numbers on the status page over 24 hours, 7 days or 30 days, pushed with `POST /api/v1/metrics/{id}/points` or taken from a monitor's response time.
- Insights in the dashboard: incident counts, mean and median time to resolve, median time to declare, share opened by monitoring, incidents per month by impact and per component; and anonymous page views per page and hour (no cookies, addresses or visitor ids; bots not counted) next to the incidents that drew them.
- Status page themes: Neo-brutalist (the default), Minimalist, Constructivism, Glassmorphism, Neumorphism, Claymorphism, Skeuomorphism, Material and Bento grid, each in light and dark. Each page picks its theme in its settings, with a live preview; new pages start with the main page's theme, and config export/import includes it.
- Release builds: every version tag publishes `ghcr.io/akshit-wtf/yasp`, `yasp-probe` and `yasp-saml` images for linux/amd64 and linux/arm64, and attaches static Linux binaries to the GitHub release. Both architectures build natively from the same Dockerfile.
- Enterprise features:
  - Audit log of every dashboard, API, CLI and system change, searchable, with CSV export; a Users screen (roles, local grants, disable, sign out everywhere, self-lockout protection).
  - API tokens (hashed, role-scoped, expiring, revocable, rate-limited), REST API v1 with an OpenAPI 3.1 document, and a Statuspage-compatible public API v2 per page.
  - Config export/import with a dry-run preview, `yasp config export|import`, `yasp backup|restore`.
  - Alert channels for Slack, Microsoft Teams, Discord, Telegram, ntfy, PagerDuty and Opsgenie; alert episodes with acknowledgement and escalation steps.
  - SLA targets per component and monthly uptime reports (printable and CSV).
  - Retention settings, privacy export/erase for subscribers, and third-party status monitors that follow another service's Statuspage API.
  - Several status pages: each with its own components, address (`/p/{id}` or a custom domain), branding, search settings, visibility and subscribers; incidents appear on every page showing an affected component. The Components screen arranges each page separately.
  - Private pages can be limited to identity-provider groups (from the sign-in claim or SCIM); admins always get in.
  - Built-in HTTPS: certificate files and/or automatic certificates over ACME (Let's Encrypt, ZeroSSL, step-ca…) for the base host and every custom domain, chosen by SNI, renewed with a third of their lifetime left, stored encrypted in the database so backups and standbys have them. Port 80 answers HTTP-01 challenges and redirects to HTTPS. HTTP/2 included.
  - Translations: the status page and its subscription pages in English, German, Spanish, French, Japanese and Brazilian Portuguese, including dates, plurals and push prompts. Each page picks a language or follows the visitor's browser. Catalogs are plain text files; a test fails when a language misses a string. Config export/import now covers every page (address, domain, language, components, access groups).
  - OpenTelemetry trace export over OTLP/HTTP, configured with the standard `OTEL_*` variables.
  - Signed releases: CycloneDX SBOMs, keyless cosign signatures, SLSA build provenance, and signed images with SBOM and provenance attestations. See `docs/verifying-releases.md`.
  - A Terraform/OpenTofu provider (`integrations/terraform-provider-yasp`) with `yasp_monitor` and `yasp_component` resources.
  - High-availability guide; ACME challenges are shared through the database so any instance behind a load balancer can answer them; the external dead-man's switch (`self_monitor.heartbeat_url`) now actually pings, from the leader only.
  - SCIM 2.0 provisioning at `/scim/v2` (Users and Groups, filters, PATCH in Okta and Entra ID dialects), authenticated with an admin API token. SCIM groups count for role mapping and page access; a user's first sign-in claims their provisioned account by verified email; deprovisioning ends sessions. Every change is audited.
- Monitor pages: response-time chart (median line, median-to-p95 band, outcome strip, hover readouts) over 1 h / 24 h / 7 d / 30 d, uptime, p50/p95/p99, failures, and a per-probe breakdown.
- Domain expiry monitors: read the registry's record over RDAP (WHOIS for registries without RDAP), warn inside a window (30 days by default) and go down when a registration lapses; registries that publish no date, or can't be reached, make runs inconclusive rather than down.
- Third-party status readers beyond Statuspage: status.io pages (GitLab and others), the AWS Health Dashboard, Google Cloud, Azure, Slack and Stripe, recognised from the address and narrowable to a service and region. Older probes aren't assigned these checks.
- Status badges (page, component and 90-day uptime SVGs), an embeddable status card for iframes, and `embed.js`, a corner notice for other sites during incidents and maintenance; snippets with live previews in each page's settings.
- Postmortems: a Markdown write-up on a resolved incident, drafted privately and published to its public page and the Statuspage API (`status: postmortem`, `postmortem_body`).
- Recurring maintenance: daily, weekly or monthly windows in any timezone, announced ahead of time as ordinary scheduled maintenance (each window once, across restarts and leader changes).
- Slack, Microsoft Teams and webhook subscriptions from the same sign-up form, confirmed by a link posted to the channel first; addresses must be HTTPS on the services' own webhook hosts and are posted to under the network policy.
- Components and groups share one order: components can sit above, between or below groups (a migration keeps existing pages as they were). The Subscribers screen picks a status page; each page has its own subscribers.
- The status page is neo-brutalist: a full-width status band, cards and buttons with hard offset shadows, and daily bars split by time spent in each status.
- Audience-specific components: a component can be limited to identity-provider groups. Only signed-in members (and admins) see it and its incidents, with responses never shared by caches; anonymous visitors, feeds, the Statuspage API, badges and subscriber messages never do.
- On-call rotations: people take turns, handing over every day, week or two weeks at a local time, with overrides; an "On-call rotation" alert channel emails whoever is on call when an alert goes out.
- Static copies in S3-compatible storage (AWS S3, Cloudflare R2, Backblaze B2, MinIO), signed with SigV4: the page, history, incidents, feeds, the Statuspage API and their assets, rendered by yasp itself and re-uploaded when they change.
- Incident severity can be changed with any update.
- SAML 2.0 sign-in (the `saml` build feature and the `yasp-saml` Docker image), alongside or instead of OIDC: signed responses verified with libxmlsec1 (SHA-256 or stronger), audience, recipient, validity and request binding checked, groups mapped to roles. See `docs/saml.md`.
- New monitors report within a minute: the first run's jitter is capped at 60 seconds.
- Per-region views: the response-time chart switches between probes, alerts name the regions that see the problem, components can show a "Show regions" strip on the status page, and the Probes screen has a grid of what each region sees. Probes can be renamed and their location (the region label) edited from the dashboard; locations are trimmed and limited to 80 characters everywhere.
- Live overview: monitors sorted by trouble with 24-hour sparklines, uptime and average latency (aggregated in SQL), fleet KPIs, refreshed every 10 s while the tab is visible. Pages stay fully usable without JavaScript.
- Certificate monitoring: every HTTPS monitor records its certificate's expiry and turns degraded inside a warning window (14 days by default); the monitor page shows the days left.
- New check types: SSL certificate (verified handshake on any port), DNS record (any type, system or custom resolver, expected values) and ping (ICMP, with capability detection: a probe only advertises it when it can open a ping socket, and the dashboard explains how to enable it).
- Default branding: the yasp logo, in light and dark variants, on pages without a logo of their own and in the dashboard.
- The demo seeds 30 days of synthetic check results so charts have something to show.

- Cargo workspace scaffold, with crates for the command center, probe, engine, DB, web, notifications, checks, protocol, model and crypto.
- `yasp-db`: SQLite/Postgres connection defaults, locked all-or-nothing migrations with a newer-schema guard, the first migration (`meta`, `leader_lease`), and the single-active-instance lease.
- `yasp migrate` and `yasp version` commands.
- CI: fmt, clippy, tests on SQLite and Postgres 15/17, cargo-deny, and a probe dependency guard.
- `yasp-model`: typed UUIDv7 ids, the status vocabulary (Statuspage-compatible strings), check specs for HTTP/TCP/DNS/ICMP/TLS with validation, run schedules, damping thresholds and quorum rules.
- `yasp-proto`: probe protocol v1 messages, limits and headers, golden wire-format tests, and NTP-style clock-offset estimation.
- `yasp-engine`: pure state engine covering per-probe damping, freshness and late-result handling, multi-probe quorum, component status precedence, the page banner, and uptime/bar maths. It has a scenario DSL (`tests/scenarios/*.scn`) and property tests.
- `yasp-db`: the core schema (32 tables for settings, identity, probes, monitors, engine state, components, pages, incidents and the outbox), with per-backend schema snapshots, plus repositories for probes, monitors, components, engine state and intervals, check results (deduplicated by probe and seq) and outbox events. Multi-statement writes are atomic and nest inside callers' transactions.
- `yasp-crypto`: a keyring with per-purpose HKDF subkeys, XChaCha20-Poly1305 envelopes bound to their row and purpose, a key-check value, truncatable MACs, random prefixed tokens and SHA-256 credential hashing.
- Encryption at rest: a `secrets` repository with key rotation and a startup key check. Sensitive HTTP check headers are encrypted, blanked in stored specs, and revealed only for probe assignments.
- `yasp keys generate`.
- `yasp serve`: loads config from `yasp.toml` plus `YASP_*` env (unknown keys rejected, secrets redacted), migrates, verifies the encryption key, holds or waits for the leader lease (a standby serves read-only and takes over on release or expiry), and shuts down gracefully on SIGTERM.
- `/healthz`, `/readyz` (database and leader status) and `/metrics` (OpenMetrics, optional bearer token, per-route latency).
- `yasp check-config`.
- Dashboard sign-in with OpenID Connect: Authorization Code + PKCE, ID-token verification with an RS256/ES256/EdDSA allowlist, lazy cached discovery (an IdP outage doesn't block startup), role mapping from a claim, verified-email or claim bootstrap admins, and local grants. Sessions store only a hash of the cookie (12 h idle, 7 days absolute). Unsafe dashboard requests need same-origin evidence plus a per-session CSRF token. `__Host-` cookies are used over HTTPS.
- `yasp admin grant|revoke|list` for lockout recovery.
- Outbound HTTPS uses rustls with the `ring` provider only (shared with sqlx); aws-lc-rs is not in the build.
- `yasp-checks`: HTTP and TCP checks with retries, a degraded threshold, and inconclusive results when the probe's own network is down (local errors or dead canaries). They use fresh connections and fresh DNS every run, and a connect-time network policy denies private, loopback, link-local and metadata addresses by default, covering IP literals, DNS answers and every redirect hop.
- `yasp-probe` scheduler: stable per-monitor jitter, drift-free intervals, an expedited 20 s recheck after a failure, and assignment reconciliation that keeps unchanged monitors on their rhythm.
- Probe protocol v1, end to end. Center side:
  - `/probe/v1` enroll (single-use 24 h tokens), bearer credentials stored as hashes, protocol gating (426), and a server-time header;
  - long-poll assignments (capability-filtered, secrets revealed in memory only);
  - result ingest with clock-offset correction, late flags and seq dedupe.
- Probe side: the agent enrolls once (credential file 0600), reports clock offset and capabilities, queues results with gap markers, uploads with backoff, flushes on shutdown, and exits on revocation. Seqs keep increasing across restarts. The optimised probe binary is about 4 MB.
- The embedded local probe runs on the leader using the same code paths.
- `yasp probe create|token|revoke|list`.
- Engine actor (leader only): reads stored results past a persisted cursor and applies them to the pure engine, with probe online/offline status and a 2-minute startup grace. In one transaction per step it persists probe tracks, monitor transitions, component status (with overrides, open incidents and maintenance) and interval rows, plus `monitor.down|recovered|degraded` outbox events. New or re-assigned monitors are picked up as soon as their first result arrives.
- Heartbeat monitors: each gets a 128-bit token (hashed for lookup, encrypted for display, rotatable). `GET|POST|HEAD /hb/{token}` records a ping and `/hb/{token}/fail` a failure, limited to 1/s per token. The engine records a missed window (period + grace) as `down`, and doesn't count misses until one period after startup.
- Public status page (default page). It shows:
  - the banner, then components with current status (glyph plus text), 90-day bars in the page timezone, and floored uptime;
  - active incidents, maintenance and the past 7 days.

  Pages:
  - incident permalinks, monthly history, and per-component day pages that every bar links to, so it all works without JavaScript;
  - Markdown sanitised (ammonia);
  - strong ETags with 304s, and security headers (CSP, nosniff, referrer and permissions policies, COOP) on every response;
  - 20 components with 90 days of history come to about 4 KB brotli.
- Incidents and maintenance repository: drafts, publishing, the update timeline, edits without re-notifying, backfills, incident-scoped component status, and outbox events with rendered snapshots. Maintenance starts and completes on schedule.
- Dashboard (`/admin`): server-rendered forms that work without JavaScript, with role gating (viewer, editor, admin). It covers:
  - an overview;
  - monitors: HTTP/TCP/heartbeat forms, encrypted secret headers that stay blank when kept, probe assignment, recent results, and heartbeat ping URLs with rotation;
  - components with monitor links;
  - incidents: composer with per-component status, drafts and publishing, timeline updates;
  - maintenance scheduling in any timezone;
  - probes: enrollment token with copy-paste commands, network allowlist, revocation.
- Debug builds keep line tables only (dependencies have no debug info), which shrinks `target/` from about 60 GB to about 4 GB.
- Operator alerts. Outbox events fan out to deliveries (idempotent; muted during maintenance; `degraded` alerts are opt-in). Workers claim with the portable single-statement claim and retry with exponential backoff and jitter (8 attempts or 24 h; `Retry-After` honoured). 4xx, SMTP 5xx and network-policy refusals are permanent, and stale claims are requeued.
  - Webhooks are signed (`Yasp-Signature: t=…,v1=HMAC-SHA256`) and sent through the network policy (`server.outbound_allow` opens private targets).
  - Email goes over SMTP (lettre, rustls/ring, STARTTLS required).
  - Dashboard: alert channels with "send test", SMTP settings with a test email, per-monitor channel selection, and a send log with retry.
- Tech-brutalist redesign of the status page and dashboard, light and dark only.
  - Status page: a full-bleed, signal-coloured status block with very large type; exposed-grid component rows with barcode-dense 90-day bars; a coloured square plus a word for every status; incident logs with timestamps in a ruled gutter; overall 90-day uptime in the header.
  - Dashboard: an ink sidebar, a key-figures strip on each page, thick-ruled tables, and rectangular controls that invert on hover.
- Branding: page name, description, timezone, accent colour (links, focus, top stripe) and logo upload (PNG/JPEG/WebP/GIF/SVG up to 512 KB, type checked by content, SVG served sandboxed). Logos are stored in the database, so backups are complete.
- Atom and RSS feeds (site-wide and per component) with stable `tag:` entry IDs.
- Docker images (static musl, distroless, non-root; about 24 MB and 6.5 MB), a compose demo, systemd units, and a tag-triggered release workflow (amd64/arm64 binaries, SHA256SUMS, GHCR images).
- `yasp demo-seed`, and `cargo xtask dev-idp` (local OIDC provider, development only).

- **Subscribers.** Visitors choose "Get updates" on the status page and subscribe by email (with a confirmation link) or with browser notifications (Web Push, no email needed), to the whole page or to chosen components. Every email has a one-click unsubscribe (RFC 8058) and a link to change what you follow; mails about one incident thread together. The form limits sign-ups per network, has a hidden field that catches bots, sends at most three mails per address a day, and never reveals who is subscribed. Unconfirmed addresses are deleted after 48 hours, and an address that fails three times in a row is paused until an admin resumes it.
- **Undo before subscribers hear about it.** Subscriber notifications wait 30 seconds (configurable, 0 to 120). The incident page shows "Notifying N subscribers in 25 s · Undo".
- **Subscribers dashboard page**: counts, search, CSV export, removal, and the subscription settings.
- **Automatic incidents.** When monitors find a component down, yasp drafts an incident (or publishes it, per component). Outages that start within 10 minutes share one incident, a component failing again within 30 minutes reopens it, and once everything has been fine for two minutes it resolves itself. A draft that recovers before anyone publishes it is dropped. Once a person posts an update, people decide when it's over.
- **Set a component's status by hand** for 1 hour, 4 hours, 24 hours or until cleared, with a reason. It wins over monitors, incidents and maintenance, and the component shows "Manual" in the dashboard.
- **Incident and maintenance templates**: save the messages you post often and start the composer from one with a click.
- **Component groups**: headings on the status page with the combined status of their components. A group can start collapsed and opens by itself while something in it is wrong.
- **Private status pages**: only people who can sign in to the dashboard see them; feeds and subscriptions are off while private.
- **Light and dark switch** on the status page and in the dashboard (light, dark, or follow the system), remembered per browser, with no flash on load.
- **Redesigned dashboard**: icons throughout; custom inputs, selects, switches, checkboxes and segmented choices; modals for quick forms and confirmations; toasts; a command palette (Ctrl/⌘ K or /) to jump to any page, monitor or component; keyboard shortcuts (press ?); copy buttons on tokens and URLs; filters on long lists; empty states that say what to do next.
- Drafts can be deleted.
- **Drag-and-drop layout** on the Components page: drag components to reorder them or move them between groups, and drag group headings to reorder groups. The arrow keys on a row's handle do the same. The status page follows the order.
- **Public response-time chart**, per component (off by default): 24 hours of how fast its monitors answer, with hover details. Monitor names and addresses stay private.
- **Search and sharing settings**: show or hide the page in search results, a custom title, the description, a link-preview image and a favicon, with live previews of the search result and the shared-link card. The page now has Open Graph and Twitter tags, a canonical link, `robots.txt` and `sitemap.xml`.
- **More modals**: adding and editing monitors (including switching the monitor type), adding components, alert channels, email settings, templates, and editing a posted update (shown as edited; nobody is notified again).
- Components show a warning in the dashboard when none of their monitors are reporting, and the monitor list shows each monitor's live state.

### Changed
- A check's reported duration is now its final attempt, so retry waits never count as response time.
- Statuses read as words ("Major outage") everywhere in the dashboard.
- The dashboard stylesheet and scripts are separate cached files instead of being inlined in every page.
- The status page uses spacing instead of rules between components and groups, and the colour key moved below the list.
- Bar and chart tooltips are one shared popover that stays put while the page scrolls and glides between bars.

[Unreleased]: https://github.com/yasp-dev/yasp/compare/v0.1.4...HEAD
[0.1.4]: https://github.com/yasp-dev/yasp/compare/v0.1.3...v0.1.4
[0.1.3]: https://github.com/yasp-dev/yasp/compare/v0.1.2...v0.1.3
[0.1.2]: https://github.com/yasp-dev/yasp/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/yasp-dev/yasp/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/yasp-dev/yasp/releases/tag/v0.1.0

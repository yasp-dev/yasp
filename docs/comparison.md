# How yasp compares

yasp sits between two kinds of tools: **uptime monitors** (Uptime Kuma, Gatus, Upptime), which
check your services and show the result, and **status page products** (Atlassian Statuspage,
Cachet), which are for telling people about incidents. yasp does both in one install.

This table was put together in November 2026 from each project's own documentation. Projects
change, so if something here is out of date, please open an issue or a pull request.

## At a glance

|  | yasp | Uptime Kuma | Gatus | Upptime | Cachet | Atlassian Statuspage |
|---|---|---|---|---|---|---|
| **Hosting** | Self-hosted | Self-hosted | Self-hosted | GitHub Actions + Pages | Self-hosted | Hosted (SaaS) |
| **Built with** | Rust, one binary | Node.js | Go, one binary | GitHub Actions | PHP (Laravel) | — |
| **Database** | SQLite or Postgres | SQLite or MariaDB | Memory, SQLite or Postgres | Git repository | MySQL, Postgres or SQLite | — |
| **How you set it up** | Web dashboard, API, Terraform | Web dashboard | YAML file | YAML file | Web dashboard, API | Web dashboard, API, Terraform |
| **Built-in monitoring** | ✓ | ✓ | ✓ | ✓ (every 5 min at best) | ✗ | ✗ (integrations drive components) |
| **Checks from several locations** | ✓ remote probes | ✗ | ✗ | ✗ | — | — |
| **Probes inside private networks** | ✓ outbound-only probes | ✗ | ✗ | ✗ | — | — |
| **Incidents with update timelines** | ✓ | Partial (a banner on a page) | Partial (announcements) | ✓ (GitHub issues) | ✓ | ✓ |
| **Scheduled maintenance** | ✓ incl. recurring | ✓ | Partial (maintenance windows) | ✗ | ✓ | ✓ |
| **Postmortems** | ✓ | ✗ | ✗ | ✗ | ✗ | ✓ |
| **Subscribers** | Email, browser push, Slack, Teams, webhook | ✗ | ✗ | ✗ | Email | Email, SMS, Slack, Teams, webhook |
| **Several status pages** | ✓ | ✓ | ✗ | ✗ | ✗ | ✓ (paid per page) |
| **Private pages** | ✓ SSO groups, email link, password, IP allowlist | ✗ | Whole instance only | ✗ | Partial | ✓ (paid plans) |
| **Per-audience components** | ✓ | ✗ | ✗ | ✗ | ✗ | ✓ (from $300/month) |
| **Custom domains** | ✓ with automatic HTTPS | ✓ | ✓ | ✓ | ✓ | ✓ |
| **Team sign-in** | OIDC, SAML, email links; roles; SCIM | One user | OIDC or basic auth, no roles | GitHub | Users and API keys | Atlassian accounts, SSO with Guard |
| **Alerting** | 9 channels, escalation, on-call rotations | 90+ notification services | 30+ alerting providers | GitHub issues and notifications | — | Via Opsgenie |
| **Alerts from Prometheus, Grafana, Datadog…** | ✓ | ✗ | ✗ | ✗ | ✗ | ✓ |
| **Statuspage-compatible API** | ✓ | ✗ | ✗ | ✗ | ✗ | — |
| **Audit log** | ✓ | ✗ | ✗ | Git history | ✗ | ✓ (higher plans) |
| **High availability** | ✓ active/standby on Postgres | ✗ | ✗ | GitHub's | Your own setup | Atlassian's |
| **Static fallback when the server is down** | ✓ S3, R2, B2, MinIO | ✗ | ✗ | Always static | ✗ | — |
| **Licence** | Apache-2.0 | MIT | Apache-2.0 | MIT | BSD-3-Clause | Proprietary |

## Monitor types

|  | yasp | Uptime Kuma | Gatus | Upptime |
|---|---|---|---|---|
| HTTP(S), keyword and status checks | ✓ | ✓ | ✓ | ✓ |
| TCP port | ✓ | ✓ | ✓ | ✓ |
| Ping | ✓ | ✓ | ✓ | ✓ |
| DNS | ✓ | ✓ | ✓ | ✗ |
| TLS certificate expiry | ✓ | ✓ | ✓ | ✗ |
| Domain registration expiry | ✓ | ✗ | ✓ | ✗ |
| Databases | Postgres, MySQL, Redis (no credentials needed) | Many, with credentials | ✗ | ✗ |
| Mail server (SMTP, STARTTLS) | ✓ | ✓ | STARTTLS | ✗ |
| Processes on a host | ✓ via a probe | ✗ | ✗ | ✗ |
| Docker containers | ✗ | ✓ | ✗ | ✗ |
| gRPC, WebSocket, SSH, UDP | ✗ | Partial | ✓ | ✗ |
| Heartbeats from cron jobs | ✓ | ✓ (push) | ✓ (external endpoints) | ✗ |
| Other companies' status pages | ✓ | ✗ | ✗ | ✗ |
| Run a check once before saving | ✓ from any probe | ✗ | ✗ | ✗ |

## When something else is the better choice

- **Uptime Kuma** if you want a monitor for yourself with a status page on the side. It's
  mature, has the biggest community, and connects to almost every notification service.
- **Gatus** if your setup lives in Git and you want monitoring defined in YAML next to the
  rest of it, with conditions on response bodies, gRPC or SSH.
- **Upptime** if you want no server at all and checks every five minutes are enough.
- **Atlassian Statuspage** if you don't want to run anything yourself, need SMS to
  subscribers, or already use Opsgenie and Jira.

yasp is new: 0.1.0 came out in November 2026. Its community is small, it doesn't send SMS, and
its release binaries are for Linux (x86_64 and aarch64; the images also run wherever Docker
does).

## Moving to yasp

- **From Statuspage:** import your subscribers from Statuspage's CSV export (**Subscribers →
  Import**). Integrations that read Statuspage's `/api/v2` JSON keep working against yasp.
- **From Uptime Kuma or Gatus:** recreate your monitors in the dashboard, or write them once
  with the [Terraform provider](../integrations/terraform-provider-yasp) or a config import. Point your existing
  Prometheus or Grafana alerts at an [alert monitor](alerts.md) to keep them driving
  components.

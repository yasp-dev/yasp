# Terraform / OpenTofu provider for yasp

Manage yasp monitors and components as code, through yasp's REST API v1.

```hcl
provider "yasp" {
  url   = "https://status.example.com" # or YASP_URL
  token = var.yasp_token               # or YASP_TOKEN: an editor or admin API token
}

resource "yasp_monitor" "api" {
  name  = "API health"
  check = jsonencode({ kind = "http", url = "https://api.example.com/health" })
}

resource "yasp_component" "api" {
  name     = "API"
  monitors = [yasp_monitor.api.id]
}
```

More in [examples/main.tf](examples/main.tf).

## Resources

| Resource | What it manages |
|---|---|
| `yasp_monitor` | A check (`http`, `tcp`, `dns`, `icmp`, `tls`, `statuspage`, `domain`, `process`, `smtp`, `database`, or `kind = "heartbeat"`), its schedule, thresholds, quorum and probes. `check` is JSON with the same fields as the API; defaults the server fills in don't show up as changes. |
| `yasp_component` | A status-page row: name, description, the monitors that decide its status, how they combine, auto-incidents, uptime and response-time display, and an SLA target. |

Both import by id: `tofu import yasp_monitor.api 01a2…`.

Status pages, groups, alert channels and templates aren't resources yet; use `yasp config export|import` for those.

## Developing

```sh
go build -o terraform-provider-yasp .
go test ./...
# against a running server (creates and deletes a monitor and a component):
YASP_URL=http://localhost:8080 YASP_TOKEN=yasp_api_… go test -run Live ./internal/provider/
```

To try a local build, point Terraform or OpenTofu at it with a `dev_overrides` block in `~/.terraformrc` (`"yasp-dev/yasp" = "/path/to/the/directory"`).

Publishing to the Terraform and OpenTofu registries needs this module in its own repository named `terraform-provider-yasp`, released with GoReleaser and a GPG key.

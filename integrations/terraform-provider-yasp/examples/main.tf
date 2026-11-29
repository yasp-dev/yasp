terraform {
  required_providers {
    yasp = {
      source = "akshit-wtf/yasp"
    }
  }
}

# url and token can also come from YASP_URL and YASP_TOKEN
provider "yasp" {
  url = "https://status.example.com"
}

resource "yasp_monitor" "api" {
  name       = "API health"
  interval_s = 60
  check = jsonencode({
    kind = "http"
    url  = "https://api.example.com/health"
  })
}

resource "yasp_monitor" "db" {
  name = "Database port"
  check = jsonencode({
    kind = "tcp"
    host = "db.internal.example.com"
    port = 5432
  })
  quorum = "n:2"
}

resource "yasp_monitor" "nightly_backup" {
  name       = "Nightly backup"
  kind       = "heartbeat"
  interval_s = 86400
}

resource "yasp_component" "api" {
  name        = "API"
  description = "REST and GraphQL"
  monitors    = [yasp_monitor.api.id, yasp_monitor.db.id]
  sla_target  = 99.95
}

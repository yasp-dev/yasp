# Contributing to yasp

Thanks for your interest! yasp aims to stay **small**: a passive status grid, solid monitoring and notifications. Before starting on a feature, please open an issue so we can agree it fits.

## Ground rules

- **Both databases are first-class.** Every change that touches persistence must pass the suite on SQLite **and** Postgres (see the README). Never write raw SQL outside a tested `match backend` block in `yasp-db`.
- **Migrations are forward-only.** Never edit a migration that has been released; add a new one.
- **The engine stays pure.** `yasp-engine` takes no IO, no tokio and no clock reads. Time is passed in.
- **The probe stays tiny.** `yasp-probe` must never depend on `yasp-db`, `yasp-web`, `yasp-notify`, a database or mail library, or templating; CI enforces this.
- **Public strings are translated.** Text on public pages goes through the `t` filter, with an entry in every `crates/yasp-web/locales/*.txt`; a test fails on missing or unused keys.
- **Secrets never reach logs, API responses or exports in clear text.**

## Workflow

1. Fork the repository and create a branch.
2. Run `cargo fmt`, `cargo clippy --workspace --all-targets -- -D warnings`, and the tests on both databases.
3. Add a line to `CHANGELOG.md` under *Unreleased*.
4. Open a pull request that describes the change and how you tested it.

## Developer Certificate of Origin

Contributions are accepted under the [DCO](https://developercertificate.org/). Sign off each commit with `git commit -s`, which adds a `Signed-off-by:` line certifying that you wrote the change or have the right to submit it under the project's licence (Apache-2.0).

## Code of conduct

Participation is governed by [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

//! `yasp-theme`: check, build and start yasp status page themes.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "yasp-theme",
    version,
    about = "Check, build and start yasp status page themes"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run every check in the theme specification and list the problems
    Check {
        /// The theme folder
        dir: PathBuf,
    },
    /// Check, then write the rewritten theme: theme.css plus its renamed assets
    Build {
        /// The theme folder
        dir: PathBuf,
        /// Where to write the built theme
        #[arg(long)]
        out: PathBuf,
        /// The URL the theme's files will be served from
        #[arg(long, default_value = "/themes/<id>/<version>")]
        url_prefix: String,
    },
    /// Start a new theme folder from a template
    New {
        /// The theme's id, which is also its folder name
        id: String,
    },
}

fn main() -> ExitCode {
    match Cli::parse().cmd {
        Cmd::Check { dir } => match load(&dir) {
            Ok(src) => report(&yasp_theme::check(&src), &dir),
            Err(code) => code,
        },
        Cmd::Build {
            dir,
            out,
            url_prefix,
        } => {
            let src = match load(&dir) {
                Ok(s) => s,
                Err(code) => return code,
            };
            let version = std::fs::read_to_string(dir.join("theme.toml"))
                .ok()
                .and_then(|t| t.parse::<toml::Table>().ok())
                .and_then(|t| t.get("version").and_then(|v| v.as_str()).map(str::to_owned))
                .unwrap_or_default();
            let prefix = url_prefix
                .replace("<id>", &src.id)
                .replace("<version>", &version);
            match yasp_theme::build(&src, &prefix) {
                Ok(built) => {
                    if let Err(e) = write(&out, &built) {
                        eprintln!("couldn't write {}: {e}", out.display());
                        return ExitCode::FAILURE;
                    }
                    println!(
                        "built {} {} into {} ({} bytes of CSS, {} files)",
                        built.id,
                        built.manifest.version,
                        out.display(),
                        built.css.len(),
                        built.files.len()
                    );
                    ExitCode::SUCCESS
                }
                Err(problems) => report(&problems, &dir),
            }
        }
        Cmd::New { id } => new(&id),
    }
}

fn load(dir: &Path) -> Result<yasp_theme::Source, ExitCode> {
    yasp_theme::Source::read_dir(dir).map_err(|e| {
        eprintln!("couldn't read {}: {e}", dir.display());
        ExitCode::FAILURE
    })
}

fn report(problems: &[yasp_theme::Problem], dir: &Path) -> ExitCode {
    if problems.is_empty() {
        println!("{}: no problems", dir.display());
        return ExitCode::SUCCESS;
    }
    for p in problems {
        println!("{}/{p}", dir.display());
    }
    println!(
        "\n{} problem(s). Rules: {}",
        problems.len(),
        yasp_theme::SPEC_URL
    );
    ExitCode::FAILURE
}

fn write(out: &Path, built: &yasp_theme::Built) -> std::io::Result<()> {
    std::fs::create_dir_all(out)?;
    std::fs::write(out.join("theme.css"), &built.css)?;
    for f in &built.files {
        std::fs::write(out.join(&f.name), &f.bytes)?;
    }
    Ok(())
}

fn new(id: &str) -> ExitCode {
    let dir = PathBuf::from(id);
    if dir.exists() {
        eprintln!("{id} already exists");
        return ExitCode::FAILURE;
    }
    let toml = format!(
        r##"engine = "1.0"
name = "{id}"
version = "0.1.0"
description = ""
authors = ["Your name"]
licence = "MIT"
modes = ["light", "dark"]

[layout]
banner = "block"
components = "rows"

[tokens]
paper = "#F6F5F0"
surface = "#FFFFFF"
ink = "#161616"
ink-muted = "#55554F"
font-display = "system-sans"
font-body = "system-sans"
radius = "8px"

[tokens.dark]
paper = "#1A1A18"
surface = "#262624"
ink = "#F2F1EC"
ink-muted = "#A8A79F"
"##
    );
    let css = "/* Optional: styling beyond tokens and layout. Selectors start from a part, such as\n   .y-banner or .y-card. See the specification, section 6. */\n";
    let res = std::fs::create_dir_all(dir.join("assets"))
        .and_then(|()| std::fs::write(dir.join("theme.toml"), toml))
        .and_then(|()| std::fs::write(dir.join("theme.css"), css));
    if let Err(e) = res {
        eprintln!("couldn't create {id}: {e}");
        return ExitCode::FAILURE;
    }
    println!("created {id}/ — edit theme.toml, then run `yasp-theme check {id}`");
    ExitCode::SUCCESS
}

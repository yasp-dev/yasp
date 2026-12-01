//! Validates and builds yasp status page themes.
//!
//! This crate is the reference implementation of the theme specification
//! (<https://github.com/yasp-dev/themes/blob/main/SPEC.md>). yasp uses it for its built-in
//! themes at compile time and for every theme it installs; the `yasp-theme` command uses it for
//! theme authors and for the themes repository's CI.
//!
//! A theme is never used as its author wrote it: [`build`] parses every file, rejects anything
//! the specification doesn't allow, and writes the result back out from the parsed form.

mod assets;
mod colour;
mod css;
mod manifest;
mod tokens;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::Path;

pub use manifest::{Layout, Manifest, Mode};
pub use tokens::{DEFAULTS_DARK, DEFAULTS_LIGHT};

/// The engine version this crate implements (`MAJOR`, `MINOR`).
pub const ENGINE: (u32, u32) = (1, 0);

/// Where the specification lives; problems link to its sections.
pub const SPEC_URL: &str = "https://github.com/yasp-dev/themes/blob/main/SPEC.md";

/// One thing wrong with a theme.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    /// The file it's in, relative to the theme folder.
    pub file: String,
    /// 1-based line, when known.
    pub line: Option<u32>,
    /// The section of the specification it breaks, such as `6.1`.
    pub rule: &'static str,
    pub message: String,
}

impl Problem {
    pub(crate) fn new(
        file: &str,
        line: Option<u32>,
        rule: &'static str,
        message: impl Into<String>,
    ) -> Self {
        Self {
            file: file.to_owned(),
            line,
            rule,
            message: message.into(),
        }
    }
}

impl fmt::Display for Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.line {
            Some(l) => write!(
                f,
                "{}:{l}: {} (spec {})",
                self.file, self.message, self.rule
            ),
            None => write!(f, "{}: {} (spec {})", self.file, self.message, self.rule),
        }
    }
}

/// A file of a built theme.
#[derive(Debug, Clone)]
pub struct BuiltFile {
    /// Its name once installed: the original stem plus its content hash.
    pub name: String,
    pub content_type: &'static str,
    pub bytes: Vec<u8>,
}

/// A theme that passed every check, rewritten and ready to serve.
#[derive(Debug, Clone)]
pub struct Built {
    pub id: String,
    pub manifest: Manifest,
    /// The complete stylesheet: token and variable blocks, font declarations, then the
    /// theme's rules, all regenerated from their parsed form.
    pub css: String,
    pub files: Vec<BuiltFile>,
}

/// A theme's source files, read from a folder or an archive.
#[derive(Debug, Clone, Default)]
pub struct Source {
    /// The folder name, which is the theme's id.
    pub id: String,
    /// Paths relative to the theme folder (`theme.toml`, `assets/x.woff2`) and their bytes.
    pub files: BTreeMap<String, Vec<u8>>,
}

impl Source {
    /// Reads a theme folder. Only the files a theme may contain are read; anything else is
    /// reported by [`build`].
    ///
    /// # Errors
    /// When the folder can't be read.
    pub fn read_dir(dir: &Path) -> std::io::Result<Self> {
        let id = dir
            .canonicalize()?
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let mut files = BTreeMap::new();
        read_into(dir, "", &mut files)?;
        Ok(Self { id, files })
    }
}

fn read_into(dir: &Path, prefix: &str, out: &mut BTreeMap<String, Vec<u8>>) -> std::io::Result<()> {
    let mut entries: Vec<_> = std::fs::read_dir(dir)?.collect::<Result<_, _>>()?;
    entries.sort_by_key(std::fs::DirEntry::file_name);
    for e in entries {
        let name = e.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') {
            continue;
        }
        let ty = e.file_type()?;
        let rel = format!("{prefix}{name}");
        if ty.is_dir() {
            read_into(&e.path(), &format!("{rel}/"), out)?;
        } else if ty.is_file() {
            out.insert(rel, std::fs::read(e.path())?);
        }
        // links are skipped on purpose: a theme can't point outside its folder
    }
    Ok(())
}

/// Checks a theme without producing output. Same checks as [`build`].
#[must_use]
pub fn check(src: &Source) -> Vec<Problem> {
    match build(src, "/themes/check") {
        Ok(_) => Vec::new(),
        Err(p) => p,
    }
}

/// Validates a theme and writes it back out. `url_prefix` is where its files will be served
/// (`/themes/aurora/1.2.0`); asset URLs in the stylesheet are rewritten to it.
///
/// # Errors
/// Every problem found, in file order. A theme with any problem is rejected as a whole.
pub fn build(src: &Source, url_prefix: &str) -> Result<Built, Vec<Problem>> {
    let mut problems = Vec::new();
    manifest::check_id(&src.id, &mut problems);

    for name in src.files.keys() {
        let allowed = matches!(
            name.as_str(),
            "theme.toml" | "theme.css" | "LICENSE" | "README.md"
        ) || name
            .strip_prefix("assets/")
            .is_some_and(|f| !f.contains('/'));
        if !allowed {
            problems.push(Problem::new(name, None, "2", "a theme may contain only theme.toml, theme.css, LICENSE, README.md and files directly in assets/"));
        }
    }

    let Some(toml_bytes) = src.files.get("theme.toml") else {
        problems.push(Problem::new(
            "theme.toml",
            None,
            "2",
            "every theme needs a theme.toml",
        ));
        return Err(problems);
    };
    let Some(m) = manifest::parse(toml_bytes, &mut problems) else {
        return Err(problems);
    };

    // assets: check and rewrite each one, and remember where it will be served
    let prefix = url_prefix.trim_end_matches('/');
    let mut files = Vec::new();
    let mut urls = BTreeMap::new();
    let mut total = 0usize;
    let font_files: BTreeSet<&str> = m
        .fonts
        .values()
        .flatten()
        .map(|f| f.file.as_str())
        .collect();
    for (name, bytes) in src.files.iter().filter(|(n, _)| n.starts_with("assets/")) {
        let is_font = font_files.contains(name.as_str());
        if let Some(f) = assets::check(name, bytes, is_font, &mut problems) {
            total += f.bytes.len();
            urls.insert(name.clone(), format!("{prefix}/{}", f.name));
            files.push(f);
        }
    }
    if total > assets::TOTAL_LIMIT {
        problems.push(Problem::new(
            "assets/",
            None,
            "7",
            format!(
                "assets add up to {} KB; the limit is {} KB",
                total / 1024,
                assets::TOTAL_LIMIT / 1024
            ),
        ));
    }

    let root = tokens::root_css(&m, &urls, &mut problems);
    let fonts = manifest::font_faces(&m, &urls, &mut problems);
    let vars: BTreeSet<String> = m
        .vars_light
        .keys()
        .chain(m.vars_dark.keys())
        .cloned()
        .collect();
    let body = match src.files.get("theme.css") {
        None => String::new(),
        Some(bytes) => match std::str::from_utf8(bytes) {
            Ok(text) => css::rewrite(
                text,
                &css::Env {
                    file: "theme.css",
                    assets: &urls,
                    vars: &vars,
                },
                &mut problems,
            ),
            Err(_) => {
                problems.push(Problem::new("theme.css", None, "6", "not valid UTF-8"));
                String::new()
            }
        },
    };
    if body.len() > css::SIZE_LIMIT {
        problems.push(Problem::new(
            "theme.css",
            None,
            "6.5",
            format!(
                "{} KB after rewriting; the limit is {} KB",
                body.len() / 1024,
                css::SIZE_LIMIT / 1024
            ),
        ));
    }

    if !problems.is_empty() {
        return Err(problems);
    }
    Ok(Built {
        id: src.id.clone(),
        manifest: m,
        css: format!("{root}{fonts}{body}"),
        files,
    })
}

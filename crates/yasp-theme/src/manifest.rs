//! `theme.toml`: parsing and the checks in specification sections 2 and 3.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use serde::Deserialize;

use crate::Problem;

const FILE: &str = "theme.toml";

/// Font families yasp ships itself; themes may use them but not declare them again.
pub(crate) const BUNDLED_FAMILIES: [&str; 3] = ["Chakra Petch", "IBM Plex Sans", "IBM Plex Mono"];

/// Licences accepted for theme code, fonts and images (section 11.4).
const LICENCES: [&str; 11] = [
    "MIT",
    "Apache-2.0",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "ISC",
    "0BSD",
    "Zlib",
    "CC0-1.0",
    "CC-BY-4.0",
    "OFL-1.1",
    "Unlicense",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Light,
    Dark,
}

/// The layout options in section 5. `None` means the engine default.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Layout {
    pub width: Option<Width>,
    pub header: Option<Header>,
    pub banner: Option<Banner>,
    pub sections: Option<Vec<Section>>,
    pub components: Option<Components>,
    pub legend: Option<Legend>,
    pub footer: Option<Footer>,
}

macro_rules! choice {
    ($name:ident { $($variant:ident = $s:literal),+ }) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
        pub enum $name { $(#[serde(rename = $s)] $variant),+ }
        impl $name {
            #[must_use]
            pub const fn as_str(self) -> &'static str { match self { $(Self::$variant => $s),+ } }
        }
    };
}
choice!(Width { Narrow = "narrow", Default = "default", Wide = "wide" });
choice!(Header { Bar = "bar", Centered = "centered", Minimal = "minimal" });
choice!(Banner { Block = "block", Card = "card", Strip = "strip" });
choice!(Section { Maintenance = "maintenance", Components = "components", Metrics = "metrics", Recent = "recent" });
choice!(Components { Rows = "rows", Grid = "grid", Compact = "compact" });
choice!(Legend { Top = "top", Bottom = "bottom" });
choice!(Footer { Row = "row", Centered = "centered", Stacked = "stacked" });

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FontFile {
    pub file: String,
    pub weight: u16,
    #[serde(default = "normal")]
    pub style: String,
}

fn normal() -> String {
    "normal".into()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Raw {
    engine: String,
    name: String,
    version: String,
    description: String,
    authors: Vec<String>,
    licence: String,
    modes: Vec<Mode>,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    layout: Layout,
    #[serde(default)]
    fonts: BTreeMap<String, Vec<FontFile>>,
    #[serde(default)]
    tokens: toml::Table,
    #[serde(default)]
    vars: toml::Table,
}

/// A parsed, checked `theme.toml`.
#[derive(Debug, Clone)]
pub struct Manifest {
    pub engine: (u32, u32),
    pub name: String,
    pub version: String,
    pub description: String,
    pub authors: Vec<String>,
    pub licence: String,
    pub modes: Vec<Mode>,
    pub tags: Vec<String>,
    pub layout: Layout,
    pub fonts: BTreeMap<String, Vec<FontFile>>,
    /// Token values by name without the `--y-` prefix; `dark` holds dark-mode overrides.
    pub tokens_light: BTreeMap<String, String>,
    pub tokens_dark: BTreeMap<String, String>,
    /// The theme's own CSS variables, by name without `--`.
    pub vars_light: BTreeMap<String, String>,
    pub vars_dark: BTreeMap<String, String>,
}

/// Section 2: the id is the folder name.
pub(crate) fn check_id(id: &str, problems: &mut Vec<Problem>) {
    let ok = (3..=32).contains(&id.len())
        && id.starts_with(|c: char| c.is_ascii_lowercase())
        && id
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
    if !ok {
        problems.push(Problem::new(".", None, "2", format!("the folder name `{id}` is the theme's id: 3 to 32 lowercase letters, digits and hyphens, starting with a letter")));
    }
}

fn line_of(text: &str, offset: usize) -> u32 {
    u32::try_from(text[..offset.min(text.len())].matches('\n').count() + 1).unwrap_or(u32::MAX)
}

pub(crate) fn parse(bytes: &[u8], problems: &mut Vec<Problem>) -> Option<Manifest> {
    let Ok(text) = std::str::from_utf8(bytes) else {
        problems.push(Problem::new(FILE, None, "3", "not valid UTF-8"));
        return None;
    };
    let raw: Raw = match toml::from_str(text) {
        Ok(r) => r,
        Err(e) => {
            let line = e.span().map(|s| line_of(text, s.start));
            problems.push(Problem::new(FILE, line, "3", e.message().to_owned()));
            return None;
        }
    };
    let p = |problems: &mut Vec<Problem>, msg: String| {
        problems.push(Problem::new(FILE, None, "3", msg))
    };

    let engine = raw
        .engine
        .split_once('.')
        .and_then(|(a, b)| Some((a.parse().ok()?, b.parse().ok()?)));
    let engine = match engine {
        Some((maj, min)) if maj == crate::ENGINE.0 && min <= crate::ENGINE.1 => (maj, min),
        Some((maj, min)) => {
            problems.push(Problem::new(
                FILE,
                None,
                "14",
                format!(
                    "engine {maj}.{min} isn't supported; this validator implements {}.{}",
                    crate::ENGINE.0,
                    crate::ENGINE.1
                ),
            ));
            (maj, min)
        }
        None => {
            p(
                problems,
                format!("engine must look like \"1.0\", not `{}`", raw.engine),
            );
            (0, 0)
        }
    };
    if raw.name.trim().is_empty() || raw.name.chars().count() > 32 {
        p(problems, "name must be 1 to 32 characters".into());
    }
    if semver::Version::parse(&raw.version).is_err() {
        p(
            problems,
            format!(
                "version must be a semantic version like \"1.2.0\", not `{}`",
                raw.version
            ),
        );
    }
    if raw.description.chars().count() > 140 {
        p(
            problems,
            "description must be at most 140 characters".into(),
        );
    }
    if raw.authors.is_empty() || raw.authors.iter().any(|a| a.trim().is_empty()) {
        p(problems, "authors must list at least one name".into());
    }
    check_licence(&raw.licence, problems);
    if raw.modes.is_empty()
        || (raw.modes.len() == 2 && raw.modes[0] == raw.modes[1])
        || raw.modes.len() > 2
    {
        p(
            problems,
            "modes must be [\"light\"], [\"dark\"] or [\"light\", \"dark\"]".into(),
        );
    }
    if raw.tags.len() > 8
        || raw.tags.iter().any(|t| {
            t.is_empty()
                || t.len() > 24
                || !t
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        })
    {
        p(
            problems,
            "tags: at most 8, each 1 to 24 lowercase letters, digits and hyphens".into(),
        );
    }
    if let Some(s) = &raw.layout.sections {
        let mut sorted: Vec<_> = s.iter().map(|x| x.as_str()).collect();
        sorted.sort_unstable();
        if sorted != ["components", "maintenance", "metrics", "recent"] {
            problems.push(Problem::new(
                FILE,
                None,
                "5",
                "layout.sections must list maintenance, components, metrics and recent, each once",
            ));
        }
    }

    let mut files = 0;
    for (family, list) in &raw.fonts {
        if family.is_empty()
            || family.len() > 40
            || !family
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == ' ' || c == '-')
        {
            problems.push(Problem::new(
                FILE,
                None,
                "7",
                format!("font family `{family}`: 1 to 40 letters, digits, spaces and hyphens"),
            ));
        }
        if BUNDLED_FAMILIES
            .iter()
            .any(|b| b.eq_ignore_ascii_case(family))
        {
            problems.push(Problem::new(
                FILE,
                None,
                "7",
                format!("`{family}` ships with yasp; use it without declaring it"),
            ));
        }
        for f in list {
            files += 1;
            if !f.file.starts_with("assets/") || !f.file.ends_with(".woff2") {
                problems.push(Problem::new(
                    FILE,
                    None,
                    "7",
                    format!("font file `{}` must be a .woff2 in assets/", f.file),
                ));
            }
            if !(100..=900).contains(&f.weight) || f.weight % 100 != 0 {
                problems.push(Problem::new(
                    FILE,
                    None,
                    "7",
                    format!("font weight {} must be 100, 200 … 900", f.weight),
                ));
            }
            if f.style != "normal" && f.style != "italic" {
                problems.push(Problem::new(
                    FILE,
                    None,
                    "7",
                    format!("font style `{}` must be normal or italic", f.style),
                ));
            }
        }
    }
    if files > 8 {
        problems.push(Problem::new(
            FILE,
            None,
            "7",
            format!("{files} font files; the limit is 8"),
        ));
    }

    let (tokens_light, tokens_dark) = split_table(raw.tokens, "tokens", problems);
    let (vars_light, vars_dark) = split_table(raw.vars, "vars", problems);
    for name in vars_light.keys().chain(vars_dark.keys()) {
        let ok = !name.is_empty()
            && name.starts_with(|c: char| c.is_ascii_lowercase())
            && name
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
            && !name.starts_with("y-");
        if !ok {
            p(
                problems,
                format!(
                    "variable `{name}`: lowercase letters, digits and hyphens, starting with a letter, not starting with y-"
                ),
            );
        }
    }
    let m = Manifest {
        engine,
        name: raw.name,
        version: raw.version,
        description: raw.description,
        authors: raw.authors,
        licence: raw.licence,
        modes: raw.modes,
        tags: raw.tags,
        layout: raw.layout,
        fonts: raw.fonts,
        tokens_light,
        tokens_dark,
        vars_light,
        vars_dark,
    };
    crate::tokens::check(&m, problems);
    Some(m)
}

/// `[tokens]` / `[tokens.dark]` (or `[vars]`) → light and dark maps of strings.
fn split_table(
    t: toml::Table,
    what: &str,
    problems: &mut Vec<Problem>,
) -> (BTreeMap<String, String>, BTreeMap<String, String>) {
    let mut light = BTreeMap::new();
    let mut dark = BTreeMap::new();
    for (k, v) in t {
        match v {
            toml::Value::String(s) => {
                light.insert(k, s);
            }
            toml::Value::Table(d) if k == "dark" => {
                for (k, v) in d {
                    match v {
                        toml::Value::String(s) => {
                            dark.insert(k, s);
                        }
                        _ => problems.push(Problem::new(
                            FILE,
                            None,
                            "3",
                            format!("{what}.dark.{k} must be a string"),
                        )),
                    }
                }
            }
            _ => problems.push(Problem::new(
                FILE,
                None,
                "3",
                format!("{what}.{k} must be a string"),
            )),
        }
    }
    (light, dark)
}

/// A small SPDX check: identifiers from the accepted list joined by AND / OR, with brackets.
fn check_licence(expr: &str, problems: &mut Vec<Problem>) {
    let words: Vec<&str> = expr
        .split(|c: char| c.is_whitespace() || c == '(' || c == ')')
        .filter(|w| !w.is_empty())
        .collect();
    let ok = !words.is_empty()
        && words.iter().enumerate().all(|(i, w)| {
            if i % 2 == 1 {
                *w == "AND" || *w == "OR"
            } else {
                LICENCES.contains(w)
            }
        })
        && words.len() % 2 == 1;
    if !ok {
        problems.push(Problem::new(
            FILE,
            None,
            "11.4",
            format!(
                "licence `{expr}` must be an SPDX expression using {}",
                LICENCES.join(", ")
            ),
        ));
    }
}

/// `@font-face` rules for the families in `[fonts]`, pointing at their installed files.
pub(crate) fn font_faces(
    m: &Manifest,
    urls: &BTreeMap<String, String>,
    problems: &mut Vec<Problem>,
) -> String {
    let mut out = String::new();
    for (family, list) in &m.fonts {
        for f in list {
            let Some(url) = urls.get(&f.file) else {
                problems.push(Problem::new(
                    FILE,
                    None,
                    "7",
                    format!("font file `{}` is missing or was rejected", f.file),
                ));
                continue;
            };
            let _ = write!(
                out,
                "@font-face{{font-family:\"{family}\";font-weight:{};font-style:{};font-display:swap;src:url(\"{url}\") format(\"woff2\")}}",
                f.weight, f.style
            );
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn licences() {
        let mut p = Vec::new();
        for ok in ["MIT", "MIT OR Apache-2.0", "(MIT AND OFL-1.1)"] {
            check_licence(ok, &mut p);
        }
        assert!(p.is_empty(), "{p:?}");
        for bad in ["", "GPL-3.0", "MIT OR", "MIT WITH x"] {
            check_licence(bad, &mut p);
        }
        assert_eq!(p.len(), 4);
    }
}

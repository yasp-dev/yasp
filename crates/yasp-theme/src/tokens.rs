//! Design tokens (specification section 4) and the accessibility rules on them (section 8).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use cssparser::{Parser, Token};

use crate::Problem;
use crate::colour::{self, Rgba};
use crate::manifest::{BUNDLED_FAMILIES, Manifest, Mode};

const FILE: &str = "theme.toml";

#[derive(Clone, Copy)]
enum Kind {
    Colour,
    Font,
    /// A length between these many pixels (`rem` and `em` count as 16 px).
    Length(f64, f64),
    Choice(&'static [&'static str]),
    Shadow,
}

/// Every token, its type, and its range (section 4).
const TOKENS: &[(&str, Kind)] = &[
    ("paper", Kind::Colour),
    ("surface", Kind::Colour),
    ("surface-sunk", Kind::Colour),
    ("ink", Kind::Colour),
    ("ink-muted", Kind::Colour),
    ("line", Kind::Colour),
    ("accent", Kind::Colour),
    ("on-accent", Kind::Colour),
    ("status-operational", Kind::Colour),
    ("status-degraded", Kind::Colour),
    ("status-partial", Kind::Colour),
    ("status-major", Kind::Colour),
    ("status-maintenance", Kind::Colour),
    ("status-none", Kind::Colour),
    ("on-status", Kind::Colour),
    ("shadow-colour", Kind::Colour),
    ("font-display", Kind::Font),
    ("font-body", Kind::Font),
    ("font-label", Kind::Font),
    ("font-numeric", Kind::Font),
    ("font-code", Kind::Font),
    ("text-size", Kind::Length(14.0, 20.0)),
    ("label-case", Kind::Choice(&["none", "uppercase"])),
    ("label-tracking", Kind::Length(0.0, 1.92)),
    ("radius", Kind::Length(0.0, 32.0)),
    ("radius-small", Kind::Length(0.0, 999.0)),
    ("border-width", Kind::Length(0.0, 4.0)),
    ("border-width-strong", Kind::Length(0.0, 8.0)),
    ("shadow", Kind::Shadow),
    ("shadow-small", Kind::Shadow),
    ("shadow-large", Kind::Shadow),
    ("density", Kind::Choice(&["compact", "default", "roomy"])),
    ("bar-height", Kind::Length(24.0, 72.0)),
    ("bar-gap", Kind::Length(0.0, 4.0)),
    ("bar-radius", Kind::Length(0.0, 4.0)),
];

/// The engine's own values (yasp's default theme), used for anything a theme leaves out.
/// `yasp-web` has a test that keeps these in step with its stylesheet.
pub const DEFAULTS_LIGHT: &[(&str, &str)] = &[
    ("paper", "#F6F5F0"),
    ("surface", "#FFFFFF"),
    ("surface-sunk", "#ECEBE4"),
    ("ink", "#161616"),
    ("ink-muted", "#55554F"),
    ("status-none", "#C9C8C0"),
    ("status-operational", "#18C964"),
    ("status-degraded", "#FFC400"),
    ("status-major", "#FF3B1F"),
    ("status-partial", "#FF3B1F"),
    ("status-maintenance", "#3D76FF"),
    ("on-status", "#161616"),
    ("shadow-colour", "#161616"),
    (
        "font-display",
        "\"Chakra Petch\",\"Arial Narrow\",sans-serif",
    ),
    ("font-body", "\"IBM Plex Sans\",system-ui,sans-serif"),
    (
        "font-code",
        "\"IBM Plex Mono\",ui-monospace,Menlo,monospace",
    ),
];

/// Tokens the engine changes in dark mode, and their dark values.
pub const DEFAULTS_DARK: &[(&str, &str)] = &[
    ("paper", "#22221F"),
    ("surface", "#2E2E2A"),
    ("surface-sunk", "#383834"),
    ("shadow-colour", "#000"),
    ("ink", "#F6F5F0"),
    ("ink-muted", "#A6A69E"),
    ("status-none", "#3A3A37"),
];

/// Whole-value font keywords and the stacks they stand for (section 4.2).
const SYSTEM_FONTS: &[(&str, &str)] = &[
    (
        "system-sans",
        "system-ui,-apple-system,\"Segoe UI\",Roboto,sans-serif",
    ),
    ("system-serif", "ui-serif,Georgia,\"Times New Roman\",serif"),
    ("system-mono", "ui-monospace,Menlo,Consolas,monospace"),
    ("system-rounded", "ui-rounded,system-ui,sans-serif"),
];

const GENERIC_FAMILIES: &[&str] = &[
    "serif",
    "sans-serif",
    "monospace",
    "cursive",
    "system-ui",
    "ui-serif",
    "ui-sans-serif",
    "ui-monospace",
    "ui-rounded",
    "math",
];

/// Whether `name` (without `--y-`) is a token.
pub(crate) fn is_token(name: &str) -> bool {
    kind(name).is_some()
}

fn kind(name: &str) -> Option<Kind> {
    TOKENS.iter().find(|(n, _)| *n == name).map(|(_, k)| *k)
}

/// A token's value as written into CSS (system font keywords expanded).
fn css_value(name: &str, value: &str) -> String {
    if matches!(kind(name), Some(Kind::Font)) {
        if let Some((_, stack)) = SYSTEM_FONTS.iter().find(|(k, _)| *k == value.trim()) {
            return (*stack).to_owned();
        }
        if let Some(v) = font_stack(value) {
            return v.join(",");
        }
    }
    value.trim().to_owned()
}

/// A font value → its families, normalised (`"Inter", system-ui` → `["\"Inter\"", "system-ui"]`).
fn font_stack(value: &str) -> Option<Vec<String>> {
    let mut p = Parser::new(value);
    let mut out = Vec::new();
    let mut cur: Vec<String> = Vec::new();
    let mut quoted = false;
    loop {
        match p.next() {
            Ok(Token::QuotedString(s)) if cur.is_empty() => {
                let mut q = String::new();
                cssparser::serialize_string(s, &mut q).ok()?;
                cur.push(q);
                quoted = true;
            }
            Ok(Token::Ident(s)) if !quoted => cur.push(s.to_string()),
            Ok(Token::Comma) if !cur.is_empty() => {
                out.push(cur.join(" "));
                cur.clear();
                quoted = false;
            }
            Err(_) if !cur.is_empty() => {
                out.push(cur.join(" "));
                return Some(out);
            }
            _ => return None,
        }
    }
}

/// The first family of a font value, without quotes, for counting families.
fn first_family(value: &str) -> String {
    if let Some((k, _)) = SYSTEM_FONTS.iter().find(|(k, _)| *k == value.trim()) {
        return (*k).to_owned();
    }
    font_stack(value)
        .and_then(|s| s.into_iter().next())
        .unwrap_or_default()
        .trim_matches('"')
        .to_owned()
}

/// A length token in pixels, if it's a number with px, rem or em (or a bare 0).
fn px(value: &str) -> Option<f64> {
    let v = value.trim();
    if v == "0" {
        return Some(0.0);
    }
    for (unit, scale) in [("rem", 16.0), ("px", 1.0), ("em", 16.0)] {
        if let Some(n) = v.strip_suffix(unit) {
            return n
                .parse::<f64>()
                .ok()
                .filter(|n| n.is_finite() && *n >= 0.0)
                .map(|n| n * scale);
        }
    }
    None
}

fn check_shadow(value: &str) -> bool {
    let v = value.trim();
    if v == "none" {
        return true;
    }
    let layers: Vec<&str> = split_top_level(v);
    layers.len() <= 4
        && layers.iter().all(|layer| {
            let mut lengths = 0;
            let mut colours = 0;
            for word in split_words(layer) {
                if word == "inset" {
                } else if px(&word).is_some()
                    || word.parse::<f64>().is_ok_and(|n| n == 0.0)
                    || word
                        .strip_suffix("px")
                        .is_some_and(|n| n.parse::<f64>().is_ok())
                {
                    lengths += 1;
                } else if word == "var(--y-shadow-colour)" || colour::parse(&word).is_some() {
                    colours += 1;
                } else {
                    return false;
                }
            }
            (2..=4).contains(&lengths) && colours <= 1
        })
}

/// Splits on commas that aren't inside brackets.
fn split_top_level(s: &str) -> Vec<&str> {
    let (mut depth, mut start, mut out) = (0, 0, Vec::new());
    for (i, c) in s.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => depth -= 1,
            ',' if depth == 0 => {
                out.push(s[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
    }
    out.push(s[start..].trim());
    out
}

/// Splits on spaces that aren't inside brackets.
fn split_words(s: &str) -> Vec<String> {
    let (mut depth, mut cur, mut out) = (0, String::new(), Vec::new());
    for c in s.chars() {
        match c {
            '(' => depth += 1,
            ')' => depth -= 1,
            _ => {}
        }
        if c.is_whitespace() && depth == 0 {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(c);
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Checks every token's name, type and range, then the accessibility rules.
pub(crate) fn check(m: &Manifest, problems: &mut Vec<Problem>) {
    let mut p = |rule, msg: String| problems.push(Problem::new(FILE, None, rule, msg));
    for (where_, map) in [("tokens", &m.tokens_light), ("tokens.dark", &m.tokens_dark)] {
        for (name, value) in map {
            let ok = match kind(name) {
                None => {
                    p("4", format!("{where_}.{name} isn't a token"));
                    continue;
                }
                Some(Kind::Colour) => colour::parse(value).is_some(),
                Some(Kind::Font) => {
                    SYSTEM_FONTS.iter().any(|(k, _)| *k == value.trim())
                        || font_stack(value)
                            .is_some_and(|fams| fams.iter().all(|f| known_family(m, f)))
                }
                Some(Kind::Length(lo, hi)) => px(value).is_some_and(|v| v >= lo && v <= hi),
                Some(Kind::Choice(opts)) => opts.contains(&value.trim()),
                Some(Kind::Shadow) => check_shadow(value),
            };
            if !ok {
                p(
                    "4",
                    format!("{where_}.{name} = `{value}` isn't a valid value for this token"),
                );
            }
        }
    }

    // fonts: at most three families, labels on the body or display face (section 4.2)
    let eff = |name: &str| -> String {
        m.tokens_light
            .get(name)
            .cloned()
            .or_else(|| {
                DEFAULTS_LIGHT
                    .iter()
                    .find(|(n, _)| *n == name)
                    .map(|(_, v)| (*v).to_owned())
            })
            .unwrap_or_default()
    };
    let body = eff("font-body");
    let display = eff("font-display");
    let label = m
        .tokens_light
        .get("font-label")
        .cloned()
        .unwrap_or_else(|| body.clone());
    let numeric = m
        .tokens_light
        .get("font-numeric")
        .cloned()
        .unwrap_or_else(|| body.clone());
    let families: BTreeSet<String> = [&body, &display, &label, &numeric, &eff("font-code")]
        .iter()
        .map(|v| first_family(v))
        .collect();
    if families.len() > 3 {
        p(
            "4.2",
            format!(
                "the font tokens use {} families ({}); the limit is 3",
                families.len(),
                families.into_iter().collect::<Vec<_>>().join(", ")
            ),
        );
    }
    if first_family(&label) != first_family(&body) && first_family(&label) != first_family(&display)
    {
        p(
            "4.2",
            "font-label must be the same family as font-body or font-display".into(),
        );
    }

    accessibility(m, problems);
}

/// A family in a font value is a declared one, a bundled one, a generic, or a local font.
fn known_family(m: &Manifest, family: &str) -> bool {
    let bare = family.trim_matches('"');
    !bare.is_empty()
        && (m.fonts.contains_key(bare)
            || BUNDLED_FAMILIES.contains(&bare)
            || GENERIC_FAMILIES.contains(&bare)
            || family.starts_with('"')
            || bare
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == ' '))
}

/// The colour tokens in effect in one mode: engine defaults, then the theme's values.
fn effective(m: &Manifest, mode: Mode) -> BTreeMap<&str, Rgba> {
    let mut map: BTreeMap<&str, &str> = DEFAULTS_LIGHT.iter().copied().collect();
    if mode == Mode::Dark {
        map.extend(DEFAULTS_DARK.iter().copied());
    }
    map.extend(m.tokens_light.iter().map(|(k, v)| (k.as_str(), v.as_str())));
    if mode == Mode::Dark {
        map.extend(m.tokens_dark.iter().map(|(k, v)| (k.as_str(), v.as_str())));
    }
    map.into_iter()
        .filter_map(|(k, v)| Some((k, colour::parse(v)?)))
        .collect()
}

fn accessibility(m: &Manifest, problems: &mut Vec<Problem>) {
    for &mode in &m.modes {
        let c = effective(m, mode);
        let label = match mode {
            Mode::Light => "light",
            Mode::Dark => "dark",
        };
        let get = |n: &str| {
            c.get(n).copied().unwrap_or(Rgba {
                r: 0.0,
                g: 0.0,
                b: 0.0,
                a: 1.0,
            })
        };
        let paper = get("paper").over(Rgba {
            r: 1.0,
            g: 1.0,
            b: 1.0,
            a: 1.0,
        });
        let mut need = |fg: &str, bg_name: &str, bg: Rgba| {
            let ratio = colour::contrast(get(fg).over(bg), bg);
            if ratio < 4.5 {
                problems.push(Problem::new(
                    FILE,
                    None,
                    "8",
                    format!(
                        "{label} mode: {fg} on {bg_name} has contrast {ratio:.2}:1; it needs 4.5:1"
                    ),
                ));
            }
        };
        for surface in ["paper", "surface", "surface-sunk"] {
            let bg = get(surface).over(paper);
            need("ink", surface, bg);
            need("ink-muted", surface, bg);
        }
        for status in [
            "status-operational",
            "status-degraded",
            "status-major",
            "status-maintenance",
        ] {
            need("on-status", status, get(status).over(paper));
        }
        need("ink", "status-none", get("status-none").over(paper));
        if c.contains_key("accent") && c.contains_key("on-accent") {
            need("on-accent", "accent", get("accent").over(paper));
        }

        // status colours told apart by lightness or hue (partial shares major's colour; the
        // engine's hatching tells those two apart)
        let names = [
            "status-operational",
            "status-degraded",
            "status-major",
            "status-maintenance",
            "status-none",
        ];
        for (i, a) in names.iter().enumerate() {
            for b in &names[i + 1..] {
                let (la, ca, ha) = get(a).over(paper).oklch();
                let (lb, cb, hb) = get(b).over(paper).oklch();
                let dl = (la - lb).abs() * 100.0;
                let dh = {
                    let d = (ha - hb).abs();
                    d.min(360.0 - d)
                };
                let grey_vs_colour = (ca < 0.03) != (cb < 0.03);
                let both_colour = ca >= 0.03 && cb >= 0.03;
                let dc = (ca - cb).abs();
                if dl < 15.0 && dc < 0.08 && !grey_vs_colour && !(both_colour && dh >= 60.0) {
                    problems.push(Problem::new(FILE, None, "8", format!("{label} mode: {a} and {b} are too alike (lightness differs by {dl:.0}, vividness by {dc:.2}, hue by {dh:.0}°)")));
                }
            }
        }
    }
}

/// The root variable blocks: light values, then dark overrides for both ways dark mode is
/// chosen (the visitor's switch and their system setting). A token set only in `[tokens]`
/// also applies in dark mode, so it's repeated wherever the engine has its own dark value.
pub(crate) fn root_css(
    m: &Manifest,
    urls: &BTreeMap<String, String>,
    problems: &mut Vec<Problem>,
) -> String {
    let vars: BTreeSet<String> = m
        .vars_light
        .keys()
        .chain(m.vars_dark.keys())
        .cloned()
        .collect();
    let env = crate::css::Env {
        file: FILE,
        assets: urls,
        vars: &vars,
    };
    let mut light = String::new();
    for (k, v) in &m.tokens_light {
        let _ = write!(light, "--y-{k}:{};", css_value(k, v));
    }
    for (k, v) in &m.vars_light {
        if let Some(v) = crate::css::value(v, &env, problems) {
            let _ = write!(light, "--{k}:{v};");
        }
    }
    let mut dark = String::new();
    for (k, v) in &m.tokens_dark {
        let _ = write!(dark, "--y-{k}:{};", css_value(k, v));
    }
    for (k, _) in DEFAULTS_DARK {
        if !m.tokens_dark.contains_key(*k)
            && let Some(v) = m.tokens_light.get(*k)
        {
            let _ = write!(dark, "--y-{k}:{};", css_value(k, v));
        }
    }
    for (k, v) in &m.vars_dark {
        if let Some(v) = crate::css::value(v, &env, problems) {
            let _ = write!(dark, "--{k}:{v};");
        }
    }
    let mut out = String::new();
    if !light.is_empty() {
        let _ = write!(out, ":root{{{}}}", light.trim_end_matches(';'));
    }
    if !dark.is_empty() {
        let d = dark.trim_end_matches(';');
        let _ = write!(
            out,
            ":root[data-theme=dark]{{{d}}}@media(prefers-color-scheme:dark){{:root:not([data-theme=light]){{{d}}}}}"
        );
    }
    out
}

//! Template filters shared by the dashboard and public pages.
//!
//! Bring them into a module that defines templates with `use crate::filters;`.

use std::fmt::Display;

use askama::filters::Safe;

/// `major_outage` → `Major outage`: an enum's stable string as words.
#[askama::filter_fn]
pub fn human(s: impl Display, _: &dyn askama::Values) -> askama::Result<String> {
    let s = s.to_string().replace(['_', '-'], " ");
    let mut c = s.chars();
    Ok(match c.next() {
        Some(f) => f.to_uppercase().chain(c).collect(),
        None => String::new(),
    })
}

/// A status class or banner key (`p`, `partial_outage`) → the word themes select on with
/// `data-status` (`partial`). Part of the theme contract, so the words never change.
#[askama::filter_fn]
pub fn status_word(s: impl Display, _: &dyn askama::Values) -> askama::Result<&'static str> {
    Ok(match s.to_string().as_str() {
        "o" | "operational" | "online" => "operational",
        "d" | "degraded" | "degraded_performance" => "degraded",
        "p" | "partial_outage" => "partial",
        "m" | "major_outage" => "major",
        "w" | "maintenance" => "maintenance",
        _ => "none",
    })
}

/// An incident's impact class (`major`, `maint`, empty) → the word themes select on with
/// `data-impact`. Part of the theme contract.
#[askama::filter_fn]
pub fn impact_word(s: impl Display, _: &dyn askama::Values) -> askama::Result<&'static str> {
    Ok(match s.to_string().as_str() {
        "minor" => "minor",
        "major" => "major",
        "critical" => "critical",
        "maint" => "maintenance",
        _ => "none",
    })
}

/// `"plus"|icon` → an inline reference to that icon in the sprite. Names are fixed strings
/// from templates, so only `[a-z-]` is let through.
#[askama::filter_fn]
pub fn icon(name: impl Display, _: &dyn askama::Values) -> askama::Result<Safe<String>> {
    let name: String = name
        .to_string()
        .chars()
        .filter(|c| c.is_ascii_lowercase() || *c == '-')
        .collect();
    Ok(Safe(format!(
        "<svg class=\"i\" aria-hidden=\"true\"><use href=\"/static/i.svg?v={}#{name}\"></use></svg>",
        *crate::assets::VERSION
    )))
}

fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// Fills `{i}` with escaped values and `{*i}` with escaped values in bold.
fn fill_html(template: &str, args: &[String]) -> Safe<String> {
    let mut out = esc(template);
    for (i, a) in args.iter().enumerate() {
        let v = esc(a);
        out = out
            .replace(&format!("{{*{i}}}"), &format!("<strong>{v}</strong>"))
            .replace(&format!("{{{i}}}"), &v);
    }
    Safe(out)
}

/// `"Get updates"|t`: the text in the page's language (see [`crate::i18n`]).
#[askama::filter_fn]
pub fn t(s: impl Display, _: &dyn askama::Values) -> askama::Result<String> {
    Ok(crate::i18n::tr(&s.to_string()).to_owned())
}

/// `"Back to {0}"|tf(name)`: translated, with one value filled in.
#[askama::filter_fn]
pub fn tf<A: Display>(
    s: impl Display,
    _: &dyn askama::Values,
    a: A,
) -> askama::Result<Safe<String>> {
    Ok(fill_html(crate::i18n::tr(&s.to_string()), &[a.to_string()]))
}

/// `"From {0} to {*1}"|tf2(a, b)`: translated, with two values filled in.
#[askama::filter_fn]
pub fn tf2<A: Display, B: Display>(
    s: impl Display,
    _: &dyn askama::Values,
    a: A,
    b: B,
) -> askama::Result<Safe<String>> {
    Ok(fill_html(
        crate::i18n::tr(&s.to_string()),
        &[a.to_string(), b.to_string()],
    ))
}

/// `"{0} component|{0} components"|tn(count)`: the plural form for the count.
#[askama::filter_fn]
pub fn tn<N: Display>(s: impl Display, _: &dyn askama::Values, n: N) -> askama::Result<String> {
    let n: i64 = n.to_string().parse().unwrap_or(0);
    Ok(crate::i18n::trn(&s.to_string(), n))
}

/// `tz|tz_options`: every IANA timezone as `<option>`s (UTC first), with `tz` selected.
#[askama::filter_fn]
pub fn tz_options(current: impl Display, _: &dyn askama::Values) -> askama::Result<Safe<String>> {
    use std::fmt::Write as _;
    use std::sync::OnceLock;
    static NAMES: OnceLock<Vec<String>> = OnceLock::new();
    let names = NAMES.get_or_init(|| {
        let mut v: Vec<String> = jiff::tz::db()
            .available()
            .map(|n| n.as_str().to_owned())
            .filter(|n| n.contains('/') && !n.starts_with("Etc/") && !n.starts_with("SystemV/"))
            .collect();
        v.sort();
        v.dedup();
        v
    });
    let current = current.to_string();
    let mut out = String::new();
    let opt = |out: &mut String, name: &str| {
        let sel = if name == current { " selected" } else { "" };
        let _ = write!(
            out,
            "<option value=\"{0}\"{sel}>{1}</option>",
            esc(name),
            esc(&name.replace('_', " "))
        );
    };
    opt(&mut out, "UTC");
    if !current.is_empty() && current != "UTC" && !names.contains(&current) {
        opt(&mut out, &current);
    }
    for n in names {
        opt(&mut out, n);
    }
    Ok(Safe(out))
}

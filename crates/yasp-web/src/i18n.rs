//! Translations of the public status page (and the subscription pages).
//!
//! gettext-style: the English text is the key, so templates and code read naturally and a
//! missing translation falls back to English. Catalogs are plain `English = Translation`
//! lines in `locales/{lang}.txt`, embedded in the binary:
//!
//! - placeholders are `{0}`, `{1}`…; in templates `{*0}` puts the value in bold;
//! - plurals are `singular|plural = form|form…`, with one form per the language's rule;
//! - lists (month and weekday names) are `|`-separated too.
//!
//! The language for a request comes from the page (`pages.language`), or from the visitor's
//! `Accept-Language` when the page is set to `auto`. It is kept in a task-local while the
//! page renders, like the page itself.

use std::collections::HashMap;
use std::sync::OnceLock;

/// Shipped languages: (code, name in that language).
pub const LANGS: &[(&str, &str)] = &[
    ("en", "English"),
    ("de", "Deutsch"),
    ("es", "Español"),
    ("fr", "Français"),
    ("ja", "日本語"),
    ("pt-BR", "Português (Brasil)"),
];

const SOURCES: &[(&str, &str)] = &[
    ("de", include_str!("../locales/de.txt")),
    ("es", include_str!("../locales/es.txt")),
    ("fr", include_str!("../locales/fr.txt")),
    ("ja", include_str!("../locales/ja.txt")),
    ("pt-BR", include_str!("../locales/pt-BR.txt")),
];

type Catalog = HashMap<&'static str, &'static str>;

fn parse(src: &'static str) -> Catalog {
    src.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter_map(|l| {
            let (k, v) = l.split_once(" = ")?;
            Some((k.trim(), v.trim()))
        })
        .collect()
}

fn catalogs() -> &'static HashMap<&'static str, Catalog> {
    static C: OnceLock<HashMap<&'static str, Catalog>> = OnceLock::new();
    C.get_or_init(|| {
        SOURCES
            .iter()
            .map(|(lang, src)| (*lang, parse(src)))
            .collect()
    })
}

tokio::task_local! {
    static LANG: &'static str;
}

/// Runs `f` with `lang` as the language for translations.
pub async fn scope<F: std::future::Future>(lang: &'static str, f: F) -> F::Output {
    LANG.scope(lang, f).await
}

/// The language of the current request (`en` outside a page request).
#[must_use]
pub fn current() -> &'static str {
    LANG.try_with(|l| *l).unwrap_or("en")
}

/// The shipped language matching `code` (case-insensitive), if any.
#[must_use]
pub fn supported(code: &str) -> Option<&'static str> {
    LANGS
        .iter()
        .map(|(c, _)| *c)
        .find(|c| c.eq_ignore_ascii_case(code))
}

/// Picks a language from an `Accept-Language` header: the highest-weighted one shipped,
/// matching `pt-BR` exactly or `pt` by its primary tag.
#[must_use]
pub fn negotiate(header: Option<&str>) -> &'static str {
    let mut best: Option<(&'static str, f32)> = None;
    for part in header.unwrap_or_default().split(',') {
        let mut bits = part.trim().split(';');
        let tag = bits.next().unwrap_or_default().trim();
        let q = bits
            .find_map(|b| b.trim().strip_prefix("q="))
            .and_then(|q| q.parse::<f32>().ok())
            .unwrap_or(1.0);
        let primary = tag.split('-').next().unwrap_or_default();
        let found = supported(tag).or_else(|| {
            LANGS.iter().map(|(c, _)| *c).find(|c| {
                c.split('-')
                    .next()
                    .is_some_and(|p| p.eq_ignore_ascii_case(primary))
            })
        });
        if let Some(l) = found
            && q > 0.0
            && best.is_none_or(|(_, bq)| q > bq)
        {
            best = Some((l, q));
        }
    }
    best.map_or("en", |(l, _)| l)
}

fn lookup<'a>(lang: &str, key: &'a str) -> &'a str {
    catalogs()
        .get(lang)
        .and_then(|c| c.get(key))
        .copied()
        .unwrap_or(key)
}

/// Translates any string (templates pass keys that aren't `'static`).
#[must_use]
pub fn tr(key: &str) -> &str {
    lookup(current(), key)
}

/// Like [`tn`] for any string.
#[must_use]
pub fn trn(key: &str, n: i64) -> String {
    let lang = current();
    let translated = lookup(lang, key);
    let forms: Vec<&str> = translated.split('|').collect();
    let rule = if std::ptr::eq(translated, key) {
        "en"
    } else {
        lang
    };
    let idx = if forms.len() == 1 {
        0
    } else {
        plural_index(rule, n)
    };
    let form = forms.get(idx).or(forms.last()).copied().unwrap_or_default();
    fill(form, &[&n.to_string()])
}

/// Translates `key` into the current language.
#[must_use]
pub fn t(key: &'static str) -> &'static str {
    lookup(current(), key)
}

/// Fills `{0}`, `{1}`… (and bold `{*0}`, rendered plain here).
#[must_use]
pub fn fill(s: &str, args: &[&str]) -> String {
    let mut out = s.to_owned();
    for (i, a) in args.iter().enumerate() {
        out = out
            .replace(&format!("{{*{i}}}"), a)
            .replace(&format!("{{{i}}}"), a);
    }
    out
}

/// Translates and fills placeholders.
#[must_use]
pub fn tf(key: &'static str, args: &[&str]) -> String {
    fill(t(key), args)
}

/// Which plural form `n` takes in `lang` (index into the `|`-separated forms).
fn plural_index(lang: &str, n: i64) -> usize {
    match lang {
        "ja" => 0,
        "fr" | "pt-BR" => usize::from(n > 1),
        _ => usize::from(n != 1),
    }
}

/// `"{0} component|{0} components"` → the right form for `n`, filled with `n`.
#[must_use]
pub fn tn(key: &'static str, n: i64) -> String {
    trn(key, n)
}

/// The `i`th item of a `|`-separated list key (month or weekday names).
#[must_use]
pub fn item(key: &'static str, i: usize) -> &'static str {
    t(key).split('|').nth(i).unwrap_or_default()
}

const MONTHS: &str =
    "January|February|March|April|May|June|July|August|September|October|November|December";
const MONTHS_SHORT: &str = "Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec";
const WEEKDAYS_SHORT: &str = "Mon|Tue|Wed|Thu|Fri|Sat|Sun";

fn weekday(d: jiff::civil::Date) -> &'static str {
    item(
        WEEKDAYS_SHORT,
        usize::try_from(d.weekday().to_monday_zero_offset()).unwrap_or(0),
    )
}

fn month_short(d: jiff::civil::Date) -> &'static str {
    item(MONTHS_SHORT, usize::try_from(d.month() - 1).unwrap_or(0))
}

/// "Sat 28 Nov 2026" in the current language.
#[must_use]
pub fn long_date(d: jiff::civil::Date) -> String {
    t("{wd} {d} {mon} {y}")
        .replace("{wd}", weekday(d))
        .replace("{d}", &d.day().to_string())
        .replace("{m}", &d.month().to_string())
        .replace("{mon}", month_short(d))
        .replace("{y}", &d.year().to_string())
}

/// "November 2026" in the current language.
#[must_use]
pub fn month_year(d: jiff::civil::Date) -> String {
    t("{month} {y}")
        .replace(
            "{month}",
            item(MONTHS, usize::try_from(d.month() - 1).unwrap_or(0)),
        )
        .replace("{m}", &d.month().to_string())
        .replace("{y}", &d.year().to_string())
}

/// "Sat 14:00" in the current language.
#[must_use]
pub fn weekday_time(z: &jiff::ZonedDateTime) -> String {
    format!("{} {}", weekday(z.date()), z.strftime("%H:%M"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every key and placeholder the code and templates use, gathered from the English
    /// keys in the sources: each catalog must translate all of them.
    fn english_keys() -> Vec<String> {
        let mut keys = Vec::new();
        let roots = [
            concat!(env!("CARGO_MANIFEST_DIR"), "/templates/public"),
            concat!(env!("CARGO_MANIFEST_DIR"), "/src"),
        ];
        for root in roots {
            for entry in std::fs::read_dir(root).unwrap_or_else(|e| panic!("{root}: {e}")) {
                let path = entry.expect("readable directory entry").path();
                // this module and the filters mention the syntax in their docs
                if path.ends_with("i18n.rs") || path.ends_with("filters.rs") {
                    continue;
                }
                let Ok(src) = std::fs::read_to_string(&path) else {
                    continue;
                };
                // "…"|t, "…"|tf(…), "…"|tn(…) in templates; t("…"), tf("…"), tn("…") in code
                for pat in ["\"|t", "\"|tf(", "\"|tn("] {
                    for (i, _) in src.match_indices(pat) {
                        let start = src[..i].rfind('"').expect("an opening quote");
                        keys.push(src[start + 1..i].to_owned());
                    }
                }
                // rustfmt may break the line after the parenthesis
                for pat in ["i18n::t(", "i18n::tf(", "i18n::tn(", "i18n::item("] {
                    for (i, _) in src.match_indices(pat) {
                        let Some(rest) = src[i + pat.len()..].trim_start().strip_prefix('"') else {
                            continue;
                        };
                        keys.push(rest[..rest.find('"').expect("a closing quote")].to_owned());
                    }
                }
            }
        }
        keys.extend(
            [
                MONTHS,
                MONTHS_SHORT,
                WEEKDAYS_SHORT,
                "{wd} {d} {mon} {y}",
                "{month} {y}",
            ]
            .map(str::to_owned),
        );
        keys.sort();
        keys.dedup();
        keys.retain(|k| !k.is_empty() && !k.contains("{{"));
        keys
    }

    fn placeholders(s: &str) -> Vec<String> {
        let mut out: Vec<String> = s
            .match_indices('{')
            .filter_map(|(i, _)| s[i..].find('}').map(|j| s[i..=i + j].replace('*', "")))
            .collect();
        out.sort();
        out.dedup();
        out
    }

    #[test]
    fn every_language_translates_every_key() {
        let keys = english_keys();
        assert!(keys.len() > 60, "found only {} keys", keys.len());
        for (lang, cat) in catalogs() {
            let missing: Vec<&String> = keys
                .iter()
                .filter(|k| !cat.contains_key(k.as_str()))
                .collect();
            assert!(missing.is_empty(), "{lang} is missing {missing:#?}");
            for k in &keys {
                let v = cat[k.as_str()];
                let want = placeholders(k);
                for form in v.split('|') {
                    let got = placeholders(form);
                    let ok =
                        if k.contains('|') && !["{wd}", "{month}"].iter().any(|p| k.contains(p)) {
                            got.iter().all(|p| want.contains(p))
                        } else {
                            got.iter()
                                .all(|p| want.contains(p) || ["{m}"].contains(&p.as_str()))
                        };
                    assert!(
                        ok,
                        "{lang}: {k:?} → {form:?} has placeholders {got:?}, expected within {want:?}"
                    );
                }
                if [MONTHS, MONTHS_SHORT].contains(&k.as_str()) {
                    assert_eq!(v.split('|').count(), 12, "{lang}: {k}");
                }
                if k == WEEKDAYS_SHORT {
                    assert_eq!(v.split('|').count(), 7, "{lang}: {k}");
                }
            }
            let stale: Vec<&&str> = cat
                .keys()
                .filter(|k| !keys.iter().any(|e| e == **k))
                .collect();
            assert!(stale.is_empty(), "{lang} has keys nothing uses: {stale:#?}");
        }
    }

    #[test]
    fn plurals_and_negotiation() {
        assert_eq!(plural_index("en", 1), 0);
        assert_eq!(plural_index("en", 0), 1);
        assert_eq!(plural_index("fr", 0), 0);
        assert_eq!(plural_index("fr", 2), 1);
        assert_eq!(plural_index("ja", 5), 0);
        assert_eq!(negotiate(Some("de-CH,de;q=0.9,en;q=0.8")), "de");
        assert_eq!(negotiate(Some("pt-PT;q=0.9, en;q=0.5")), "pt-BR");
        assert_eq!(negotiate(Some("zh-CN")), "en");
        assert_eq!(negotiate(Some("en;q=0.4, ja")), "ja");
        assert_eq!(negotiate(None), "en");
    }
}

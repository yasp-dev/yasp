//! `theme.css`: the allow-list in specification section 6, applied to a parsed stylesheet,
//! which is then written back out from the parsed form. Nothing the author wrote reaches a
//! page except through this rewrite: comments, escapes and anything unusual are gone.

use std::collections::{BTreeMap, BTreeSet};

use cssparser::{Delimiter, ParseError, Parser, ToCss, Token};

use crate::Problem;

/// Section 6.5.
pub(crate) const SIZE_LIMIT: usize = 48 * 1024;

/// What the rewrite needs to know about the theme.
pub(crate) struct Env<'a> {
    pub file: &'a str,
    /// `assets/x.webp` → the URL it's served at.
    pub assets: &'a BTreeMap<String, String>,
    /// The theme's own variables, by name without `--`.
    pub vars: &'a BTreeSet<String>,
}

/// The parts: stable class names in yasp's status page markup (section 6.2).
pub(crate) const PARTS: &[&str] = &[
    "y-page",
    "y-header",
    "y-brand",
    "y-nav",
    "y-mode-switch",
    "y-subscribe",
    "y-wrap",
    "y-hero",
    "y-banner",
    "y-banner-title",
    "y-meta",
    "y-description",
    "y-section",
    "y-section-title",
    "y-page-title",
    "y-cards",
    "y-card",
    "y-incident",
    "y-incident-head",
    "y-incident-title",
    "y-when",
    "y-incident-body",
    "y-incident-affects",
    "y-updates",
    "y-update",
    "y-badge",
    "y-status",
    "y-impact",
    "y-group",
    "y-group-head",
    "y-group-body",
    "y-components",
    "y-component",
    "y-component-text",
    "y-component-name",
    "y-component-description",
    "y-bars",
    "y-bar",
    "y-tooltip",
    "y-axis",
    "y-axis-90",
    "y-axis-30",
    "y-uptime",
    "y-regions",
    "y-latency",
    "y-legend",
    "y-metrics",
    "y-metric",
    "y-footer",
    "y-button",
    "y-input",
    "y-notice",
    "y-panel",
    "y-options",
    "y-option",
    "y-signin-note",
    "y-custom-header",
    "y-custom-footer",
];

/// Parts that may not be hidden (section 6.4).
const PROTECTED: &[&str] = &[
    "y-banner",
    "y-banner-title",
    "y-meta",
    "y-cards",
    "y-card",
    "y-incident",
    "y-incident-head",
    "y-incident-title",
    "y-when",
    "y-incident-body",
    "y-incident-affects",
    "y-updates",
    "y-update",
    "y-badge",
    "y-status",
    "y-impact",
    "y-components",
    "y-component",
    "y-component-text",
    "y-component-name",
    "y-section",
    "y-section-title",
    "y-nav",
    "y-group",
    "y-group-body",
];

/// Parts whose contents may not be hidden either.
const PROTECTED_CONTAINERS: &[&str] = &["y-banner", "y-incident", "y-update"];

/// Parts that may be `position: sticky`.
const STICKY: &[&str] = &["y-header", "y-section-title", "y-group-head"];

const ELEMENTS: &[&str] = &[
    "body", "main", "header", "footer", "nav", "section", "article", "div", "span", "p", "a", "h1",
    "h2", "h3", "h4", "ul", "ol", "li", "small", "strong", "em", "b", "i", "time", "details",
    "summary", "svg", "path", "img", "input", "label", "button", "form", "code", "pre", "hr",
];

const ATTRIBUTES: &[&str] = &[
    "data-status",
    "data-impact",
    "data-variant",
    "open",
    "aria-current",
    "aria-expanded",
    "dir",
    "lang",
    "type",
];

const PSEUDO_CLASSES: &[&str] = &[
    "hover",
    "focus",
    "focus-visible",
    "focus-within",
    "active",
    "first-child",
    "last-child",
    "only-child",
    "first-of-type",
    "last-of-type",
    "empty",
    "open",
    "checked",
    "disabled",
    "root",
];

const PSEUDO_ELEMENTS: &[&str] = &[
    "before",
    "after",
    "marker",
    "placeholder",
    "selection",
    "-webkit-details-marker",
];

/// Engine variables a theme may read but not set.
/// `brand`: the page's brand colour; `pfill`: the partial-outage hatching;
/// `y-status-colour`: on a badge, the colour of the status it shows.
const ENGINE_VARS: &[&str] = &["brand", "pfill", "y-status-colour"];

const PROPERTIES: &[&str] = &[
    // colour and background
    "color",
    "opacity",
    "background",
    "background-color",
    "background-image",
    "background-position",
    "background-position-x",
    "background-position-y",
    "background-size",
    "background-repeat",
    "background-attachment",
    "background-clip",
    "background-origin",
    "background-blend-mode",
    "mix-blend-mode",
    "isolation",
    "accent-color",
    "caret-color",
    // borders and outlines
    "border",
    "border-top",
    "border-right",
    "border-bottom",
    "border-left",
    "border-width",
    "border-style",
    "border-color",
    "border-top-width",
    "border-right-width",
    "border-bottom-width",
    "border-left-width",
    "border-top-style",
    "border-right-style",
    "border-bottom-style",
    "border-left-style",
    "border-top-color",
    "border-right-color",
    "border-bottom-color",
    "border-left-color",
    "border-radius",
    "border-top-left-radius",
    "border-top-right-radius",
    "border-bottom-left-radius",
    "border-bottom-right-radius",
    "border-block",
    "border-inline",
    "border-block-start",
    "border-block-end",
    "border-inline-start",
    "border-inline-end",
    "border-collapse",
    "border-spacing",
    "outline",
    "outline-width",
    "outline-style",
    "outline-color",
    "outline-offset",
    // depth and effects
    "box-shadow",
    "text-shadow",
    "filter",
    "backdrop-filter",
    "-webkit-backdrop-filter",
    "mask",
    "mask-image",
    "mask-size",
    "mask-position",
    "mask-repeat",
    "-webkit-mask",
    "-webkit-mask-image",
    "-webkit-mask-size",
    "-webkit-mask-position",
    "-webkit-mask-repeat",
    "clip-path",
    // type
    "font",
    "font-family",
    "font-size",
    "font-weight",
    "font-style",
    "font-variant",
    "font-variant-numeric",
    "font-variant-caps",
    "font-feature-settings",
    "font-variation-settings",
    "font-stretch",
    "font-optical-sizing",
    "font-kerning",
    "line-height",
    "letter-spacing",
    "word-spacing",
    "text-transform",
    "text-decoration",
    "text-decoration-line",
    "text-decoration-color",
    "text-decoration-style",
    "text-decoration-thickness",
    "text-underline-offset",
    "text-align",
    "text-indent",
    "text-wrap",
    "text-overflow",
    "white-space",
    "word-break",
    "overflow-wrap",
    "hyphens",
    "vertical-align",
    "-webkit-font-smoothing",
    "-moz-osx-font-smoothing",
    "-webkit-text-stroke",
    "-webkit-text-stroke-width",
    "-webkit-text-stroke-color",
    "quotes",
    "list-style",
    "list-style-type",
    "list-style-position",
    "content",
    "counter-reset",
    "counter-increment",
    // layout
    "display",
    "position",
    "top",
    "right",
    "bottom",
    "left",
    "inset",
    "z-index",
    "float",
    "clear",
    "box-sizing",
    "width",
    "height",
    "min-width",
    "min-height",
    "max-width",
    "max-height",
    "aspect-ratio",
    "margin",
    "margin-top",
    "margin-right",
    "margin-bottom",
    "margin-left",
    "margin-block",
    "margin-inline",
    "margin-block-start",
    "margin-block-end",
    "margin-inline-start",
    "margin-inline-end",
    "padding",
    "padding-top",
    "padding-right",
    "padding-bottom",
    "padding-left",
    "padding-block",
    "padding-inline",
    "padding-block-start",
    "padding-block-end",
    "padding-inline-start",
    "padding-inline-end",
    "overflow",
    "overflow-x",
    "overflow-y",
    "flex",
    "flex-direction",
    "flex-wrap",
    "flex-flow",
    "flex-grow",
    "flex-shrink",
    "flex-basis",
    "order",
    "justify-content",
    "justify-items",
    "justify-self",
    "align-content",
    "align-items",
    "align-self",
    "place-content",
    "place-items",
    "place-self",
    "gap",
    "row-gap",
    "column-gap",
    "grid",
    "grid-template",
    "grid-template-columns",
    "grid-template-rows",
    "grid-template-areas",
    "grid-auto-flow",
    "grid-auto-columns",
    "grid-auto-rows",
    "grid-column",
    "grid-row",
    "grid-area",
    "grid-column-start",
    "grid-column-end",
    "grid-row-start",
    "grid-row-end",
    "container-type",
    "container-name",
    "contain",
    // motion
    "transform",
    "transform-origin",
    "translate",
    "rotate",
    "scale",
    "perspective",
    "transform-style",
    "backface-visibility",
    "transition",
    "transition-property",
    "transition-duration",
    "transition-timing-function",
    "transition-delay",
    "animation",
    "animation-name",
    "animation-duration",
    "animation-timing-function",
    "animation-delay",
    "animation-iteration-count",
    "animation-direction",
    "animation-fill-mode",
    "animation-play-state",
    "will-change",
    // interaction and SVG
    "visibility",
    "cursor",
    "pointer-events",
    "user-select",
    "appearance",
    "-webkit-appearance",
    "object-fit",
    "object-position",
    "image-rendering",
    "fill",
    "stroke",
    "stroke-width",
    "stroke-linecap",
    "stroke-linejoin",
    "stroke-dasharray",
    "fill-opacity",
    "stroke-opacity",
    "vector-effect",
];

/// Properties whose values may contain quoted strings.
const STRING_PROPERTIES: &[&str] = &[
    "content",
    "font",
    "font-family",
    "quotes",
    "font-feature-settings",
    "font-variation-settings",
    "grid-template-areas",
    "grid-template",
    "grid",
    "--var",
];

const FUNCTIONS: &[&str] = &[
    "calc",
    "min",
    "max",
    "clamp",
    "abs",
    "round",
    "mod",
    "rem",
    "rgb",
    "rgba",
    "hsl",
    "hsla",
    "hwb",
    "oklch",
    "oklab",
    "lab",
    "lch",
    "color-mix",
    "color",
    "linear-gradient",
    "radial-gradient",
    "conic-gradient",
    "repeating-linear-gradient",
    "repeating-radial-gradient",
    "repeating-conic-gradient",
    "translate",
    "translatex",
    "translatey",
    "translatez",
    "translate3d",
    "rotate",
    "rotatex",
    "rotatey",
    "rotatez",
    "rotate3d",
    "scale",
    "scalex",
    "scaley",
    "scale3d",
    "skew",
    "skewx",
    "skewy",
    "matrix",
    "matrix3d",
    "perspective",
    "cubic-bezier",
    "steps",
    "blur",
    "brightness",
    "contrast",
    "drop-shadow",
    "grayscale",
    "hue-rotate",
    "invert",
    "opacity",
    "saturate",
    "sepia",
    "inset",
    "circle",
    "ellipse",
    "polygon",
    "counter",
    "counters",
    "minmax",
    "repeat",
    "fit-content",
];

const UNITS: &[&str] = &[
    "px", "rem", "em", "ex", "ch", "lh", "rlh", "vw", "vh", "vmin", "vmax", "dvh", "svh", "lvh",
    "dvw", "svw", "lvw", "cqw", "cqh", "cqi", "cqb", "cqmin", "cqmax", "deg", "rad", "turn",
    "grad", "s", "ms", "fr", "pt",
];

const MEDIA_FEATURES: &[&str] = &[
    "width",
    "min-width",
    "max-width",
    "height",
    "min-height",
    "max-height",
    "prefers-reduced-motion",
    "prefers-contrast",
    "hover",
    "any-hover",
    "pointer",
    "any-pointer",
    "orientation",
    "aspect-ratio",
    "min-aspect-ratio",
    "max-aspect-ratio",
];

const CONTAINER_FEATURES: &[&str] = &[
    "width",
    "min-width",
    "max-width",
    "height",
    "min-height",
    "max-height",
    "inline-size",
    "min-inline-size",
    "max-inline-size",
    "block-size",
    "aspect-ratio",
    "orientation",
];

const MEDIA_WORDS: &[&str] = &[
    "and",
    "not",
    "only",
    "or",
    "screen",
    "print",
    "all",
    "reduce",
    "no-preference",
    "more",
    "less",
    "custom",
    "hover",
    "none",
    "fine",
    "coarse",
    "landscape",
    "portrait",
];

type Res = Result<(), ParseError<()>>;

struct Cx<'a, 'p> {
    env: &'a Env<'a>,
    problems: &'p mut Vec<Problem>,
}

impl Cx<'_, '_> {
    fn err(&mut self, p: &Parser<'_>, rule: &'static str, msg: impl Into<String>) {
        let line = p.current_source_location().line + 1;
        self.problems
            .push(Problem::new(self.env.file, Some(line), rule, msg));
    }
}

/// Consumes whatever is left in the current block.
fn drain(p: &mut Parser<'_>) {
    while p.next_including_whitespace_and_comments().is_ok() {}
}

fn ident(s: &str) -> String {
    let mut out = String::new();
    let _ = cssparser::serialize_identifier(s, &mut out);
    out
}

fn string(s: &str) -> String {
    let mut out = String::new();
    let _ = cssparser::serialize_string(s, &mut out);
    out
}

/// Validates and rewrites a whole stylesheet.
pub(crate) fn rewrite(text: &str, env: &Env<'_>, problems: &mut Vec<Problem>) -> String {
    let mut p = Parser::new(text);
    let mut cx = Cx { env, problems };
    let mut out = String::new();
    rules(&mut p, &mut cx, &mut out);
    out
}

/// Validates and rewrites one variable value from `theme.toml`.
pub(crate) fn value(text: &str, env: &Env<'_>, problems: &mut Vec<Problem>) -> Option<String> {
    let mut p = Parser::new(text);
    let mut cx = Cx { env, problems };
    let before = cx.problems.len();
    let v = values(&mut p, &mut cx, "--var");
    (cx.problems.len() == before && v.ok && !v.css.is_empty()).then_some(v.css)
}

fn rules(p: &mut Parser<'_>, cx: &mut Cx<'_, '_>, out: &mut String) {
    loop {
        p.skip_whitespace();
        if p.is_exhausted() {
            break;
        }
        let state = p.state();
        let tok = match p.next() {
            Ok(t) => t.clone(),
            Err(_) => break,
        };
        match tok {
            Token::AtKeyword(name) => at_rule(p, cx, out, &name.to_ascii_lowercase()),
            Token::CDO | Token::CDC => {}
            _ => {
                p.reset(&state);
                qualified(p, cx, out);
            }
        }
    }
}

fn qualified(p: &mut Parser<'_>, cx: &mut Cx<'_, '_>, out: &mut String) {
    let mut sel = Sel::default();
    let _ = p.parse_until_before(Delimiter::CurlyBracketBlock, |p| -> Res {
        sel = selector_list(p, cx, false);
        drain(p);
        Ok(())
    });
    if !matches!(p.next(), Ok(Token::CurlyBracketBlock)) {
        cx.err(p, "6", "expected a { … } block after the selector");
        return;
    }
    let mut body = String::new();
    let _ = p.parse_nested_block(|p| -> Res {
        declarations(p, cx, &sel, &mut body);
        Ok(())
    });
    if sel.ok && !body.is_empty() {
        out.push_str(&sel.css);
        out.push('{');
        out.push_str(body.trim_end_matches(';'));
        out.push('}');
    }
}

// ----------------------------------------------------------------------------- selectors ---

#[derive(Default)]
struct Sel {
    css: String,
    ok: bool,
    complexes: Vec<Complex>,
}

/// What matters about one complex selector for the declaration rules.
#[derive(Default, Clone)]
struct Complex {
    /// Parts anywhere in it.
    parts: BTreeSet<String>,
    /// Parts in its last compound: the element the rule styles.
    subject: BTreeSet<String>,
    pseudo_element: bool,
    focus_visible: bool,
    anchored: bool,
}

fn selector_list(p: &mut Parser<'_>, cx: &mut Cx<'_, '_>, nested: bool) -> Sel {
    let mut sel = Sel {
        ok: true,
        ..Sel::default()
    };
    let mut cur = Complex::default();
    let mut compound: BTreeSet<String> = BTreeSet::new();
    let mut pending_space = false;
    let mut at_start = true;
    let mut empty = true;
    while let Ok(tok) = p.next_including_whitespace() {
        let tok = tok.clone();
        match tok {
            Token::WhiteSpace(_) => {
                if !at_start {
                    pending_space = true;
                }
                continue;
            }
            Token::Comma => {
                finish(&mut sel, &mut cur, &mut compound, cx, p, nested);
                sel.css.push(',');
                pending_space = false;
                at_start = true;
                continue;
            }
            Token::Delim(c @ ('>' | '+' | '~')) => {
                if at_start && !nested {
                    cx.err(p, "6.1", format!("a selector can't start with `{c}`"));
                    sel.ok = false;
                }
                sel.css.push(c);
                compound.clear();
                cur.pseudo_element = false;
                pending_space = false;
                at_start = false;
                continue;
            }
            _ => {}
        }
        if pending_space {
            sel.css.push(' ');
            compound.clear();
            cur.pseudo_element = false;
            pending_space = false;
        }
        at_start = false;
        empty = false;
        match tok {
            Token::Delim('.') => match p.next_including_whitespace() {
                Ok(Token::Ident(c)) => {
                    let c = c.to_string();
                    if PARTS.contains(&c.as_str()) {
                        compound.insert(c.clone());
                        cur.parts.insert(c.clone());
                        cur.anchored = true;
                    } else {
                        cx.err(p, "6.2", format!("`.{c}` isn't a part; themes may only use the class names listed in the specification"));
                        sel.ok = false;
                    }
                    sel.css.push('.');
                    sel.css.push_str(&ident(&c));
                }
                _ => {
                    cx.err(p, "6.1", "expected a class name after `.`");
                    sel.ok = false;
                }
            },
            Token::Ident(e) => {
                let e = e.to_ascii_lowercase();
                if ELEMENTS.contains(&e.as_str()) {
                    sel.css.push_str(&e);
                } else {
                    cx.err(
                        p,
                        "6.1",
                        format!("element `{e}` isn't allowed in selectors"),
                    );
                    sel.ok = false;
                }
            }
            Token::IDHash(_) | Token::Hash(_) => {
                cx.err(p, "6.1", "ID selectors aren't allowed");
                sel.ok = false;
            }
            // allowed: the selector still has to include a part, so `*` can't reach outside it
            Token::Delim('*') => sel.css.push('*'),
            Token::Delim('&') => {
                cx.err(p, "6.1", "nested rules (`&`) aren't allowed");
                sel.ok = false;
            }
            Token::SquareBracketBlock => {
                let mut css = String::new();
                let mut ok = true;
                let _ = p.parse_nested_block(|p| -> Res {
                    ok = attribute(p, cx, &mut css);
                    drain(p);
                    Ok(())
                });
                sel.ok &= ok;
                sel.css.push_str(&css);
            }
            Token::Colon => {
                let ok = pseudo(p, cx, &mut sel.css, &mut cur, &mut compound);
                sel.ok &= ok;
            }
            _ => {
                cx.err(p, "6.1", "unexpected token in selector");
                sel.ok = false;
            }
        }
    }
    if !empty || !at_start {
        finish(&mut sel, &mut cur, &mut compound, cx, p, nested);
    }
    sel
}

fn finish(
    sel: &mut Sel,
    cur: &mut Complex,
    compound: &mut BTreeSet<String>,
    cx: &mut Cx<'_, '_>,
    p: &Parser<'_>,
    nested: bool,
) {
    cur.subject = std::mem::take(compound);
    if !nested && !cur.anchored {
        cx.err(p, "6.1", "every selector must include a part (a `.y-` class) or `:root`, for example `:where(.y-page) h2`");
        sel.ok = false;
    }
    sel.complexes.push(std::mem::take(cur));
}

fn attribute(p: &mut Parser<'_>, cx: &mut Cx<'_, '_>, css: &mut String) -> bool {
    p.skip_whitespace();
    let name = match p.next() {
        Ok(Token::Ident(n)) => n.to_ascii_lowercase(),
        _ => {
            cx.err(p, "6.1", "expected an attribute name");
            return false;
        }
    };
    if !(ATTRIBUTES.contains(&name.as_str()) || name.starts_with("data-y-")) {
        cx.err(
            p,
            "6.1",
            format!("attribute selectors may not test `{name}`"),
        );
        return false;
    }
    css.push('[');
    css.push_str(&name);
    p.skip_whitespace();
    let op = match p.next() {
        Err(_) => {
            css.push(']');
            return true;
        }
        Ok(Token::Delim('=')) => "=",
        Ok(Token::IncludeMatch) => "~=",
        Ok(Token::DashMatch) => "|=",
        Ok(Token::PrefixMatch) => "^=",
        Ok(Token::SuffixMatch) => "$=",
        Ok(Token::SubstringMatch) => "*=",
        _ => {
            cx.err(p, "6.1", "unexpected token in attribute selector");
            return false;
        }
    };
    css.push_str(op);
    p.skip_whitespace();
    match p.next() {
        Ok(Token::Ident(v)) => css.push_str(&ident(v)),
        Ok(Token::QuotedString(v)) => css.push_str(&string(v)),
        _ => {
            cx.err(p, "6.1", "expected a value in attribute selector");
            return false;
        }
    }
    p.skip_whitespace();
    if let Ok(Token::Ident(flag)) = p.next()
        && (flag.eq_ignore_ascii_case("i") || flag.eq_ignore_ascii_case("s"))
    {
        css.push(' ');
        css.push_str(&flag.to_ascii_lowercase());
    }
    css.push(']');
    true
}

fn pseudo(
    p: &mut Parser<'_>,
    cx: &mut Cx<'_, '_>,
    css: &mut String,
    cur: &mut Complex,
    compound: &mut BTreeSet<String>,
) -> bool {
    let tok = match p.next_including_whitespace() {
        Ok(t) => t.clone(),
        Err(_) => {
            cx.err(p, "6.1", "expected a pseudo-class after `:`");
            return false;
        }
    };
    match tok {
        Token::Colon => match p.next_including_whitespace() {
            Ok(Token::Ident(n)) if PSEUDO_ELEMENTS.contains(&n.to_ascii_lowercase().as_str()) => {
                css.push_str("::");
                css.push_str(&n.to_ascii_lowercase());
                cur.pseudo_element = true;
                true
            }
            _ => {
                cx.err(p, "6.1", "this pseudo-element isn't allowed");
                false
            }
        },
        Token::Ident(n) => {
            let n = n.to_ascii_lowercase();
            if matches!(
                n.as_str(),
                "before" | "after" | "marker" | "placeholder" | "selection"
            ) {
                css.push(':');
                css.push_str(&n);
                cur.pseudo_element = true;
                true
            } else if PSEUDO_CLASSES.contains(&n.as_str()) {
                css.push(':');
                css.push_str(&n);
                if n == "root" {
                    cur.anchored = true;
                }
                if n == "focus-visible" {
                    cur.focus_visible = true;
                }
                true
            } else {
                cx.err(p, "6.1", format!("pseudo-class `:{n}` isn't allowed"));
                false
            }
        }
        Token::Function(f) => {
            let f = f.to_ascii_lowercase();
            css.push(':');
            css.push_str(&f);
            css.push('(');
            let mut ok = true;
            let _ = p.parse_nested_block(|p| -> Res {
                match f.as_str() {
                    "not" | "is" | "where" | "has" => {
                        let inner = selector_list(p, cx, true);
                        ok = inner.ok;
                        css.push_str(&inner.css);
                        if f != "not" {
                            for c in &inner.complexes {
                                cur.anchored |= c.anchored;
                                cur.focus_visible |= c.focus_visible;
                                cur.parts.extend(c.parts.iter().cloned());
                                if f != "has" {
                                    compound.extend(c.subject.iter().cloned());
                                }
                            }
                        }
                    }
                    "nth-child" | "nth-last-child" | "nth-of-type" | "nth-last-of-type" => {
                        ok = an_plus_b(p, cx, css);
                    }
                    _ => {
                        cx.err(p, "6.1", format!("pseudo-class `:{f}()` isn't allowed"));
                        ok = false;
                    }
                }
                drain(p);
                Ok(())
            });
            css.push(')');
            ok
        }
        _ => {
            cx.err(p, "6.1", "unexpected token after `:`");
            false
        }
    }
}

/// `2n+1`, `odd`, `-n+3`…
fn an_plus_b(p: &mut Parser<'_>, cx: &mut Cx<'_, '_>, css: &mut String) -> bool {
    let ok_n = |s: &str| {
        let s = s.strip_prefix('-').unwrap_or(s);
        s == "n"
            || s.strip_prefix("n-")
                .is_some_and(|d| !d.is_empty() && d.chars().all(|c| c.is_ascii_digit()))
    };
    let mut pending = false;
    loop {
        let tok = match p.next_including_whitespace() {
            Ok(t) => t.clone(),
            Err(_) => return true,
        };
        if let Token::WhiteSpace(_) = tok {
            pending = true;
            continue;
        }
        if pending && !css.ends_with('(') {
            css.push(' ');
        }
        pending = false;
        let good = match &tok {
            Token::Number {
                int_value: Some(_), ..
            }
            | Token::Delim('+' | '-') => true,
            Token::Ident(s) => {
                matches!(s.to_ascii_lowercase().as_str(), "odd" | "even")
                    || ok_n(&s.to_ascii_lowercase())
            }
            Token::Dimension {
                int_value: Some(_),
                unit,
                ..
            } => ok_n(&unit.to_ascii_lowercase()),
            _ => false,
        };
        if !good {
            cx.err(p, "6.1", "expected an+b in :nth-child()");
            return false;
        }
        let _ = tok.to_css(css);
    }
}

// -------------------------------------------------------------------------- declarations ---

/// A parsed value and the facts the declaration rules look at.
#[derive(Default)]
struct Val {
    css: String,
    ok: bool,
    idents: Vec<String>,
    strings: Vec<String>,
    functions: Vec<String>,
    /// Numbers with their unit ("" for plain numbers, "%" for percentages).
    numbers: Vec<(f32, String)>,
    /// The smallest argument of any scale function.
    min_scale: Option<f32>,
}

fn declarations(p: &mut Parser<'_>, cx: &mut Cx<'_, '_>, sel: &Sel, out: &mut String) {
    let protected = sel.complexes.iter().any(|c| {
        !c.pseudo_element
            && (c.subject.iter().any(|s| PROTECTED.contains(&s.as_str()))
                || c.parts
                    .iter()
                    .any(|s| PROTECTED_CONTAINERS.contains(&s.as_str())))
    });
    let sticky_ok = !sel.complexes.is_empty()
        && sel
            .complexes
            .iter()
            .all(|c| c.subject.iter().any(|s| STICKY.contains(&s.as_str())));
    let focus = sel.complexes.iter().any(|c| c.focus_visible);
    let (mut outline_removed, mut replaced) = (false, false);
    loop {
        p.skip_whitespace();
        if p.is_exhausted() {
            break;
        }
        let tok = match p.next() {
            Ok(t) => t.clone(),
            Err(_) => break,
        };
        let name = match tok {
            Token::Ident(n) => n.to_ascii_lowercase(),
            Token::Semicolon => continue,
            _ => {
                cx.err(
                    p,
                    "6",
                    "only declarations are allowed inside a rule (no nested rules)",
                );
                let _ = p.parse_until_after(Delimiter::Semicolon, |p| -> Res {
                    drain(p);
                    Ok(())
                });
                continue;
            }
        };
        if p.expect_colon().is_err() {
            cx.err(p, "6", format!("expected `:` after `{name}`"));
            let _ = p.parse_until_after(Delimiter::Semicolon, |p| -> Res {
                drain(p);
                Ok(())
            });
            continue;
        }
        let mut v = Val::default();
        let _ = p.parse_until_before(Delimiter::Semicolon, |p| -> Res {
            v = values(
                p,
                cx,
                if name.starts_with("--") {
                    "--var"
                } else {
                    &name
                },
            );
            drain(p);
            Ok(())
        });
        let _ = p.next();
        if let Some(var) = name.strip_prefix("--") {
            // a theme may set its own declared variables on any element (a per-state colour,
            // say); tokens and unknown names stay off limits
            if var.starts_with("y-") || !cx.env.vars.contains(var) {
                cx.err(
                    p,
                    "3",
                    format!("`{name}`: declare it in theme.toml [vars] first (tokens, --y-…, are set in [tokens])"),
                );
            } else if v.ok && !v.css.is_empty() {
                out.push_str(&name);
                out.push(':');
                out.push_str(&v.css);
                out.push(';');
            }
            continue;
        }
        if !PROPERTIES.contains(&name.as_str()) {
            cx.err(p, "6.4", format!("property `{name}` isn't allowed"));
            continue;
        }
        if !v.ok || v.css.is_empty() {
            continue;
        }
        let bad = |cx: &mut Cx<'_, '_>, rule: &'static str, msg: String| {
            cx.err(p, rule, msg);
            false
        };
        let mut keep = true;
        match name.as_str() {
            "content" => {
                let idents_ok = v.idents.iter().all(|i| {
                    matches!(
                        i.as_str(),
                        "none"
                            | "normal"
                            | "open-quote"
                            | "close-quote"
                            | "no-open-quote"
                            | "no-close-quote"
                    )
                });
                let strings_ok = v
                    .strings
                    .iter()
                    .all(|s| s.chars().count() <= 3 && !s.chars().any(char::is_alphanumeric));
                let funcs_ok = v
                    .functions
                    .iter()
                    .all(|f| f == "counter" || f == "counters" || f == "var");
                if !(idents_ok && strings_ok && funcs_ok) {
                    keep = bad(cx, "6.4", "`content` may only be none, \"\", a counter, or up to 3 non-letter characters".into());
                }
            }
            "position" if v.idents.iter().any(|i| i == "fixed") => {
                keep = bad(cx, "6.4", "`position: fixed` isn't allowed".into());
            }
            "position" if v.idents.iter().any(|i| i == "sticky") && !sticky_ok => {
                keep = bad(cx, "6.4", "`position: sticky` is allowed only on .y-header, .y-section-title and .y-group-head".into());
            }
            _ => {}
        }
        if protected && hides(&name, &v) {
            keep = bad(
                cx,
                "6.4",
                format!(
                    "`{name}: {}` would hide a protected part (the banner, incidents, statuses, component names, section titles or navigation)",
                    v.css
                ),
            );
        }
        if matches!(name.as_str(), "animation" | "animation-duration") {
            let long = v
                .numbers
                .iter()
                .any(|(n, u)| (u == "s" && *n > 1.0) || (u == "ms" && *n > 1000.0));
            if long {
                keep = bad(
                    cx,
                    "6.4",
                    "animations may run at most 1 second per cycle".into(),
                );
            }
            if protected && v.idents.iter().any(|i| i == "infinite") {
                keep = bad(
                    cx,
                    "6.4",
                    "animations may not loop on a protected part".into(),
                );
            }
        }
        if name == "animation-iteration-count"
            && protected
            && v.idents.iter().any(|i| i == "infinite")
        {
            keep = bad(
                cx,
                "6.4",
                "animations may not loop on a protected part".into(),
            );
        }
        if focus {
            if matches!(name.as_str(), "outline" | "outline-style" | "outline-width")
                && (v.idents.iter().any(|i| i == "none") || v.css == "0" || v.css == "0px")
            {
                outline_removed = true;
            }
            if (name == "box-shadow" && !v.idents.iter().any(|i| i == "none"))
                || name.starts_with("border")
            {
                replaced = true;
            }
        }
        if keep {
            out.push_str(&name);
            out.push(':');
            out.push_str(&v.css);
            out.push(';');
        }
    }
    if focus && outline_removed && !replaced {
        cx.err(p, "8", "removing the outline on :focus-visible needs a visible box-shadow or border in the same rule");
    }
}

/// Whether a declaration hides what it styles (section 6.4).
fn hides(name: &str, v: &Val) -> bool {
    let first = v.numbers.first();
    match name {
        "display" => v.idents.iter().any(|i| i == "none"),
        "visibility" => v.idents.iter().any(|i| i == "hidden" || i == "collapse"),
        "opacity" => {
            first.is_some_and(|(n, u)| (u.is_empty() && *n < 0.6) || (u == "%" && *n < 60.0))
        }
        "font-size" => first.is_some_and(|(n, u)| match u.as_str() {
            "px" => *n < 10.0,
            "rem" | "em" => *n < 0.625,
            "" => *n == 0.0,
            _ => false,
        }),
        "clip-path" => !(v.idents.len() == 1 && v.idents[0] == "none") && !corner_cut(&v.css),
        "transform" | "scale" => {
            v.min_scale.is_some_and(|s| s < 0.5)
                || (name == "scale" && v.numbers.iter().any(|(n, u)| u.is_empty() && *n < 0.5))
        }
        _ => false,
    }
}

/// A `polygon()` that only trims corners: every coordinate is an edge (`0`, `100%`) or within
/// 32 px of one (`22px`, `calc(100% - 22px)`).
fn corner_cut(css: &str) -> bool {
    let Some(inner) = css
        .strip_prefix("polygon(")
        .and_then(|s| s.strip_suffix(')'))
    else {
        return false;
    };
    let near = |px: &str| {
        px.strip_suffix("px")
            .and_then(|n| n.parse::<f32>().ok())
            .is_some_and(|n| (0.0..=32.0).contains(&n))
    };
    let coord = |c: &str| {
        c == "0"
            || c == "100%"
            || near(c)
            || c.strip_prefix("calc(100% - ")
                .and_then(|r| r.strip_suffix(')'))
                .is_some_and(near)
    };
    let mut depth = 0;
    let mut points = vec![String::new()];
    for ch in inner.chars() {
        match ch {
            '(' => depth += 1,
            ')' => depth -= 1,
            ',' if depth == 0 => {
                points.push(String::new());
                continue;
            }
            _ => {}
        }
        if let Some(last) = points.last_mut() {
            last.push(ch);
        }
    }
    points.len() >= 3
        && points.iter().all(|pt| {
            // split "x y" at the top-level space
            let mut depth = 0;
            let split = pt.char_indices().find(|&(_, ch)| {
                match ch {
                    '(' => depth += 1,
                    ')' => depth -= 1,
                    _ => {}
                }
                ch == ' ' && depth == 0
            });
            split.is_some_and(|(i, _)| coord(pt[..i].trim()) && coord(pt[i + 1..].trim()))
        })
}

/// Parses a value until the end of the current block, checking every token.
fn values(p: &mut Parser<'_>, cx: &mut Cx<'_, '_>, prop: &str) -> Val {
    let mut v = Val {
        ok: true,
        ..Val::default()
    };
    walk(p, cx, prop, &mut v);
    v
}

fn walk(p: &mut Parser<'_>, cx: &mut Cx<'_, '_>, prop: &str, v: &mut Val) {
    let mut pending = false;
    while let Ok(tok) = p.next_including_whitespace() {
        let tok = tok.clone();
        if let Token::WhiteSpace(_) = tok {
            pending = true;
            continue;
        }
        if pending
            && !v.css.is_empty()
            && !v.css.ends_with(['(', ',', ' '])
            && !matches!(tok, Token::Comma)
        {
            v.css.push(' ');
        }
        pending = false;
        match tok {
            Token::Ident(s) => {
                v.idents.push(s.to_ascii_lowercase());
                v.css.push_str(&ident(&s));
            }
            Token::Number { value, .. } => {
                v.numbers.push((value, String::new()));
                let _ = tok.to_css(&mut v.css);
            }
            Token::Percentage { unit_value, .. } => {
                v.numbers.push((unit_value * 100.0, "%".into()));
                let _ = tok.to_css(&mut v.css);
            }
            Token::Dimension {
                value, ref unit, ..
            } => {
                let u = unit.to_ascii_lowercase();
                if !UNITS.contains(&u.as_str()) {
                    cx.err(p, "6.4", format!("unit `{u}` isn't allowed"));
                    v.ok = false;
                }
                v.numbers.push((value, u));
                let _ = tok.to_css(&mut v.css);
            }
            Token::QuotedString(s) => {
                if STRING_PROPERTIES.contains(&prop) {
                    v.strings.push(s.to_string());
                    v.css.push_str(&string(&s));
                } else {
                    cx.err(
                        p,
                        "6.4",
                        format!("quoted strings aren't allowed in `{prop}`"),
                    );
                    v.ok = false;
                }
            }
            Token::Hash(h) | Token::IDHash(h) => {
                if matches!(h.len(), 3 | 4 | 6 | 8) && h.chars().all(|c| c.is_ascii_hexdigit()) {
                    v.css.push('#');
                    v.css.push_str(&h);
                } else {
                    cx.err(p, "6.4", format!("`#{h}` isn't a colour"));
                    v.ok = false;
                }
            }
            Token::Comma => v.css.push(','),
            Token::Delim(c @ ('/' | '+' | '-' | '*')) => v.css.push(c),
            Token::Delim('!') => {
                cx.err(
                    p,
                    "6.4",
                    "`!important` isn't allowed; the engine's layers make it unnecessary",
                );
                v.ok = false;
            }
            Token::UnquotedUrl(u) => url(p, cx, &u, v),
            Token::Function(f) => {
                let f = f.to_ascii_lowercase();
                match f.as_str() {
                    "url" => {
                        let mut target = None;
                        let _ = p.parse_nested_block(|p| -> Res {
                            if let Ok(Token::QuotedString(s)) = p.next() {
                                target = Some(s.to_string());
                            }
                            drain(p);
                            Ok(())
                        });
                        match target {
                            Some(t) => url(p, cx, &t, v),
                            None => {
                                cx.err(p, "6.4", "url() needs a quoted path");
                                v.ok = false;
                            }
                        }
                    }
                    "var" => {
                        v.functions.push(f);
                        v.css.push_str("var(");
                        let _ = p.parse_nested_block(|p| -> Res {
                            var(p, cx, prop, v);
                            drain(p);
                            Ok(())
                        });
                        v.css.push(')');
                    }
                    _ if FUNCTIONS.contains(&f.as_str()) => {
                        v.css.push_str(&f);
                        v.css.push('(');
                        let is_scale =
                            matches!(f.as_str(), "scale" | "scalex" | "scaley" | "scale3d");
                        v.functions.push(f);
                        let start = v.numbers.len();
                        let _ = p.parse_nested_block(|p| -> Res {
                            walk(p, cx, prop, v);
                            Ok(())
                        });
                        if is_scale {
                            let min = v.numbers[start..]
                                .iter()
                                .map(|(n, u)| if u == "%" { n / 100.0 } else { *n })
                                .fold(f32::INFINITY, f32::min);
                            if min.is_finite() {
                                v.min_scale = Some(v.min_scale.map_or(min, |m| m.min(min)));
                            }
                        }
                        v.css.push(')');
                    }
                    _ => {
                        cx.err(p, "6.4", format!("function `{f}()` isn't allowed"));
                        v.ok = false;
                    }
                }
            }
            Token::ParenthesisBlock => {
                v.css.push('(');
                let _ = p.parse_nested_block(|p| -> Res {
                    walk(p, cx, prop, v);
                    Ok(())
                });
                v.css.push(')');
            }
            _ => {
                cx.err(
                    p,
                    "6.4",
                    format!("unexpected token in the value of `{prop}`"),
                );
                v.ok = false;
            }
        }
    }
}

/// `var(--name[, fallback])`: the name must be a token, the theme's own variable, or an
/// engine variable themes may read.
fn var(p: &mut Parser<'_>, cx: &mut Cx<'_, '_>, prop: &str, v: &mut Val) {
    p.skip_whitespace();
    let name = match p.next() {
        Ok(Token::Ident(n)) if n.starts_with("--") => n.to_string(),
        _ => {
            cx.err(p, "6.4", "var() needs a --name");
            v.ok = false;
            return;
        }
    };
    let bare = &name[2..];
    let known = bare.strip_prefix("y-").is_some_and(crate::tokens::is_token)
        || ENGINE_VARS.contains(&bare)
        || (!bare.starts_with("y-") && cx.env.vars.contains(bare));
    if !known {
        cx.err(
            p,
            "6.4",
            format!("`{name}` isn't a token, one of this theme's [vars], or an engine variable"),
        );
        v.ok = false;
    }
    v.css.push_str(&ident(&name));
    p.skip_whitespace();
    if let Ok(Token::Comma) = p.next() {
        v.css.push(',');
        walk(p, cx, prop, v);
    }
}

fn url(p: &Parser<'_>, cx: &mut Cx<'_, '_>, target: &str, v: &mut Val) {
    let clean = target.strip_prefix("./").unwrap_or(target);
    let safe = clean.starts_with("assets/")
        && !clean.contains("..")
        && clean
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._/-".contains(c));
    match cx.env.assets.get(clean).filter(|_| safe) {
        Some(served) => {
            v.css.push_str("url(");
            v.css.push_str(&string(served));
            v.css.push(')');
        }
        None => {
            cx.err(
                p,
                "6.4",
                format!("url(\"{target}\") must point at a file in this theme's assets/ folder"),
            );
            v.ok = false;
        }
    }
}

// ------------------------------------------------------------------------------ at-rules ---

fn at_rule(p: &mut Parser<'_>, cx: &mut Cx<'_, '_>, out: &mut String, name: &str) {
    match name {
        "media" | "container" | "supports" => {
            let mut prelude = String::new();
            let mut ok = true;
            let _ = p.parse_until_before(Delimiter::CurlyBracketBlock, |p| -> Res {
                ok = condition(p, cx, name, &mut prelude);
                drain(p);
                Ok(())
            });
            if !matches!(p.next(), Ok(Token::CurlyBracketBlock)) {
                cx.err(p, "6.3", format!("expected a {{ … }} block after @{name}"));
                return;
            }
            let mut inner = String::new();
            let _ = p.parse_nested_block(|p| -> Res {
                rules(p, cx, &mut inner);
                Ok(())
            });
            if ok && !inner.is_empty() {
                out.push('@');
                out.push_str(name);
                out.push(' ');
                out.push_str(prelude.trim());
                out.push('{');
                out.push_str(&inner);
                out.push('}');
            }
        }
        "keyframes" => keyframes(p, cx, out),
        _ => {
            cx.err(p, "6.3", format!("@{name} isn't allowed"));
            let _ = p.parse_until_after(
                Delimiter::Semicolon | Delimiter::CurlyBracketBlock,
                |p| -> Res {
                    drain(p);
                    Ok(())
                },
            );
            // a block, if there was one, was consumed with the prelude
        }
    }
}

/// The prelude of @media, @container or @supports.
fn condition(p: &mut Parser<'_>, cx: &mut Cx<'_, '_>, at: &str, css: &mut String) -> bool {
    let mut ok = true;
    let mut pending = false;
    let mut first = true;
    loop {
        let tok = match p.next_including_whitespace() {
            Ok(t) => t.clone(),
            Err(_) => return ok,
        };
        if let Token::WhiteSpace(_) = tok {
            pending = true;
            continue;
        }
        if pending && !css.is_empty() && !css.ends_with('(') {
            css.push(' ');
        }
        pending = false;
        match tok {
            Token::Ident(w) => {
                let w = w.to_ascii_lowercase();
                let named_container = at == "container" && first;
                if MEDIA_WORDS.contains(&w.as_str()) || named_container {
                    css.push_str(&ident(&w));
                } else {
                    cx.err(p, "6.3", format!("`{w}` isn't allowed in @{at}"));
                    ok = false;
                }
            }
            Token::Comma if at == "media" => css.push(','),
            Token::ParenthesisBlock => {
                css.push('(');
                let _ = p.parse_nested_block(|p| -> Res {
                    ok &= feature(p, cx, at, css);
                    drain(p);
                    Ok(())
                });
                css.push(')');
            }
            _ => {
                cx.err(p, "6.3", format!("unexpected token in @{at}"));
                ok = false;
            }
        }
        first = false;
    }
}

/// One bracketed condition: `(max-width: 720px)`, `(width >= 40rem)`, `(display: grid)`, or a
/// nested condition.
fn feature(p: &mut Parser<'_>, cx: &mut Cx<'_, '_>, at: &str, css: &mut String) -> bool {
    let state = p.state();
    p.skip_whitespace();
    // @supports (property: value)
    if at == "supports" {
        if let Ok(Token::Ident(prop)) = p.next() {
            let prop = prop.to_ascii_lowercase();
            if p.expect_colon().is_ok() {
                if !PROPERTIES.contains(&prop.as_str()) {
                    cx.err(
                        p,
                        "6.3",
                        format!("@supports may only test allowed properties, not `{prop}`"),
                    );
                    return false;
                }
                let v = values(p, cx, &prop);
                css.push_str(&prop);
                css.push(':');
                css.push_str(&v.css);
                return v.ok;
            }
        }
        p.reset(&state);
        return condition(p, cx, at, css);
    }
    let features = if at == "container" {
        CONTAINER_FEATURES
    } else {
        MEDIA_FEATURES
    };
    let mut ok = true;
    let mut pending = false;
    loop {
        let tok = match p.next_including_whitespace() {
            Ok(t) => t.clone(),
            Err(_) => return ok,
        };
        if let Token::WhiteSpace(_) = tok {
            pending = true;
            continue;
        }
        if pending && !css.ends_with(['(', ':']) {
            css.push(' ');
        }
        pending = false;
        match &tok {
            Token::Ident(w) => {
                let w = w.to_ascii_lowercase();
                if features.contains(&w.as_str()) || MEDIA_WORDS.contains(&w.as_str()) {
                    css.push_str(&w);
                } else {
                    cx.err(p, "6.3", format!("`{w}` isn't an allowed feature in @{at}"));
                    ok = false;
                }
            }
            Token::Number { .. } | Token::Colon | Token::Delim('<' | '>' | '=' | '/') => {
                let _ = tok.to_css(css);
            }
            Token::Dimension { unit, .. }
                if UNITS.contains(&unit.to_ascii_lowercase().as_str()) =>
            {
                let _ = tok.to_css(css);
            }
            Token::ParenthesisBlock => {
                css.push('(');
                let _ = p.parse_nested_block(|p| -> Res {
                    ok &= feature(p, cx, at, css);
                    drain(p);
                    Ok(())
                });
                css.push(')');
            }
            _ => {
                cx.err(p, "6.3", format!("unexpected token in @{at}"));
                ok = false;
            }
        }
    }
}

fn keyframes(p: &mut Parser<'_>, cx: &mut Cx<'_, '_>, out: &mut String) {
    let mut name = None;
    let _ = p.parse_until_before(Delimiter::CurlyBracketBlock, |p| -> Res {
        if let Ok(Token::Ident(n)) = p.next() {
            name = Some(n.to_string());
        }
        drain(p);
        Ok(())
    });
    let Some(name) = name.filter(|n| !n.is_empty()) else {
        cx.err(p, "6.3", "@keyframes needs a name");
        return;
    };
    if !matches!(p.next(), Ok(Token::CurlyBracketBlock)) {
        cx.err(p, "6.3", "expected a { … } block after @keyframes");
        return;
    }
    let mut inner = String::new();
    let empty = Sel {
        ok: true,
        ..Sel::default()
    };
    let _ = p.parse_nested_block(|p| -> Res {
        loop {
            p.skip_whitespace();
            if p.is_exhausted() {
                break;
            }
            let mut stops = String::new();
            let mut ok = true;
            let _ = p.parse_until_before(Delimiter::CurlyBracketBlock, |p| -> Res {
                loop {
                    match p.next() {
                        Ok(Token::Ident(s))
                            if s.eq_ignore_ascii_case("from") || s.eq_ignore_ascii_case("to") =>
                        {
                            stops.push_str(&s.to_ascii_lowercase())
                        }
                        Ok(t @ Token::Percentage { .. }) => {
                            let _ = t.to_css(&mut stops);
                        }
                        Ok(Token::Comma) => stops.push(','),
                        Ok(_) => ok = false,
                        Err(_) => break,
                    }
                }
                Ok(())
            });
            if !matches!(p.next(), Ok(Token::CurlyBracketBlock)) || !ok || stops.is_empty() {
                cx.err(p, "6.3", "keyframe selectors are from, to or percentages");
                break;
            }
            let mut body = String::new();
            let _ = p.parse_nested_block(|p| -> Res {
                declarations(p, cx, &empty, &mut body);
                Ok(())
            });
            inner.push_str(&stops);
            inner.push('{');
            inner.push_str(body.trim_end_matches(';'));
            inner.push('}');
        }
        Ok(())
    });
    out.push_str("@keyframes ");
    out.push_str(&ident(&name));
    out.push('{');
    out.push_str(&inner);
    out.push('}');
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(css: &str) -> (String, Vec<Problem>) {
        let assets = BTreeMap::from([(
            "assets/grain.webp".to_owned(),
            "/t/grain-abc.webp".to_owned(),
        )]);
        let vars = BTreeSet::from(["glow".to_owned()]);
        let env = Env {
            file: "theme.css",
            assets: &assets,
            vars: &vars,
        };
        let mut problems = Vec::new();
        let out = rewrite(css, &env, &mut problems);
        (out, problems)
    }

    fn ok(css: &str) -> String {
        let (out, p) = run(css);
        assert!(p.is_empty(), "{css}\n{p:#?}");
        out
    }

    fn bad(css: &str, needle: &str) {
        let (_, p) = run(css);
        assert!(
            p.iter().any(|p| p.message.contains(needle)),
            "expected `{needle}` for {css}\n{p:#?}"
        );
    }

    #[test]
    fn rewrites_what_is_allowed() {
        assert_eq!(
            ok(
                "/* hi */ .y-banner  h1 , .y-status[data-status=partial]::before { color : var( --y-ink ) ; background:url('assets/grain.webp') }"
            ),
            ".y-banner h1,.y-status[data-status=partial]::before{color:var(--y-ink);background:url(\"/t/grain-abc.webp\")}"
        );
        assert_eq!(
            ok(":where(.y-page) h2{margin:0 0 .5rem}"),
            ":where(.y-page) h2{margin:0 0 0.5rem}"
        );
        assert_eq!(
            ok("@media (max-width:720px){.y-bars li:nth-child(-n+60){display:none}}"),
            "@media (max-width:720px){.y-bars li:nth-child(-n+60){display:none}}"
        );
        assert_eq!(
            ok(".y-card{box-shadow:0 1px 2px var(--glow),inset 0 0 0 1px rgba(255,255,255,.4)}"),
            ".y-card{box-shadow:0 1px 2px var(--glow),inset 0 0 0 1px rgba(255,255,255,0.4)}"
        );
        ok(".y-banner::after{content:\"\"}.y-meta>*+*::before{content:\"·\"}");
        ok("@keyframes pulse{from{opacity:1}50%{opacity:.5}}.y-legend{animation:pulse .8s ease 2}");
        ok(".y-header{position:sticky;top:0}");
        ok(".y-banner{clip-path:polygon(0 0,calc(100% - 22px) 0,100% 22px,100% 100%,0 100%)}");
        ok(".y-card{color:var(--y-status-colour,var(--y-ink))}");
        ok(".y-button:focus-visible{outline:none;box-shadow:0 0 0 3px var(--y-accent)}");
        ok("@supports (backdrop-filter:blur(4px)){.y-card{backdrop-filter:blur(4px)}}");
    }

    #[test]
    fn rejects_what_is_not() {
        bad("a{color:red}", "must include a part");
        bad(".banner{color:red}", "isn't a part");
        bad("#x.y-card{color:red}", "ID selectors");
        bad(".y-input[value^=a]{color:red}", "may not test `value`");
        bad(
            ".y-card{background:url(https://evil.example/x.png)}",
            "assets/ folder",
        );
        bad(
            ".y-card{background:url(\"data:image/png;base64,AAAA\")}",
            "assets/ folder",
        );
        bad(".y-card{background:url(assets/../x.png)}", "assets/ folder");
        bad("@import url(x.css);", "@import");
        bad("@font-face{font-family:x}", "@font-face");
        bad(".y-card{color:red!important}", "!important");
        bad(".y-card{--x:1}", "[vars]");
        bad(".y-card{--y-ink:red}", "[vars]");
        ok(".y-card{--glow:4px}");
        bad(".y-card{behavior:url(x.htc)}", "isn't allowed");
        bad(".y-card{-moz-binding:url(x)}", "isn't allowed");
        bad(".y-card{width:expression(alert(1))}", "expression");
        bad(".y-card::before{content:\"All good\"}", "content");
        bad(".y-card{position:fixed}", "fixed");
        bad(".y-legend{position:sticky}", "sticky");
        bad(".y-banner{display:none}", "protected");
        bad(".y-banner h1{opacity:.2}", "protected");
        bad(".y-status{transform:scale(.1)}", "protected");
        bad(".y-banner{clip-path:inset(0 0 100% 0)}", "protected");
        bad(
            ".y-banner{clip-path:polygon(0 0,50% 0,50% 50%)}",
            "protected",
        );
        bad(".y-incident p{font-size:2px}", "protected");
        bad(".y-card{color:var(--secret)}", "isn't a token");
        bad(".y-card{animation:x 5s}", "1 second");
        bad(".y-button:focus-visible{outline:none}", ":focus-visible");
        bad(".y-card{.y-badge{color:red}}", "nested");
        bad(
            "@media (prefers-color-scheme:dark){.y-card{color:red}}",
            "isn't an allowed feature",
        );
        bad(".y-card{color:attr(data-x)}", "attr");
    }

    #[test]
    fn escapes_do_not_get_through() {
        // escaped property names are unescaped before the allow-list check
        bad(".y-card{\\62 ehavior:url(x)}", "isn't allowed");
        // an escaped url() function is still a url()
        bad(
            ".y-card{background:\\75 rl(https://evil.example/x)}",
            "assets/ folder",
        );
    }
}

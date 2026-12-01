//! Builds the built-in status page themes in `themes/` through the theme validator, the same
//! way an installed theme is built. Writes each rewritten stylesheet to `OUT_DIR`, plus
//! `themes.rs`, which maps a theme id to its stylesheet and layout. A built-in theme that
//! breaks the specification fails the build.

use std::fmt::Write as _;
use std::path::Path;

fn main() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("themes");
    println!("cargo:rerun-if-changed={}", src.display());
    let out = std::env::var("OUT_DIR").expect("OUT_DIR");
    let mut failed = Vec::new();
    let mut dirs: Vec<_> = std::fs::read_dir(&src)
        .expect("themes/")
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    dirs.sort();
    let mut css_arms = String::new();
    let mut layout_arms = String::new();
    for dir in dirs {
        println!("cargo:rerun-if-changed={}", dir.display());
        for f in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
            println!("cargo:rerun-if-changed={}", f.path().display());
        }
        let theme = yasp_theme::Source::read_dir(&dir).expect("read theme");
        let prefix = format!("/static/themes/{}", theme.id);
        match yasp_theme::build(&theme, &prefix) {
            Ok(built) => {
                assert!(
                    built.files.is_empty(),
                    "built-in themes don't ship assets yet"
                );
                let file = format!("theme-{}.css", built.id);
                std::fs::write(Path::new(&out).join(&file), &built.css).expect("write theme");
                let _ = writeln!(
                    css_arms,
                    "        {:?} => include_str!(concat!(env!(\"OUT_DIR\"), \"/{file}\")),",
                    built.id
                );
                let l = &built.manifest.layout;
                let sections = l.sections.as_ref().map_or_else(
                    || "[\"maintenance\", \"components\", \"metrics\", \"recent\"]".to_owned(),
                    |s| {
                        format!(
                            "[{}]",
                            s.iter()
                                .map(|x| format!("{:?}", x.as_str()))
                                .collect::<Vec<_>>()
                                .join(", ")
                        )
                    },
                );
                let _ = writeln!(
                    layout_arms,
                    "        {:?} => ThemeLayout {{ width: {:?}, header: {:?}, banner: {:?}, components: {:?}, legend: {:?}, footer: {:?}, sections: {sections} }},",
                    built.id,
                    l.width.map_or("default", |v| v.as_str()),
                    l.header.map_or("bar", |v| v.as_str()),
                    l.banner.map_or("block", |v| v.as_str()),
                    l.components.map_or("rows", |v| v.as_str()),
                    l.legend.map_or("bottom", |v| v.as_str()),
                    l.footer.map_or("row", |v| v.as_str()),
                );
            }
            Err(problems) => failed.extend(
                problems
                    .into_iter()
                    .map(|p| format!("themes/{}/{p}", theme.id)),
            ),
        }
    }
    assert!(
        failed.is_empty(),
        "built-in themes break the theme specification:\n{}",
        failed.join("\n")
    );
    let code = format!(
        "/// Each built-in theme's stylesheet, layered over the base stylesheet.\n\
         pub(crate) fn theme_css(theme: &str) -> &'static str {{\n    match theme {{\n{css_arms}        _ => \"\",\n    }}\n}}\n\n\
         /// Each built-in theme's layout options (specification section 5).\n\
         pub(crate) fn theme_layout(theme: &str) -> ThemeLayout {{\n    match theme {{\n{layout_arms}        _ => ThemeLayout::DEFAULT,\n    }}\n}}\n"
    );
    std::fs::write(Path::new(&out).join("themes.rs"), code).expect("write themes.rs");
}

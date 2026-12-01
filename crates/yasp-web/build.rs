//! Builds the built-in status page themes in `themes/` through the theme validator, the same
//! way an installed theme is built, and writes the rewritten stylesheets to `OUT_DIR`. A
//! built-in theme that breaks the specification fails the build.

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
                std::fs::write(
                    Path::new(&out).join(format!("theme-{}.css", built.id)),
                    built.css,
                )
                .expect("write theme");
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
}

//! Generates the list of built-in theme ids from `themes/catalogue.toml` at the repository root.

use std::path::Path;

fn main() {
    let cat = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../themes/catalogue.toml");
    println!("cargo:rerun-if-changed={}", cat.display());
    let text = std::fs::read_to_string(&cat).expect("themes/catalogue.toml");
    let table: toml::Table = text.parse().expect("catalogue.toml is valid TOML");
    let ids: Vec<String> = table["builtin"]
        .as_array()
        .expect("builtin = [...]")
        .iter()
        .map(|v| v.as_str().expect("theme ids are strings").to_owned())
        .collect();
    assert!(!ids.is_empty(), "catalogue.toml lists no built-in themes");
    let list = ids
        .iter()
        .map(|i| format!("{i:?}"))
        .collect::<Vec<_>>()
        .join(", ");
    let out = std::env::var("OUT_DIR").expect("OUT_DIR");
    std::fs::write(
        Path::new(&out).join("themes.rs"),
        format!("/// The themes a page can use, by id, from `themes/catalogue.toml`. The first is the default.\npub const THEMES: &[&str] = &[{list}];\n"),
    )
    .expect("write themes.rs");
}

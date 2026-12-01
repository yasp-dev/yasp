# Built-in themes

A copy of the themes in [yasp-dev/themes](https://github.com/yasp-dev/themes), which is where
they're made and reviewed. `catalogue.toml` lists the ones yasp compiles in; `SOURCE` records
the commit they came from.

To update: `cargo xtask sync-themes ../themes` (a checkout of that repository). yasp's build runs
every listed theme through the theme validator (`crates/yasp-theme`) and fails if one breaks the
[theme specification](https://github.com/yasp-dev/themes/blob/main/SPEC.md).

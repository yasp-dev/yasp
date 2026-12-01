//! `cargo xtask sync-themes <checkout>`: copies the built-in themes from a checkout of
//! github.com/yasp-dev/themes into `themes/`, and records the commit they came from.

use std::path::{Path, PathBuf};
use std::process::Command;

pub(crate) fn run(src: &Path) -> Result<(), String> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("themes");
    let catalogue = std::fs::read_to_string(src.join("catalogue.toml"))
        .map_err(|e| format!("{}: {e}", src.join("catalogue.toml").display()))?;
    let ids = builtin_ids(&catalogue)?;
    // replace every theme folder, so a theme removed upstream goes here too
    for entry in std::fs::read_dir(&root)
        .map_err(|e| e.to_string())?
        .flatten()
    {
        if entry.path().is_dir() {
            std::fs::remove_dir_all(entry.path()).map_err(|e| e.to_string())?;
        }
    }
    for id in &ids {
        copy_dir(&src.join("themes").join(id), &root.join(id))
            .map_err(|e| format!("theme {id}: {e}"))?;
    }
    std::fs::write(root.join("catalogue.toml"), catalogue).map_err(|e| e.to_string())?;
    let rev = Command::new("git")
        .arg("-C")
        .arg(src)
        .args(["rev-parse", "HEAD"])
        .output()
        .map_err(|e| e.to_string())?;
    let rev = String::from_utf8_lossy(&rev.stdout).trim().to_owned();
    let dirty = Command::new("git")
        .arg("-C")
        .arg(src)
        .args(["status", "--porcelain"])
        .output()
        .is_ok_and(|o| !o.stdout.is_empty());
    std::fs::write(
        root.join("SOURCE"),
        format!(
            "{rev}{}\n",
            if dirty {
                " (with uncommitted changes)"
            } else {
                ""
            }
        ),
    )
    .map_err(|e| e.to_string())?;
    println!(
        "copied {} themes from {} at {rev}",
        ids.len(),
        src.display()
    );
    Ok(())
}

/// The ids in `builtin = [ … ]`, without pulling in a TOML parser for one array of strings.
fn builtin_ids(catalogue: &str) -> Result<Vec<String>, String> {
    let start = catalogue
        .find("builtin")
        .ok_or("catalogue.toml has no builtin list")?;
    let rest = &catalogue[start..];
    let open = rest.find('[').ok_or("builtin isn't a list")?;
    let close = rest.find(']').ok_or("builtin isn't a list")?;
    let ids: Vec<String> = rest[open + 1..close]
        .lines()
        .map(|l| l.split('#').next().unwrap_or_default())
        .flat_map(|l| l.split(','))
        .map(|s| s.trim().trim_matches('"').to_owned())
        .filter(|s| !s.is_empty())
        .collect();
    if ids.iter().any(|i| {
        !i.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    }) {
        return Err("theme ids are lowercase letters, digits and hyphens".into());
    }
    Ok(ids)
}

fn copy_dir(from: &Path, to: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(to)?;
    for entry in std::fs::read_dir(from)?.flatten() {
        let ty = entry.file_type()?;
        let dest = to.join(entry.file_name());
        if ty.is_dir() {
            copy_dir(&entry.path(), &dest)?;
        } else if ty.is_file() {
            std::fs::copy(entry.path(), dest)?;
        }
    }
    Ok(())
}

//! The theme validator measures contrast against yasp's own token values for anything a theme
//! leaves out. These must match the status page stylesheet exactly.

const CSS: &str = include_str!("../templates/public/style.css");

fn block(start: &str) -> String {
    let at = CSS.find(start).expect("block");
    let body = &CSS[at + start.len()..];
    let body = &body[..body.find('}').expect("end of block")];
    let mono = CSS
        .split("--y-mono:")
        .nth(1)
        .and_then(|r| r.split(['}', ';']).next())
        .expect("--y-mono");
    body.replace("var(--y-mono)", mono)
}

#[test]
fn validator_defaults_match_the_stylesheet() {
    let light = block(":root{");
    for (name, value) in yasp_theme::DEFAULTS_LIGHT {
        assert!(
            light.contains(&format!("--y-{name}:{value}")),
            "light --y-{name} should be {value}"
        );
    }
    let dark = block(":root[data-theme=dark]{");
    for (name, value) in yasp_theme::DEFAULTS_DARK {
        assert!(
            dark.contains(&format!("--y-{name}:{value}")),
            "dark --y-{name} should be {value}"
        );
    }
}

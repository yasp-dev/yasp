//! `cargo xtask <task>`: repository automation.

mod dev_idp;
mod sync_themes;

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        None | Some("help") => {
            println!(
                "cargo xtask <task>\n\ntasks:\n  dev-idp [port]   local OpenID Connect provider for trying the dashboard (default port 8090)\n  sync-themes DIR  copy the built-in themes from a checkout of yasp-dev/themes\n  help             show this message"
            );
        }
        Some("dev-idp") => {
            let port = args.get(1).and_then(|p| p.parse().ok()).unwrap_or(8090);
            if let Err(e) = dev_idp::run(port).await {
                eprintln!("dev-idp: {e}");
                std::process::exit(1);
            }
        }
        Some("sync-themes") => {
            let Some(dir) = args.get(1) else {
                eprintln!("usage: cargo xtask sync-themes <path to a yasp-dev/themes checkout>");
                std::process::exit(2);
            };
            if let Err(e) = sync_themes::run(std::path::Path::new(dir)) {
                eprintln!("sync-themes: {e}");
                std::process::exit(1);
            }
        }
        Some(other) => {
            eprintln!("unknown task: {other}");
            std::process::exit(2);
        }
    }
}

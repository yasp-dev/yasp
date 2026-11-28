//! `cargo xtask <task>`: repository automation.

mod dev_idp;

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        None | Some("help") => {
            println!(
                "cargo xtask <task>\n\ntasks:\n  dev-idp [port]   local OpenID Connect provider for trying the dashboard (default port 8090)\n  help             show this message"
            );
        }
        Some("dev-idp") => {
            let port = args.get(1).and_then(|p| p.parse().ok()).unwrap_or(8090);
            if let Err(e) = dev_idp::run(port).await {
                eprintln!("dev-idp: {e}");
                std::process::exit(1);
            }
        }
        Some(other) => {
            eprintln!("unknown task: {other}");
            std::process::exit(2);
        }
    }
}

//! Isolated user-mode entry. The legacy service binary and its TUN configuration
//! are separate entry points; this process never asks the service to stop a tunnel.
#[cfg(target_os = "macos")]
mod gateway;
#[cfg(target_os = "macos")]
mod runtime;

#[cfg(target_os = "macos")]
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    use clap::Parser;
    let options = runtime::Options::parse();
    runtime::run(options).await
}

#[cfg(not(target_os = "macos"))]
fn main() {
    eprintln!("user-connect currently supports macOS only");
    std::process::exit(1);
}

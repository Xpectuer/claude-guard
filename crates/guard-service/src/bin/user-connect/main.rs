//! Isolated user-mode entry. The legacy service binary and its TUN configuration
//! are separate entry points; this process never asks the service to stop a tunnel.
#[cfg(target_os = "macos")]
mod chrome;
#[cfg(target_os = "macos")]
mod cli;
#[cfg(target_os = "macos")]
mod gateway;
#[cfg(target_os = "macos")]
mod runtime;
#[cfg(target_os = "macos")]
mod status;

#[cfg(target_os = "macos")]
#[tokio::main]
async fn main() -> std::process::ExitCode {
    use clap::Parser;
    let options = runtime::Options::parse();
    let launching = options.launch_cli || options.launch_chrome.is_some();
    match runtime::run(options).await {
        Ok(code) => code.into(),
        Err(error) => {
            let code = error
                .downcast_ref::<cli::Denied>()
                .map_or(if launching { 69 } else { 1 }, |e| e.code());
            eprintln!("user-connect [{code}] {error}");
            code.into()
        }
    }
}

#[cfg(not(target_os = "macos"))]
fn main() {
    eprintln!("user-connect currently supports macOS only");
    std::process::exit(1);
}

//! Isolated user-mode entry. The legacy service binary and its TUN configuration
//! are separate entry points; this process never asks the service to stop a tunnel.
#[cfg(target_os = "macos")]
mod audit;
#[cfg(target_os = "macos")]
mod cdp;
#[cfg(target_os = "macos")]
mod chrome;
#[cfg(target_os = "macos")]
mod cli;
#[cfg(all(target_os = "macos", feature = "release-channel"))]
mod cli_lifecycle;
#[cfg(target_os = "macos")]
mod gateway;
#[cfg(target_os = "macos")]
mod runtime;
#[cfg(target_os = "macos")]
mod status;

#[cfg(all(target_os = "macos", feature = "release-channel"))]
mod formal;
#[cfg(all(target_os = "macos", feature = "release-channel"))]
#[tokio::main]
async fn main() -> std::process::ExitCode {
    match formal::run().await {
        Ok(code) => code.into(),
        Err(e) => {
            let code = e.downcast_ref::<cli::Denied>().map_or(69, |e| e.code());
            eprintln!("user-connect [{code}] {e}");
            code.into()
        }
    }
}
#[cfg(all(target_os = "macos", not(feature = "release-channel")))]
#[tokio::main]
async fn main() -> std::process::ExitCode {
    use clap::Parser;
    let options = runtime::Options::parse();
    let mut evidence = options.entry().map(|entry| {
        audit::Audit::begin(
            entry,
            #[cfg(feature = "qa-baseline")]
            options.qa_baseline,
        )
    });
    let code = match runtime::run(options, evidence.as_mut()).await {
        Ok(code) => code,
        Err(error) => {
            let code = error
                .downcast_ref::<cli::Denied>()
                .map_or(if evidence.is_some() { 69 } else { 1 }, |e| e.code());
            audit::stderr(format_args!("user-connect [{code}] {error}"));
            code
        }
    };
    if let Some(evidence) = evidence {
        evidence.finish(code).await;
    }
    code.into()
}

#[cfg(not(target_os = "macos"))]
fn main() {
    eprintln!("user-connect currently supports macOS only");
    std::process::exit(1);
}

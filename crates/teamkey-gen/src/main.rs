use std::process::ExitCode;

use clap::Parser;
use teamkey_gen::{run_issue, run_keygen, run_verify, Cli, Commands};

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Commands::Keygen(args) => match run_keygen(&args) {
            Ok(out) => {
                eprintln!(
                    "Generated Ed25519 private key: {}",
                    out.private_key_path.display()
                );
                if let Some(pub_path) = out.public_key_path {
                    eprintln!("Wrote Ed25519 public key: {}", pub_path.display());
                }
                println!("{}", out.public_key_b64);
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
        Commands::Issue(args) => match run_issue(&args) {
            Ok(summary) => {
                eprintln!(
                    "Issued .teamkey for member `{}` (dns_profile={}, expected_exit_ip={}) -> {}",
                    summary.member_name,
                    summary.dns_profile,
                    summary.expected_exit_ip,
                    args.output.display()
                );
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
        Commands::Verify(args) => match run_verify(&args) {
            Ok(summary) => match serde_json::to_string_pretty(&summary) {
                Ok(json) => {
                    println!("{json}");
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("error: failed to format summary: {err}");
                    ExitCode::FAILURE
                }
            },
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
    }
}

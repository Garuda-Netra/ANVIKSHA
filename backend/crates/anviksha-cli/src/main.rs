//! Executable entrypoint for `anviksha` CLI.

use std::io::Write;
use std::process::ExitCode;
use std::sync::Arc;

use clap::Parser;

use anviksha_cli::{
    run_cli, ApiCliBackend, CliApiConfig, CliArgs, CliBackend, CliError, LiveTerminal,
    OsKeyringTokenStore, UnconfiguredCliBackend,
};

fn write_stderr(line: &str) {
    let mut err = std::io::stderr();
    let _ = writeln!(err, "{line}");
}

fn main() -> ExitCode {
    let args = CliArgs::parse();
    let mut term = LiveTerminal::detect();

    let api_backend: Option<ApiCliBackend> = match CliApiConfig::from_process_env() {
        Ok(cfg) if cfg.api_base_url().is_some() => {
            match ApiCliBackend::new(cfg, Arc::new(OsKeyringTokenStore::new())) {
                Ok(b) => {
                    let _ = b.load_stored_session();
                    Some(b)
                }
                Err(err) => {
                    write_stderr(&format!(
                        "ANVIKSHA API client initialization warning: {err}"
                    ));
                    None
                }
            }
        }
        Ok(_) => None,
        Err(err) => {
            write_stderr(&format!("ANVIKSHA configuration warning: {err}"));
            None
        }
    };

    let fallback = UnconfiguredCliBackend::new();
    let backend_ref: &dyn CliBackend = match &api_backend {
        Some(b) => b,
        None => &fallback,
    };

    match run_cli(args, &mut term, backend_ref) {
        Ok(()) => ExitCode::SUCCESS,
        Err(CliError::Interrupted) => ExitCode::from(130),
        Err(err) => {
            write_stderr(&format!("ANVIKSHA CLI error: {err}"));
            ExitCode::FAILURE
        }
    }
}

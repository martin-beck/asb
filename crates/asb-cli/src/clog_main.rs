//! Standalone collector logging executable.

fn main() -> std::process::ExitCode {
    asb_cli::clog_entry(std::env::args_os().skip(1).collect())
}

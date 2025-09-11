use std::path::PathBuf;

use anyhow::Result;
use clap::{Args, Parser, Subcommand, ValueEnum};
use env_logger::Env;

mod scan;
mod win;

#[derive(Parser, Debug)]
#[command(name = "file-scanner", version, about = "Drive scanner for suspicious files (Windows)")]
struct Cli {
    /// Drive root or path to scan (e.g. C:\\ or D:\\). If omitted, enumerate all fixed/removable drives.
    #[arg(short, long)]
    path: Option<PathBuf>,

    /// Max files to report in suspicious list
    #[arg(long, default_value_t = 100)]
    max_findings: usize,

    /// Number of threads to use (default: num_cpus)
    #[arg(long)]
    threads: Option<usize>,

    /// Minimum score to treat a file as suspicious
    #[arg(long, default_value_t = 3)]
    min_score: i32,

    /// Print JSON output in addition to human summary
    #[arg(long)]
    json: bool,

    /// Verify executable signatures using WinVerifyTrust (slower)
    #[arg(long)]
    verify_signatures: bool,
}

fn main() -> Result<()> {
    env_logger::Builder::from_env(Env::default().default_filter_or("info")).init();

    let cli = Cli::parse();
    if let Some(t) = cli.threads {
        rayon::ThreadPoolBuilder::new().num_threads(t).build_global().ok();
    }

    if let Some(path) = cli.path {
        scan::run_scan_for_path(path, cli.min_score, cli.max_findings, cli.json, cli.verify_signatures)
    } else {
        win::run_enumerate_and_scan(cli.min_score, cli.max_findings, cli.json, cli.verify_signatures)
    }
}

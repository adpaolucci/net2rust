#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::sync::Arc;

use clap::Parser;
use guap_mcp::{PolicyMode, RollbackStore};
use net2rust_core::{NetContext, OfflineConfig};
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(name = "net2rust-mcp", version, about = "net2rust MCP JSON-RPC 2.0 stdio server")]
struct Args {
    /// Allow mutating ActionCommands (defaults to read-only policy mode; still requires confirm_destructive=true)
    #[arg(long)]
    allow_mutating: bool,

    /// Enforce DryRunOnly policy mode (permits dry_run=true previews, blocks live mutations even with --allow-mutating)
    #[arg(long)]
    dry_run_only: bool,

    /// Print registered MCP tools as JSON and exit
    #[arg(long)]
    tools: bool,

    /// Run in deterministic offline fixture mode
    #[arg(long)]
    offline: bool,

    /// Optional fixture directory override (activates offline mode)
    #[arg(long, value_name = "PATH")]
    fixture_dir: Option<PathBuf>,

    /// Optional PCAP/PCAPNG file path for offline capture tools (activates offline mode)
    #[arg(long, value_name = "PATH")]
    pcap: Option<PathBuf>,

    /// Optional directory for persisting RollbackSnapshot JSON receipts (0700 on Unix)
    #[arg(long, value_name = "PATH")]
    rollback_dir: Option<PathBuf>,
}

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .try_init();
}

fn build_context(args: &Args) -> NetContext {
    if args.offline || args.fixture_dir.is_some() || args.pcap.is_some() {
        NetContext::offline(OfflineConfig {
            fixture_dir: args.fixture_dir.clone(),
            pcap_path: args.pcap.clone(),
            ..OfflineConfig::default()
        })
    } else {
        NetContext::live()
    }
}

fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    init_tracing();

    let policy = PolicyMode::from_flags(args.allow_mutating, args.dry_run_only);
    let ctx = build_context(&args);
    let store = match &args.rollback_dir {
        Some(dir) => Arc::new(RollbackStore::with_dir(dir)?),
        None => Arc::new(RollbackStore::in_memory()),
    };
    let registry = net2rust_mcp::build_registry_with_rollback_store(&ctx, policy, store);
    if args.tools {
        println!("{}", serde_json::to_string_pretty(&registry.list_tools())?);
        return Ok(());
    }
    registry.serve_stdio()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mcp_cli_flags_and_context_mode() {
        let args = Args::try_parse_from(["net2rust-mcp", "--offline", "--allow-mutating", "--tools"]).unwrap();
        assert!(args.offline);
        assert!(args.allow_mutating);
        assert!(args.tools);
        let ctx = build_context(&args);
        assert!(ctx.is_offline());

        let registry = net2rust_mcp::build_registry(&ctx, PolicyMode::ReadOnlyOnly);
        assert_eq!(registry.policy(), PolicyMode::ReadOnlyOnly);
        assert_eq!(
            registry.list_tools().as_array().unwrap().len(),
            net2rust_mcp::EXPECTED_TOTAL_TOOLS
        );

        let dry_only_args =
            Args::try_parse_from(["net2rust-mcp", "--offline", "--allow-mutating", "--dry-run-only"]).unwrap();
        assert_eq!(
            PolicyMode::from_flags(dry_only_args.allow_mutating, dry_only_args.dry_run_only),
            PolicyMode::DryRunOnly
        );
        assert_eq!(dry_only_args.rollback_dir, None);

        let rb_args = Args::try_parse_from([
            "net2rust-mcp",
            "--offline",
            "--allow-mutating",
            "--rollback-dir",
            "custom_rb_dir",
        ])
        .unwrap();
        assert_eq!(rb_args.rollback_dir, Some(PathBuf::from("custom_rb_dir")));
    }
}

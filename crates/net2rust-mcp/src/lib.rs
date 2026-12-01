#![forbid(unsafe_code)]

//! Policy-gated MCP JSON-RPC 2.0 (`2024-11-05`) server registry for `net2rust`.
//!
//! Exposes all 55 read-only `TableProvider`s and all 13 mutating `ActionCommand`s
//! across `-sockets`, `-capture`, `-lan`, `-osint`, and `-radio`.

use std::io::{BufRead, Write};
use std::sync::Arc;

use guap_table::TableProvider;
use net2rust_core::{NetContext, ToolDescriptor};

pub use guap_mcp::{
    ActionCommand, ActionRiskLevel, JsonRpcError, MCP_PROTOCOL_VERSION, McpServerRegistry, McpToolError, PolicyMode,
    RollbackSnapshot, RollbackStore,
};

pub const EXPECTED_PROVIDER_COUNT: usize = 55;
pub const EXPECTED_ACTION_COUNT: usize = 13;
pub const EXPECTED_TOTAL_TOOLS: usize = EXPECTED_PROVIDER_COUNT + EXPECTED_ACTION_COUNT;

pub fn all_tool_descriptors() -> Vec<ToolDescriptor> {
    net2rust_sockets::tool_descriptors()
        .into_iter()
        .chain(net2rust_capture::tool_descriptors())
        .chain(net2rust_lan::tool_descriptors())
        .chain(net2rust_osint::tool_descriptors())
        .chain(net2rust_radio::tool_descriptors())
        .collect()
}

pub fn all_providers(ctx: &NetContext) -> Vec<Arc<dyn TableProvider>> {
    net2rust_sockets::providers(ctx)
        .into_iter()
        .chain(net2rust_capture::providers(ctx))
        .chain(net2rust_lan::providers(ctx))
        .chain(net2rust_osint::providers(ctx))
        .chain(net2rust_radio::providers(ctx))
        .collect()
}

pub fn all_actions(ctx: &NetContext) -> Vec<Arc<dyn ActionCommand>> {
    all_actions_with_rollback_store(ctx, Arc::new(RollbackStore::in_memory()))
}

pub fn all_actions_with_rollback_store(ctx: &NetContext, store: Arc<RollbackStore>) -> Vec<Arc<dyn ActionCommand>> {
    net2rust_sockets::actions_with_rollback_store(ctx, Arc::clone(&store))
        .into_iter()
        .chain(net2rust_capture::actions(ctx))
        .chain(net2rust_lan::actions_with_rollback_store(ctx, Arc::clone(&store)))
        .chain(net2rust_osint::actions_with_rollback_store(ctx, Arc::clone(&store)))
        .chain(net2rust_radio::actions_with_rollback_store(ctx, store))
        .collect()
}

pub fn build_registry(ctx: &NetContext, policy: PolicyMode) -> McpServerRegistry {
    build_registry_with_rollback_store(ctx, policy, Arc::new(RollbackStore::in_memory()))
}

pub fn build_registry_with_rollback_store(
    ctx: &NetContext,
    policy: PolicyMode,
    store: Arc<RollbackStore>,
) -> McpServerRegistry {
    let mut registry = McpServerRegistry::new(policy).with_server_info("net2rust-mcp", env!("CARGO_PKG_VERSION"));
    for provider in all_providers(ctx) {
        registry.register_table(provider);
    }
    for action in all_actions_with_rollback_store(ctx, store) {
        registry.register_action(action);
    }
    registry
}

pub fn run_stdio_with<R: BufRead, W: Write>(
    ctx: &NetContext,
    policy: PolicyMode,
    reader: R,
    writer: W,
) -> anyhow::Result<()> {
    run_stdio_with_rollback_store(ctx, policy, Arc::new(RollbackStore::in_memory()), reader, writer)
}

pub fn run_stdio_with_rollback_store<R: BufRead, W: Write>(
    ctx: &NetContext,
    policy: PolicyMode,
    store: Arc<RollbackStore>,
    reader: R,
    writer: W,
) -> anyhow::Result<()> {
    let registry = build_registry_with_rollback_store(ctx, policy, store);
    registry.serve_reader_writer(reader, writer)?;
    Ok(())
}

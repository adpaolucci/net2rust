#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::io::{BufReader, Cursor, Write};
use std::process::{Command, Stdio};
use std::sync::Arc;

use guap_mcp::{JsonRpcError, MCP_PROTOCOL_VERSION, PolicyMode, RollbackStore};
use net2rust_core::{NetContext, OfflineConfig};
use net2rust_mcp::{
    EXPECTED_ACTION_COUNT, EXPECTED_PROVIDER_COUNT, EXPECTED_TOTAL_TOOLS, all_actions, all_providers,
    all_tool_descriptors, build_registry, build_registry_with_rollback_store, run_stdio_with,
    run_stdio_with_rollback_store,
};
use serde_json::{Value, json};

fn mutating_sample_args() -> Vec<(&'static str, Value)> {
    vec![
        (
            "sockets.ports.close",
            json!({
                "local_addr": "192.168.1.50",
                "local_port": 51234,
                "remote_addr": "93.184.216.34",
                "remote_port": 443
            }),
        ),
        (
            "sockets.routes.add",
            json!({
                "destination": "10.20.0.0/16",
                "next_hop": "192.168.1.1",
                "interface_index": 1,
                "metric": 25
            }),
        ),
        (
            "sockets.routes.delete",
            json!({
                "destination": "10.20.0.0/16",
                "next_hop": "192.168.1.1",
                "interface_index": 1
            }),
        ),
        (
            "lan.wol.send",
            json!({
                "mac": "00:11:22:33:44:55",
                "broadcast_ip": "192.168.1.255",
                "port": 9,
                "repeat_count": 1
            }),
        ),
        (
            "lan.openfiles.close",
            json!({
                "file_id": 101
            }),
        ),
        (
            "osint.set-dns.apply",
            json!({
                "interface": "Ethernet",
                "servers": ["1.1.1.1", "9.9.9.9"],
                "ipv6": false
            }),
        ),
        (
            "osint.net-profiles.connect",
            json!({
                "profile_name": "CorpNet.internal"
            }),
        ),
        (
            "osint.net-profiles.disconnect",
            json!({
                "profile_name": "CorpNet.internal"
            }),
        ),
        (
            "radio.wifi-profiles.set-order",
            json!({
                "profile_name": "CorpNet-5G",
                "position": 0
            }),
        ),
        (
            "radio.wifi-profiles.delete",
            json!({
                "profile_name": "CorpNet-5G"
            }),
        ),
        (
            "radio.wifi-profiles.toggle-auto",
            json!({
                "profile_name": "CorpNet-5G",
                "auto_connect": false
            }),
        ),
        (
            "radio.wifi-hosted.start",
            json!({
                "ssid": "Net2RustTestAP",
                "max_peers": 8
            }),
        ),
        (
            "radio.wifi-hosted.stop",
            json!({
                "force": false
            }),
        ),
    ]
}

#[test]
fn test_registry_has_all_68_unique_tools_and_proper_annotations() {
    let ctx = NetContext::offline(OfflineConfig::default());
    let providers = all_providers(&ctx);
    let actions = all_actions(&ctx);
    let descriptors = all_tool_descriptors();

    assert_eq!(providers.len(), EXPECTED_PROVIDER_COUNT);
    assert_eq!(actions.len(), EXPECTED_ACTION_COUNT);
    assert_eq!(descriptors.len(), EXPECTED_PROVIDER_COUNT);

    let registry = build_registry(&ctx, PolicyMode::ReadOnlyOnly);
    let tools_val = registry.list_tools();
    let tools = tools_val.as_array().expect("tools list must be JSON array");
    assert_eq!(tools.len(), EXPECTED_TOTAL_TOOLS);

    let provider_names: BTreeSet<&str> = providers.iter().map(|p| p.tool_id()).collect();
    let action_names: BTreeSet<&str> = actions.iter().map(|a| a.command_id()).collect();
    assert_eq!(provider_names.len(), EXPECTED_PROVIDER_COUNT);
    assert_eq!(action_names.len(), EXPECTED_ACTION_COUNT);

    let mut seen = BTreeSet::new();
    for tool in tools {
        let name = tool["name"].as_str().expect("tool name");
        assert!(seen.insert(name.to_string()), "duplicate MCP tool '{name}'");

        if provider_names.contains(name) {
            assert_eq!(tool["annotations"]["readOnlyHint"], json!(true), "{name}");
            assert_eq!(tool["annotations"]["destructiveHint"], json!(false), "{name}");
        } else if action_names.contains(name) {
            assert_eq!(tool["annotations"]["destructiveHint"], json!(true), "{name}");
            let props = &tool["inputSchema"]["properties"];
            assert!(
                props.get("confirm_destructive").is_some(),
                "action '{name}' missing confirm_destructive"
            );
            assert!(props.get("dry_run").is_some(), "action '{name}' missing dry_run");
        } else {
            panic!("unexpected tool '{name}' in MCP registry");
        }
    }

    let sample_ids: BTreeSet<&str> = mutating_sample_args().into_iter().map(|(id, _)| id).collect();
    assert_eq!(sample_ids, action_names);
}

#[test]
fn test_all_55_read_only_providers_execute_offline() {
    let ctx = NetContext::offline(OfflineConfig::default());
    let providers = all_providers(&ctx);
    let registry = build_registry(&ctx, PolicyMode::ReadOnlyOnly);

    for provider in providers {
        let id = provider.tool_id();
        let res = registry
            .dispatch(id, &json!({ "limit": 2 }))
            .unwrap_or_else(|e| panic!("offline dispatch for '{id}' failed: {e:?}"));
        let rows = res["rows"].as_array().unwrap_or_else(|| panic!("'{id}' missing rows"));
        let cols = res["columns"]
            .as_array()
            .unwrap_or_else(|| panic!("'{id}' missing columns"));
        assert!(!cols.is_empty(), "'{id}' returned empty columns");
        assert!(rows.len() <= 2, "'{id}' exceeded limit=2 (got {})", rows.len());
    }
}

#[test]
fn test_all_13_mutating_actions_enforce_policy_gates_and_dry_run() {
    let ctx = NetContext::offline(OfflineConfig::default());
    let read_only = build_registry(&ctx, PolicyMode::ReadOnlyOnly);
    let dry_run_only = build_registry(&ctx, PolicyMode::DryRunOnly);
    let allow_mutating = build_registry(&ctx, PolicyMode::AllowMutating);

    for (cmd_id, base_args) in mutating_sample_args() {
        // 1. ReadOnlyOnly blocks even when confirm_destructive=true and dry_run=true.
        let mut ro_args = base_args.clone();
        ro_args["confirm_destructive"] = json!(true);
        ro_args["dry_run"] = json!(true);
        let err = read_only.dispatch(cmd_id, &ro_args).unwrap_err();
        assert_eq!(
            err.code,
            JsonRpcError::POLICY_DENIED,
            "ReadOnlyOnly must return -32003 for '{cmd_id}', got {err:?}"
        );

        // 2a. AllowMutating without confirm_destructive=true and dry_run=false must return -32003.
        let mut unconfirmed_live = base_args.clone();
        unconfirmed_live["dry_run"] = json!(false);
        let err2 = allow_mutating.dispatch(cmd_id, &unconfirmed_live).unwrap_err();
        assert_eq!(
            err2.code,
            JsonRpcError::POLICY_DENIED,
            "AllowMutating unconfirmed dry_run=false must return -32003 for '{cmd_id}', got {err2:?}"
        );

        // 2b. AllowMutating without confirm_destructive=true and dry_run=true must succeed as safe preview.
        let mut unconfirmed_preview = base_args.clone();
        unconfirmed_preview["dry_run"] = json!(true);
        let preview = allow_mutating
            .dispatch(cmd_id, &unconfirmed_preview)
            .unwrap_or_else(|e| panic!("AllowMutating unconfirmed dry_run=true preview failed for '{cmd_id}': {e:?}"));
        assert_eq!(preview["dry_run"], json!(true), "'{cmd_id}' did not echo dry_run=true");
        assert_ne!(preview["applied"], json!(true), "'{cmd_id}' mutated on dry_run=true");
        assert_ne!(preview["closed"], json!(true), "'{cmd_id}' closed on dry_run=true");
        assert_ne!(preview["added"], json!(true), "'{cmd_id}' added on dry_run=true");
        assert_ne!(preview["deleted"], json!(true), "'{cmd_id}' deleted on dry_run=true");
        assert_ne!(preview["sent"], json!(true), "'{cmd_id}' sent on dry_run=true");
        assert!(
            preview["rollback_snapshot"].is_object(),
            "'{cmd_id}' dry_run preview missing rollback_snapshot"
        );

        // 2c. DryRunOnly allows dry_run=true previews without confirm_destructive and blocks dry_run=false.
        let dry_only_preview = dry_run_only
            .dispatch(cmd_id, &unconfirmed_preview)
            .unwrap_or_else(|e| panic!("DryRunOnly dry_run=true failed for '{cmd_id}': {e:?}"));
        assert_eq!(dry_only_preview["dry_run"], json!(true));
        let mut dry_only_live = base_args.clone();
        dry_only_live["confirm_destructive"] = json!(true);
        dry_only_live["dry_run"] = json!(false);
        let dry_only_err = dry_run_only.dispatch(cmd_id, &dry_only_live).unwrap_err();
        assert_eq!(
            dry_only_err.code,
            JsonRpcError::POLICY_DENIED,
            "DryRunOnly must deny live dry_run=false for '{cmd_id}'"
        );

        // 3. AllowMutating + confirm_destructive=true + dry_run=true must succeed cleanly.
        let mut ok_args = base_args;
        ok_args["confirm_destructive"] = json!(true);
        ok_args["dry_run"] = json!(true);
        let out = allow_mutating
            .dispatch(cmd_id, &ok_args)
            .unwrap_or_else(|e| panic!("AllowMutating dry_run failed for '{cmd_id}': {e:?}"));
        assert_eq!(out["dry_run"], json!(true), "'{cmd_id}' did not echo dry_run=true");
    }
}

#[test]
fn test_all_13_mutating_actions_capture_and_record_rollback_snapshots() {
    let ctx = NetContext::offline(OfflineConfig {
        scenario: Some("rollback_e2e_test".to_string()),
        ..OfflineConfig::default()
    });
    let store = Arc::new(RollbackStore::in_memory());
    let registry = build_registry_with_rollback_store(&ctx, PolicyMode::AllowMutating, Arc::clone(&store));

    // Ordered so sockets.routes.add precedes sockets.routes.delete and radio.wifi-profiles.delete runs last.
    let cases: Vec<(&str, Value, bool)> = vec![
        (
            "sockets.ports.close",
            json!({
                "local_addr": "192.168.1.50",
                "local_port": 54321,
                "remote_addr": "93.184.216.34",
                "remote_port": 443,
                "confirm_destructive": true,
                "dry_run": false
            }),
            false,
        ),
        (
            "sockets.routes.add",
            json!({
                "destination": "10.99.0.0/16",
                "next_hop": "192.168.1.1",
                "interface_index": 12,
                "metric": 42,
                "confirm_destructive": true,
                "dry_run": false
            }),
            true,
        ),
        (
            "sockets.routes.delete",
            json!({
                "destination": "10.99.0.0/16",
                "next_hop": "192.168.1.1",
                "interface_index": 12,
                "confirm_destructive": true,
                "dry_run": false
            }),
            true,
        ),
        (
            "lan.wol.send",
            json!({
                "mac": "00:11:22:33:44:55",
                "broadcast_ip": "192.168.1.255",
                "port": 9,
                "repeat_count": 1,
                "confirm_destructive": true,
                "dry_run": false
            }),
            false,
        ),
        (
            "lan.openfiles.close",
            json!({
                "file_id": 101,
                "confirm_destructive": true,
                "dry_run": false
            }),
            false,
        ),
        (
            "osint.set-dns.apply",
            json!({
                "interface": "Ethernet",
                "servers": ["9.9.9.9"],
                "ipv6": false,
                "confirm_destructive": true,
                "dry_run": false
            }),
            true,
        ),
        (
            "osint.net-profiles.disconnect",
            json!({
                "profile_name": "CorpNet.internal",
                "confirm_destructive": true,
                "dry_run": false
            }),
            true,
        ),
        (
            "osint.net-profiles.connect",
            json!({
                "profile_name": "CorpNet.internal",
                "confirm_destructive": true,
                "dry_run": false
            }),
            true,
        ),
        (
            "radio.wifi-profiles.set-order",
            json!({
                "profile_name": "CorpNet-5G",
                "position": 1,
                "confirm_destructive": true,
                "dry_run": false
            }),
            true,
        ),
        (
            "radio.wifi-profiles.toggle-auto",
            json!({
                "profile_name": "CorpNet-5G",
                "auto_connect": false,
                "confirm_destructive": true,
                "dry_run": false
            }),
            true,
        ),
        (
            "radio.wifi-profiles.delete",
            json!({
                "profile_name": "CorpNet-5G",
                "confirm_destructive": true,
                "dry_run": false
            }),
            false,
        ),
        (
            "radio.wifi-hosted.start",
            json!({
                "ssid": "Net2RustRollbackAP",
                "max_peers": 6,
                "confirm_destructive": true,
                "dry_run": false
            }),
            true,
        ),
        (
            "radio.wifi-hosted.stop",
            json!({
                "force": false,
                "confirm_destructive": true,
                "dry_run": false
            }),
            true,
        ),
    ];

    assert_eq!(cases.len(), EXPECTED_ACTION_COUNT);
    for (cmd_id, args, expected_restorable) in cases {
        let out = registry
            .dispatch(cmd_id, &args)
            .unwrap_or_else(|e| panic!("offline execution of '{cmd_id}' failed: {e:?}"));
        let snap = &out["rollback_snapshot"];
        assert!(snap.is_object(), "'{cmd_id}' missing rollback_snapshot object");
        assert_eq!(snap["action"], json!(cmd_id));
        assert_eq!(snap["restorable"], json!(expected_restorable), "'{cmd_id}' restorable");
        assert!(
            !snap["restore_hint"].as_str().unwrap_or("").is_empty(),
            "'{cmd_id}' hint"
        );
        let snap_id = snap["snapshot_id"].as_str().expect("snapshot_id string");
        let stored = store
            .get(snap_id)
            .unwrap()
            .unwrap_or_else(|| panic!("'{cmd_id}' snapshot '{snap_id}' not recorded in RollbackStore"));
        assert_eq!(stored.action, cmd_id);
        assert_eq!(stored.restorable, expected_restorable);
    }

    assert_eq!(store.len().unwrap(), EXPECTED_ACTION_COUNT);
}

#[test]
fn test_in_process_stdio_jsonrpc_2024_11_05_roundtrip() {
    let ctx = NetContext::offline(OfflineConfig::default());
    let reqs = [
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}).to_string(),
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}).to_string(),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}).to_string(),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"sockets.ports","arguments":{"limit":2}}})
            .to_string(),
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"lan.wol.send","arguments":{"mac":"00:11:22:33:44:55","confirm_destructive":true,"dry_run":true}}}).to_string(),
        "{malformed-json".to_string(),
    ]
    .join("\n")
        + "\n";

    let mut out = Vec::new();
    run_stdio_with(
        &ctx,
        PolicyMode::ReadOnlyOnly,
        BufReader::new(Cursor::new(reqs.as_bytes())),
        &mut out,
    )
    .unwrap();

    let text = String::from_utf8(out).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    // notification emits zero response lines -> 5 responses
    assert_eq!(lines.len(), 5, "expected 5 JSON-RPC responses, got: {text}");

    let r1: Value = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(r1["result"]["protocolVersion"], json!(MCP_PROTOCOL_VERSION));
    assert!(r1["result"]["capabilities"]["tools"].is_object());

    let r2: Value = serde_json::from_str(lines[1]).unwrap();
    assert_eq!(r2["result"]["tools"].as_array().unwrap().len(), EXPECTED_TOTAL_TOOLS);

    let r3: Value = serde_json::from_str(lines[2]).unwrap();
    assert_eq!(r3["result"]["isError"], json!(false));

    let r4: Value = serde_json::from_str(lines[3]).unwrap();
    assert_eq!(r4["error"]["code"], json!(JsonRpcError::POLICY_DENIED));

    let r5: Value = serde_json::from_str(lines[4]).unwrap();
    assert_eq!(r5["error"]["code"], json!(JsonRpcError::PARSE_ERROR));
}

#[test]
fn test_jsonrpc_rejects_wrong_or_missing_version_with_32600() {
    let ctx = NetContext::offline(OfflineConfig::default());
    let reqs = [
        json!({"jsonrpc":"1.0","id":2,"method":"ping"}).to_string(),
        json!({"id":3,"method":"ping"}).to_string(),
    ]
    .join("\n")
        + "\n";

    let mut out = Vec::new();
    run_stdio_with(
        &ctx,
        PolicyMode::ReadOnlyOnly,
        BufReader::new(Cursor::new(reqs.as_bytes())),
        &mut out,
    )
    .unwrap();

    let text = String::from_utf8(out).unwrap();
    let lines: Vec<Value> = text.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0]["error"]["code"], json!(JsonRpcError::INVALID_REQUEST));
    assert_eq!(lines[0]["id"], json!(2));
    assert_eq!(lines[1]["error"]["code"], json!(JsonRpcError::INVALID_REQUEST));
    assert_eq!(lines[1]["id"], json!(3));

    let bin = env!("CARGO_BIN_EXE_net2rust-mcp");
    let mut child = Command::new(bin)
        .args(["--offline"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.as_mut().unwrap().write_all(reqs.as_bytes()).unwrap();
    let proc_out = child.wait_with_output().unwrap();
    assert!(proc_out.status.success());
    let proc_lines: Vec<Value> = String::from_utf8(proc_out.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(proc_lines.len(), 2);
    assert_eq!(proc_lines[0]["error"]["code"], json!(-32600));
    assert_eq!(proc_lines[1]["error"]["code"], json!(-32600));
}

#[test]
fn test_live_mcp_binary_tools_and_stdio_policy_gates() {
    let bin = env!("CARGO_BIN_EXE_net2rust-mcp");

    let tools_out = Command::new(bin)
        .args(["--tools", "--offline"])
        .output()
        .expect("spawn net2rust-mcp --tools --offline");
    assert!(tools_out.status.success());
    let tools_json: Value = serde_json::from_slice(&tools_out.stdout).expect("valid JSON from --tools");
    assert_eq!(tools_json.as_array().unwrap().len(), EXPECTED_TOTAL_TOOLS);

    let payload = [
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}).to_string(),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}).to_string(),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"lan.wol.send","arguments":{"mac":"00:11:22:33:44:55","confirm_destructive":true,"dry_run":true}}}).to_string(),
    ]
    .join("\n")
        + "\n";

    // Read-only mode must deny lan.wol.send with -32003
    let mut ro_child = Command::new(bin)
        .args(["--offline"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn net2rust-mcp --offline");
    ro_child.stdin.as_mut().unwrap().write_all(payload.as_bytes()).unwrap();
    let ro_out = ro_child.wait_with_output().unwrap();
    assert!(ro_out.status.success());
    let ro_lines: Vec<Value> = String::from_utf8(ro_out.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(ro_lines.len(), 3);
    assert_eq!(ro_lines[0]["result"]["protocolVersion"], json!("2024-11-05"));
    assert_eq!(
        ro_lines[1]["result"]["tools"].as_array().unwrap().len(),
        EXPECTED_TOTAL_TOOLS
    );
    assert_eq!(ro_lines[2]["error"]["code"], json!(-32003));

    // Allow-mutating mode + confirm_destructive + dry_run succeeds
    let mut mut_child = Command::new(bin)
        .args(["--offline", "--allow-mutating"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn net2rust-mcp --offline --allow-mutating");
    mut_child.stdin.as_mut().unwrap().write_all(payload.as_bytes()).unwrap();
    let mut_out = mut_child.wait_with_output().unwrap();
    assert!(mut_out.status.success());
    let mut_lines: Vec<Value> = String::from_utf8(mut_out.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(mut_lines.len(), 3);
    assert_eq!(mut_lines[2]["result"]["isError"], json!(false));

    // DryRunOnly mode (even when combined with --allow-mutating): permits dry_run=true preview, denies live dry_run=false
    let dry_only_payload = [
        json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"lan.wol.send","arguments":{"mac":"00:11:22:33:44:55","dry_run":true}}}).to_string(),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"lan.wol.send","arguments":{"mac":"00:11:22:33:44:55","confirm_destructive":true,"dry_run":false}}}).to_string(),
    ]
    .join("\n")
        + "\n";
    let mut dry_child = Command::new(bin)
        .args(["--offline", "--allow-mutating", "--dry-run-only"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn net2rust-mcp --offline --allow-mutating --dry-run-only");
    dry_child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(dry_only_payload.as_bytes())
        .unwrap();
    let dry_out = dry_child.wait_with_output().unwrap();
    assert!(dry_out.status.success());
    let dry_lines: Vec<Value> = String::from_utf8(dry_out.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(dry_lines.len(), 2);
    assert_eq!(dry_lines[0]["result"]["isError"], json!(false));
    assert_eq!(dry_lines[1]["error"]["code"], json!(-32003));
}

#[test]
fn test_guap_rollback_all_9_restorable_and_4_non_restorable_and_policy_precedence() {
    let ctx = NetContext::offline(OfflineConfig {
        scenario: Some("mcp_rollback_matrix_e2e".to_string()),
        ..OfflineConfig::default()
    });
    let actions = all_actions(&ctx);
    let restorable_ids: BTreeSet<&str> = [
        "osint.set-dns.apply",
        "osint.net-profiles.connect",
        "osint.net-profiles.disconnect",
        "radio.wifi-profiles.set-order",
        "radio.wifi-profiles.toggle-auto",
        "radio.wifi-hosted.start",
        "radio.wifi-hosted.stop",
        "sockets.routes.add",
        "sockets.routes.delete",
    ]
    .into_iter()
    .collect();
    let non_restorable_ids: BTreeSet<&str> = [
        "radio.wifi-profiles.delete",
        "sockets.ports.close",
        "lan.openfiles.close",
        "lan.wol.send",
    ]
    .into_iter()
    .collect();

    for action in &actions {
        if restorable_ids.contains(action.command_id()) {
            assert!(
                action.supports_rollback(),
                "{} must return supports_rollback=true",
                action.command_id()
            );
        } else if non_restorable_ids.contains(action.command_id()) {
            assert!(
                !action.supports_rollback(),
                "{} must return supports_rollback=false",
                action.command_id()
            );
        } else {
            panic!("unclassified action {}", action.command_id());
        }
    }

    let store = Arc::new(RollbackStore::in_memory());
    let ro_reg = build_registry(&ctx, PolicyMode::ReadOnlyOnly);
    let dry_reg = build_registry(&ctx, PolicyMode::DryRunOnly);
    let mut_reg = build_registry_with_rollback_store(&ctx, PolicyMode::AllowMutating, Arc::clone(&store));

    // initialize advertises experimental.guapRollback = true
    let init_resp = mut_reg
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {}
        }))
        .unwrap();
    assert_eq!(
        init_resp["result"]["capabilities"]["experimental"]["guapRollback"],
        json!(true)
    );

    // Pre-start hosted network once? No: start runs before stop, and delete runs after add.
    // All 9 restorable actions: execute -> guap/rollback(dry_run=true) -> guap/rollback(dry_run=false)
    let restorable_cases: Vec<(&str, Value)> = vec![
        (
            "sockets.routes.add",
            json!({
                "destination": "10.55.0.0/16",
                "next_hop": "192.168.1.1",
                "interface_index": 12,
                "metric": 33,
                "confirm_destructive": true,
                "dry_run": false
            }),
        ),
        (
            "sockets.routes.delete",
            json!({
                "destination": "192.168.1.0/24",
                "next_hop": "0.0.0.0",
                "interface_index": 12,
                "confirm_destructive": true,
                "dry_run": false
            }),
        ),
        (
            "osint.set-dns.apply",
            json!({
                "interface": "Wi-Fi",
                "servers": ["9.9.9.9"],
                "ipv6": false,
                "confirm_destructive": true,
                "dry_run": false
            }),
        ),
        (
            "osint.net-profiles.connect",
            json!({
                "profile_name": "HomeLab-LAN",
                "confirm_destructive": true,
                "dry_run": false
            }),
        ),
        (
            "osint.net-profiles.disconnect",
            json!({
                "profile_name": "CorpNet.internal",
                "confirm_destructive": true,
                "dry_run": false
            }),
        ),
        (
            "radio.wifi-profiles.set-order",
            json!({
                "profile_name": "LabHidden",
                "position": 0,
                "confirm_destructive": true,
                "dry_run": false
            }),
        ),
        (
            "radio.wifi-profiles.toggle-auto",
            json!({
                "profile_name": "LabHidden",
                "auto_connect": true,
                "confirm_destructive": true,
                "dry_run": false
            }),
        ),
        (
            "radio.wifi-hosted.start",
            json!({
                "ssid": "MatrixTestAP",
                "max_peers": 6,
                "confirm_destructive": true,
                "dry_run": false
            }),
        ),
        (
            "radio.wifi-hosted.stop",
            json!({
                "force": false,
                "confirm_destructive": true,
                "dry_run": false
            }),
        ),
    ];

    for (idx, (cmd_id, args)) in restorable_cases.into_iter().enumerate() {
        let exec_resp = mut_reg
            .handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": 100 + idx,
                "method": "tools/call",
                "params": { "name": cmd_id, "arguments": args }
            }))
            .unwrap();
        assert_eq!(
            exec_resp["result"]["isError"],
            json!(false),
            "{cmd_id} execute failed: {exec_resp}"
        );
        let exec_body: Value =
            serde_json::from_str(exec_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        let snap = exec_body["rollback_snapshot"].clone();
        assert_eq!(snap["restorable"], json!(true), "{cmd_id} should be restorable");

        // Policy precedence checks on guap/rollback:
        // 1) ReadOnlyOnly -> -32003 even with dry_run=true and confirm_destructive=true
        let ro_err = ro_reg
            .handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": 200 + idx,
                "method": "guap/rollback",
                "params": { "snapshot": snap, "dry_run": true, "confirm_destructive": true }
            }))
            .unwrap();
        assert_eq!(ro_err["error"]["code"], json!(JsonRpcError::POLICY_DENIED));

        // 2) DryRunOnly -> dry_run=true permitted, dry_run=false denied (-32003)
        let dry_ok = dry_reg
            .handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": 300 + idx,
                "method": "guap/rollback",
                "params": { "snapshot": snap, "dry_run": true }
            }))
            .unwrap();
        assert_eq!(
            dry_ok["result"]["isError"],
            json!(false),
            "{cmd_id} DryRunOnly preview failed: {dry_ok}"
        );
        let dry_denied = dry_reg
            .handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": 400 + idx,
                "method": "guap/rollback",
                "params": { "snapshot": snap, "dry_run": false, "confirm_destructive": true }
            }))
            .unwrap();
        assert_eq!(dry_denied["error"]["code"], json!(JsonRpcError::POLICY_DENIED));

        // 3) AllowMutating without confirm_destructive=true and dry_run=false -> -32003
        let unconfirmed = mut_reg
            .handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": 500 + idx,
                "method": "guap/rollback",
                "params": { "snapshot": snap, "dry_run": false }
            }))
            .unwrap();
        assert_eq!(unconfirmed["error"]["code"], json!(JsonRpcError::POLICY_DENIED));

        // 4) AllowMutating dry_run=true -> succeeds
        let rb_dry = mut_reg
            .handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": 600 + idx,
                "method": "guap/rollback",
                "params": { "snapshot": snap, "dry_run": true }
            }))
            .unwrap();
        assert_eq!(rb_dry["result"]["isError"], json!(false));
        assert_eq!(rb_dry["result"]["structuredContent"]["dry_run"], json!(true));

        // 5) AllowMutating dry_run=false + confirm_destructive=true -> succeeds
        let rb_live = mut_reg
            .handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": 700 + idx,
                "method": "guap/rollback",
                "params": { "snapshot": snap, "dry_run": false, "confirm_destructive": true }
            }))
            .unwrap();
        assert_eq!(
            rb_live["result"]["isError"],
            json!(false),
            "{cmd_id} live rollback failed: {rb_live}"
        );
        assert_eq!(rb_live["result"]["structuredContent"]["dry_run"], json!(false));
        assert_eq!(rb_live["result"]["structuredContent"]["rollback"], json!(true));
    }

    // All 4 non-restorable actions: ReadOnlyOnly returns -32003; AllowMutating returns -32602
    let non_restorable_cases: Vec<(&str, Value)> = vec![
        (
            "sockets.ports.close",
            json!({
                "local_addr": "192.168.1.50",
                "local_port": 54321,
                "remote_addr": "93.184.216.34",
                "remote_port": 443,
                "confirm_destructive": true,
                "dry_run": false
            }),
        ),
        (
            "lan.openfiles.close",
            json!({ "file_id": 101, "confirm_destructive": true, "dry_run": false }),
        ),
        (
            "lan.wol.send",
            json!({
                "mac": "00:11:22:33:44:55",
                "broadcast_ip": "192.168.1.255",
                "port": 9,
                "repeat_count": 1,
                "confirm_destructive": true,
                "dry_run": false
            }),
        ),
        (
            "radio.wifi-profiles.delete",
            json!({ "profile_name": "CorpNet-5G", "confirm_destructive": true, "dry_run": false }),
        ),
    ];

    for (idx, (cmd_id, args)) in non_restorable_cases.into_iter().enumerate() {
        let exec_resp = mut_reg
            .handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": 800 + idx,
                "method": "tools/call",
                "params": { "name": cmd_id, "arguments": args }
            }))
            .unwrap();
        let exec_body: Value =
            serde_json::from_str(exec_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        let snap = exec_body["rollback_snapshot"].clone();
        assert_eq!(snap["restorable"], json!(false), "{cmd_id} must be non-restorable");

        let ro_err = ro_reg
            .handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": 900 + idx,
                "method": "guap/rollback",
                "params": { "snapshot": snap, "dry_run": false, "confirm_destructive": true }
            }))
            .unwrap();
        assert_eq!(ro_err["error"]["code"], json!(JsonRpcError::POLICY_DENIED));

        let mut_err = mut_reg
            .handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": 1000 + idx,
                "method": "guap/rollback",
                "params": { "snapshot": snap, "dry_run": false, "confirm_destructive": true }
            }))
            .unwrap();
        assert_eq!(mut_err["error"]["code"], json!(JsonRpcError::INVALID_PARAMS));
    }
}

#[test]
fn test_rollback_dir_cli_persistence_and_stdio_reload_roundtrip() {
    let unique = format!(
        "net2rust_mcp_rb_dir_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    );
    let dir = std::env::temp_dir().join(unique);
    let bin = env!("CARGO_BIN_EXE_net2rust-mcp");

    // 1. Run subprocess #1 with --rollback-dir to execute osint.set-dns.apply
    let req1 = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "osint.set-dns.apply",
            "arguments": {
                "interface": "Ethernet",
                "servers": ["8.8.8.8"],
                "ipv6": false,
                "confirm_destructive": true,
                "dry_run": false
            }
        }
    })
    .to_string()
        + "\n";

    let mut child1 = Command::new(bin)
        .args(["--offline", "--allow-mutating", "--rollback-dir"])
        .arg(&dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn net2rust-mcp with --rollback-dir");
    child1.stdin.as_mut().unwrap().write_all(req1.as_bytes()).unwrap();
    let out1 = child1.wait_with_output().unwrap();
    assert!(
        out1.status.success(),
        "child1 failed: {}",
        String::from_utf8_lossy(&out1.stderr)
    );

    let resp1: Value = serde_json::from_str(String::from_utf8(out1.stdout).unwrap().lines().next().unwrap()).unwrap();
    let body1: Value = serde_json::from_str(resp1["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    let snap = body1["rollback_snapshot"].clone();
    let snap_id = snap["snapshot_id"].as_str().unwrap();

    // Verify receipt persisted on disk and reloads via RollbackStore::with_dir
    let receipt_path = dir.join(format!("{snap_id}.rollback.json"));
    assert!(
        receipt_path.is_file(),
        "expected persisted receipt at {}",
        receipt_path.display()
    );
    let reloaded_store = Arc::new(RollbackStore::with_dir(&dir).unwrap());
    let reloaded_snap = reloaded_store.get(snap_id).unwrap().expect("reloaded snapshot");
    assert_eq!(reloaded_snap.action, "osint.set-dns.apply");

    // 2. Run in-process stdio with reloaded store + subprocess #2 to verify guap/rollback works
    let ctx = NetContext::offline(OfflineConfig::default());
    let rb_reqs = [
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "guap/rollback",
            "params": { "snapshot": reloaded_snap, "dry_run": true }
        })
        .to_string(),
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "guap/rollback",
            "params": { "snapshot": snap, "dry_run": false, "confirm_destructive": true }
        })
        .to_string(),
    ]
    .join("\n")
        + "\n";

    let mut out_inproc = Vec::new();
    run_stdio_with_rollback_store(
        &ctx,
        PolicyMode::AllowMutating,
        Arc::clone(&reloaded_store),
        BufReader::new(Cursor::new(rb_reqs.as_bytes())),
        &mut out_inproc,
    )
    .unwrap();
    let inproc_lines: Vec<Value> = String::from_utf8(out_inproc)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(inproc_lines.len(), 2);
    assert_eq!(inproc_lines[0]["result"]["structuredContent"]["dry_run"], json!(true));
    assert_eq!(inproc_lines[1]["result"]["structuredContent"]["dry_run"], json!(false));

    // Also run subprocess #2 with --rollback-dir to exercise CLI + stdio guap/rollback end-to-end
    let mut child2 = Command::new(bin)
        .args(["--offline", "--allow-mutating", "--rollback-dir"])
        .arg(&dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn child2 net2rust-mcp with --rollback-dir");
    child2.stdin.as_mut().unwrap().write_all(rb_reqs.as_bytes()).unwrap();
    let out2 = child2.wait_with_output().unwrap();
    assert!(out2.status.success());
    let child2_lines: Vec<Value> = String::from_utf8(out2.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(child2_lines.len(), 2);
    assert_eq!(child2_lines[0]["result"]["isError"], json!(false));
    assert_eq!(child2_lines[1]["result"]["isError"], json!(false));
    assert_eq!(
        child2_lines[1]["result"]["structuredContent"]["restore_servers"],
        json!(["1.1.1.1", "1.0.0.1"])
    );

    let _ = std::fs::remove_dir_all(&dir);
}

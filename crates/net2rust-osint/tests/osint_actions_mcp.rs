use std::sync::Arc;

use guap_mcp::{
    ActionCommand, JsonRpcError, McpServerRegistry, McpToolError, PolicyMode, RollbackSnapshot, RollbackStore,
};
use guap_table::{CellValue, TableProvider, TableQuery};
use net2rust_core::{NetContext, NetError, OfflineConfig};
use net2rust_osint::actions::{
    ACTION_NET_PROFILES_CONNECT, ACTION_NET_PROFILES_DISCONNECT, ACTION_SET_DNS_APPLY, NetProfileToggleAction,
    SetDnsApplyAction,
};
use net2rust_osint::tools::net_profiles::{
    MockNetProfilesBackend, NetProfilesBackend, NetProfilesProvider, build_net_profiles_backend,
};
use net2rust_osint::tools::set_dns::{DnsBackend, MockDnsBackend, SetDnsProvider, build_dns_backend};
use net2rust_osint::{actions, providers};
use serde_json::{Value, json};

fn build_registry(policy: PolicyMode) -> McpServerRegistry {
    let ctx = NetContext::offline(OfflineConfig::default());
    let mut reg = McpServerRegistry::new(policy);
    for p in providers(&ctx) {
        reg.register_table(p);
    }
    for a in actions(&ctx) {
        reg.register_action(a);
    }
    reg
}

#[test]
fn test_mcp_tool_discovery_and_policy_gates_read_only_and_confirm() {
    let reg_ro = build_registry(PolicyMode::ReadOnlyOnly);
    let tools = reg_ro.list_tools();
    let arr = tools.as_array().expect("tools array");
    assert_eq!(arr.len(), 13);

    // Read-only TableProvider queries succeed in ReadOnlyOnly mode
    let ok_res = reg_ro
        .dispatch("osint.ipoffline", &json!({ "filter": "IPAddress = 1.1.1.1" }))
        .expect("read-only provider succeeds");
    assert_eq!(ok_res["returned_rows"], 1);

    // All 3 mutating actions MUST return -32003 in ReadOnlyOnly mode
    for (name, args) in [
        (
            ACTION_SET_DNS_APPLY,
            json!({ "interface": "Ethernet", "servers": ["9.9.9.9"], "confirm_destructive": true }),
        ),
        (
            ACTION_NET_PROFILES_CONNECT,
            json!({ "profile_name": "HomeLab-LAN", "confirm_destructive": true }),
        ),
        (
            ACTION_NET_PROFILES_DISCONNECT,
            json!({ "profile_name": "CorpNet.internal", "confirm_destructive": true }),
        ),
    ] {
        let err = reg_ro.dispatch(name, &args).unwrap_err();
        assert_eq!(err.code, JsonRpcError::POLICY_DENIED, "expected -32003 for {name}");
    }

    // PolicyMode::AllowMutating without confirm_destructive=true MUST ALSO return -32003
    let reg_mut = build_registry(PolicyMode::AllowMutating);
    for (name, args) in [
        (
            ACTION_SET_DNS_APPLY,
            json!({ "interface": "Ethernet", "servers": ["9.9.9.9"] }),
        ),
        (
            ACTION_NET_PROFILES_CONNECT,
            json!({ "profile_name": "HomeLab-LAN", "confirm_destructive": false }),
        ),
        (
            ACTION_NET_PROFILES_DISCONNECT,
            json!({ "profile_name": "CorpNet.internal" }),
        ),
    ] {
        let err = reg_mut.dispatch(name, &args).unwrap_err();
        assert_eq!(err.code, JsonRpcError::POLICY_DENIED, "expected -32003 for {name}");
    }
}

#[test]
fn test_set_dns_action_validation_dry_run_and_apply_on_mock_backend() {
    let ctx = NetContext::offline(OfflineConfig::default());
    let backend = Arc::new(MockDnsBackend::default());
    let provider = Arc::new(SetDnsProvider::new(ctx, Arc::clone(&backend) as Arc<dyn DnsBackend>));
    let action = Arc::new(SetDnsApplyAction::new(Arc::clone(&backend) as Arc<dyn DnsBackend>));

    let mut reg = McpServerRegistry::new(PolicyMode::AllowMutating);
    reg.register_table(provider.clone() as Arc<dyn TableProvider>);
    reg.register_action(action);

    // Invalid inputs -> -32602 (INVALID_PARAMS)
    let err_empty = reg
        .dispatch(
            ACTION_SET_DNS_APPLY,
            &json!({ "interface": "  ", "servers": ["1.1.1.1"], "confirm_destructive": true }),
        )
        .unwrap_err();
    assert_eq!(err_empty.code, JsonRpcError::INVALID_PARAMS);

    let err_bad_ip = reg
        .dispatch(
            ACTION_SET_DNS_APPLY,
            &json!({ "interface": "Ethernet", "servers": ["not-an-ip;rm -rf"], "confirm_destructive": true }),
        )
        .unwrap_err();
    assert_eq!(err_bad_ip.code, JsonRpcError::INVALID_PARAMS);

    let err_mixed = reg
        .dispatch(
            ACTION_SET_DNS_APPLY,
            &json!({ "interface": "Ethernet", "servers": ["1.1.1.1", "2001:4860:4860::8888"], "confirm_destructive": true }),
        )
        .unwrap_err();
    assert_eq!(err_mixed.code, JsonRpcError::INVALID_PARAMS);

    let err_unspec = reg
        .dispatch(
            ACTION_SET_DNS_APPLY,
            &json!({ "interface": "Ethernet", "servers": ["0.0.0.0"], "confirm_destructive": true }),
        )
        .unwrap_err();
    assert_eq!(err_unspec.code, JsonRpcError::INVALID_PARAMS);

    // Missing interface -> -32601 (METHOD_NOT_FOUND via HardwareNotFound -> NotFound)
    let err_missing = reg
        .dispatch(
            ACTION_SET_DNS_APPLY,
            &json!({ "interface": "NoSuchAdapter99", "servers": ["8.8.8.8"], "confirm_destructive": true }),
        )
        .unwrap_err();
    assert_eq!(err_missing.code, JsonRpcError::METHOD_NOT_FOUND);

    // dry_run: true does NOT mutate mock state
    let dry = reg
        .dispatch(
            ACTION_SET_DNS_APPLY,
            &json!({
                "interface": "Ethernet",
                "servers": ["9.9.9.9", "149.112.112.112"],
                "dry_run": true,
                "confirm_destructive": true
            }),
        )
        .expect("dry_run succeeds");
    assert_eq!(dry["applied"], false);
    assert_eq!(dry["dry_run"], true);

    let before = provider.query(&TableQuery::default()).unwrap();
    assert_eq!(before.rows[0].cells[2], CellValue::Text("1.1.1.1, 1.0.0.1".into()));

    // dry_run: false applies static IPv4 DNS
    let applied = reg
        .dispatch(
            ACTION_SET_DNS_APPLY,
            &json!({
                "interface": "Ethernet",
                "servers": ["9.9.9.9", "149.112.112.112"],
                "dry_run": false,
                "confirm_destructive": true
            }),
        )
        .expect("apply succeeds");
    assert_eq!(applied["applied"], true);
    assert_eq!(applied["mode"], "static");

    let after = provider.query(&TableQuery::default()).unwrap();
    assert_eq!(
        after.rows[0].cells[2],
        CellValue::Text("9.9.9.9, 149.112.112.112".into())
    );

    // Reset to DHCP (servers: [])
    let dhcp_res = reg
        .dispatch(
            ACTION_SET_DNS_APPLY,
            &json!({
                "interface": "{11111111-2222-3333-4444-555555555555}",
                "servers": [],
                "confirm_destructive": true
            }),
        )
        .expect("dhcp reset succeeds");
    assert_eq!(dhcp_res["mode"], "dhcp");
    let after_dhcp = provider.query(&TableQuery::default()).unwrap();
    assert_eq!(after_dhcp.rows[0].cells[2], CellValue::Null);
    assert!(after_dhcp.rows[0].cells[4].to_string().starts_with("DHCP"));
}

#[test]
fn test_net_profiles_actions_dry_run_and_state_mutation() {
    let ctx = NetContext::offline(OfflineConfig::default());
    let backend = Arc::new(MockNetProfilesBackend::default());
    let provider = Arc::new(NetProfilesProvider::new(
        ctx,
        Arc::clone(&backend) as Arc<dyn NetProfilesBackend>,
    ));

    let mut reg = McpServerRegistry::new(PolicyMode::AllowMutating);
    reg.register_table(provider.clone() as Arc<dyn TableProvider>);
    reg.register_action(Arc::new(NetProfileToggleAction::new(
        Arc::clone(&backend) as Arc<dyn NetProfilesBackend>,
        true,
    )));
    reg.register_action(Arc::new(NetProfileToggleAction::new(
        Arc::clone(&backend) as Arc<dyn NetProfilesBackend>,
        false,
    )));

    // Missing both profile_id and profile_name -> -32602
    let err_missing_args = reg
        .dispatch(ACTION_NET_PROFILES_CONNECT, &json!({ "confirm_destructive": true }))
        .unwrap_err();
    assert_eq!(err_missing_args.code, JsonRpcError::INVALID_PARAMS);

    // dry_run: true leaves HomeLab-LAN disconnected
    let dry_conn = reg
        .dispatch(
            ACTION_NET_PROFILES_CONNECT,
            &json!({
                "profile_name": "HomeLab-LAN",
                "dry_run": true,
                "confirm_destructive": true
            }),
        )
        .unwrap();
    assert_eq!(dry_conn["applied"], false);
    assert_eq!(dry_conn["dry_run"], true);
    assert_eq!(
        provider.query(&TableQuery::default()).unwrap().rows[1].cells[5],
        CellValue::Bool(false)
    );

    // dry_run: false connects HomeLab-LAN
    let conn = reg
        .dispatch(
            ACTION_NET_PROFILES_CONNECT,
            &json!({
                "profile_name": "HomeLab-LAN",
                "dry_run": false,
                "confirm_destructive": true
            }),
        )
        .unwrap();
    assert_eq!(conn["applied"], true);
    assert_eq!(
        provider.query(&TableQuery::default()).unwrap().rows[1].cells[5],
        CellValue::Bool(true)
    );

    // Disconnect CorpNet.internal by GUID (without braces)
    let disc = reg
        .dispatch(
            ACTION_NET_PROFILES_DISCONNECT,
            &json!({
                "profile_id": "10101010-2020-3030-4040-505050505050",
                "confirm_destructive": true
            }),
        )
        .unwrap();
    assert_eq!(disc["applied"], true);
    assert_eq!(disc["action"], "disconnect");
    assert_eq!(
        provider.query(&TableQuery::default()).unwrap().rows[0].cells[5],
        CellValue::Bool(false)
    );
}

#[test]
fn test_r4_compliance_no_forbidden_apis_or_shell_injection() {
    let src_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let forbidden_tokens = [
        "WLAN_PROFILE_GET_PLAINTEXT_KEY",
        "0x0000_0004",
        "0x00000004",
        "CreateRemoteThread",
        "WriteProcessMemory",
        "SetWindowsHookEx",
        "CryptUnprotectData",
        "CredEnumerate",
        "cmd /c",
        "cmd.exe",
    ];

    fn scan_dir(dir: &std::path::Path, forbidden: &[&str]) {
        for entry in std::fs::read_dir(dir).expect("read src dir") {
            let entry = entry.expect("dir entry");
            let path = entry.path();
            if path.is_dir() {
                scan_dir(&path, forbidden);
            } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
                let text = std::fs::read_to_string(&path).expect("read rs file");
                let lower = text.to_ascii_lowercase();
                for token in forbidden {
                    assert!(
                        !lower.contains(&token.to_ascii_lowercase()),
                        "R4 forbidden token '{token}' found in {}",
                        path.display()
                    );
                }
            }
        }
    }

    scan_dir(&src_dir, &forbidden_tokens);

    // Also assert Tools 1-8 and shared non-Win32 modules contain zero `unsafe` blocks
    for rel in [
        "lib.rs",
        "model.rs",
        "transport.rs",
        "whois.rs",
        "dns_wire.rs",
        "geoip_db.rs",
        "oui_db.rs",
        "actions.rs",
        "tools/mod.rs",
        "tools/ipnet.rs",
        "tools/whosip.rs",
        "tools/ipoffline.rs",
        "tools/whois_domain.rs",
        "tools/whoiscl.rs",
        "tools/dns.rs",
        "tools/hosting.rs",
        "tools/oui.rs",
    ] {
        let text = std::fs::read_to_string(src_dir.join(rel)).expect("read pure-rust source");
        assert!(
            !text.contains("unsafe ") && !text.contains("unsafe{"),
            "unexpected unsafe code in {rel}"
        );
    }
}

#[test]
fn test_regression_profile_id_precedence_and_malformed_fixture_fallback() {
    let ctx = NetContext::offline(OfflineConfig::default());
    let backend = Arc::new(MockNetProfilesBackend::default());
    let mut reg = McpServerRegistry::new(PolicyMode::AllowMutating);
    reg.register_action(Arc::new(NetProfileToggleAction::new(
        Arc::clone(&backend) as Arc<dyn NetProfilesBackend>,
        true,
    )));

    // Unknown profile_id + existing profile_name must fail with -32601 (profile_id takes exclusive precedence)
    let err = reg
        .dispatch(
            ACTION_NET_PROFILES_CONNECT,
            &json!({
                "profile_id": "{99999999-9999-9999-9999-999999999999}",
                "profile_name": "HomeLab-LAN",
                "confirm_destructive": true
            }),
        )
        .unwrap_err();
    assert_eq!(err.code, JsonRpcError::METHOD_NOT_FOUND);

    // Malformed fixture files surface ParseError from build_*_backend while providers()/actions() fall back cleanly
    let unique = format!(
        "osint_bad_fixture_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    );
    let dir = std::env::temp_dir().join(unique);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("set_dns_interfaces.json"), "{not-valid-json").unwrap();
    std::fs::write(dir.join("net_profiles.json"), "{not-valid-json").unwrap();

    let bad_ctx = NetContext::offline(OfflineConfig {
        fixture_dir: Some(dir.clone()),
        ..Default::default()
    });
    assert!(matches!(build_dns_backend(&bad_ctx), Err(NetError::ParseError(_))));
    assert!(matches!(
        build_net_profiles_backend(&bad_ctx),
        Err(NetError::ParseError(_))
    ));
    assert_eq!(providers(&bad_ctx).len(), 10);
    assert_eq!(actions(&bad_ctx).len(), 3);
    assert!(
        !providers(&bad_ctx)[8]
            .query(&TableQuery::default())
            .unwrap()
            .rows
            .is_empty()
    );
    assert!(
        !providers(&bad_ctx)[9]
            .query(&TableQuery::default())
            .unwrap()
            .rows
            .is_empty()
    );

    let _ = std::fs::remove_dir_all(&dir);
    let _ = ctx;
}

fn rpc_call(reg: &McpServerRegistry, method: &str, params: Value) -> Value {
    let req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": params
    });
    let resp = reg.handle_jsonrpc_request(&req).expect("JSON-RPC response");
    assert!(resp.get("error").is_none(), "unexpected RPC error for {method}: {resp}");
    resp["result"]["structuredContent"]
        .as_object()
        .map(|_| resp["result"]["structuredContent"].clone())
        .unwrap_or_else(|| {
            let text = resp["result"]["content"][0]["text"]
                .as_str()
                .expect("tools/call text payload");
            serde_json::from_str(text).expect("valid JSON in tools/call text")
        })
}

#[test]
fn test_set_dns_rollback_roundtrip_static_dhcp_and_ipv6() {
    let ctx = NetContext::offline(OfflineConfig::default());
    let backend = Arc::new(MockDnsBackend::default());
    let store = Arc::new(RollbackStore::in_memory());
    let provider = Arc::new(SetDnsProvider::new(ctx, Arc::clone(&backend) as Arc<dyn DnsBackend>));
    let action = Arc::new(
        SetDnsApplyAction::new(Arc::clone(&backend) as Arc<dyn DnsBackend>).with_rollback_store(Arc::clone(&store)),
    );
    assert!(action.supports_rollback());

    let mut reg = McpServerRegistry::new(PolicyMode::AllowMutating);
    reg.register_table(provider.clone() as Arc<dyn TableProvider>);
    reg.register_action(action);

    // 1. Static IPv4 ("Ethernet"): [1.1.1.1, 1.0.0.1] -> [9.9.9.9] -> rollback(dry_run) -> rollback(live)
    let apply_static = rpc_call(
        &reg,
        "tools/call",
        json!({
            "name": ACTION_SET_DNS_APPLY,
            "arguments": {
                "interface": "Ethernet",
                "servers": ["9.9.9.9"],
                "ipv6": false,
                "confirm_destructive": true,
                "dry_run": false
            }
        }),
    );
    let snap_static = apply_static["rollback_snapshot"].clone();
    assert_eq!(snap_static["restorable"], json!(true));
    assert_eq!(
        provider.query(&TableQuery::default()).unwrap().rows[0].cells[2],
        CellValue::Text("9.9.9.9".into())
    );

    let rb_dry = rpc_call(
        &reg,
        "guap/rollback",
        json!({ "snapshot": snap_static, "dry_run": true }),
    );
    assert_eq!(rb_dry["dry_run"], json!(true));
    assert_eq!(rb_dry["applied"], json!(false));
    assert_eq!(rb_dry["already_at_target"], json!(false));
    assert_eq!(rb_dry["restore_servers"], json!(["1.1.1.1", "1.0.0.1"]));
    assert_eq!(
        provider.query(&TableQuery::default()).unwrap().rows[0].cells[2],
        CellValue::Text("9.9.9.9".into())
    );

    let rb_live = rpc_call(
        &reg,
        "guap/rollback",
        json!({ "snapshot": snap_static, "dry_run": false, "confirm_destructive": true }),
    );
    assert_eq!(rb_live["applied"], json!(true));
    assert_eq!(rb_live["already_at_target"], json!(false));
    assert_eq!(
        provider.query(&TableQuery::default()).unwrap().rows[0].cells[2],
        CellValue::Text("1.1.1.1, 1.0.0.1".into())
    );

    // Second live rollback is idempotent no-op
    let rb_noop = rpc_call(
        &reg,
        "guap/rollback",
        json!({ "snapshot": snap_static, "dry_run": false, "confirm_destructive": true }),
    );
    assert_eq!(rb_noop["applied"], json!(false));
    assert_eq!(rb_noop["already_at_target"], json!(true));

    // 2. DHCP IPv4 ("Wi-Fi"): dhcp_enabled=true, reg_v4_nameserver=None -> static -> rollback restores DHCP
    let apply_wifi = rpc_call(
        &reg,
        "tools/call",
        json!({
            "name": ACTION_SET_DNS_APPLY,
            "arguments": {
                "interface": "Wi-Fi",
                "servers": ["8.8.8.8"],
                "ipv6": false,
                "confirm_destructive": true,
                "dry_run": false
            }
        }),
    );
    let snap_wifi = apply_wifi["rollback_snapshot"].clone();
    assert_eq!(snap_wifi["before_state"]["previous_dhcp_enabled"], json!(true));
    assert!(snap_wifi["before_state"]["previous_reg_v4_nameserver"].is_null());
    let after_wifi_static = backend.list_interfaces().unwrap();
    assert!(!after_wifi_static[1].dhcp_enabled);
    assert_eq!(after_wifi_static[1].reg_v4_nameserver.as_deref(), Some("8.8.8.8"));

    let rb_wifi = rpc_call(
        &reg,
        "guap/rollback",
        json!({ "snapshot": snap_wifi, "dry_run": false, "confirm_destructive": true }),
    );
    assert_eq!(rb_wifi["applied"], json!(true));
    assert_eq!(rb_wifi["restore_servers"], json!([]));
    let restored_wifi = backend.list_interfaces().unwrap();
    assert!(restored_wifi[1].dhcp_enabled);
    assert!(restored_wifi[1].reg_v4_nameserver.is_none());

    // 3. IPv6 ("Ethernet"): [2606:4700:4700::1111] -> [2001:4860:4860::8888] -> rollback restores original
    let apply_v6 = rpc_call(
        &reg,
        "tools/call",
        json!({
            "name": ACTION_SET_DNS_APPLY,
            "arguments": {
                "interface": "Ethernet",
                "servers": ["2001:4860:4860::8888"],
                "ipv6": true,
                "confirm_destructive": true,
                "dry_run": false
            }
        }),
    );
    let snap_v6 = apply_v6["rollback_snapshot"].clone();
    let rb_v6 = rpc_call(
        &reg,
        "guap/rollback",
        json!({ "snapshot": snap_v6, "dry_run": false, "confirm_destructive": true }),
    );
    assert_eq!(rb_v6["applied"], json!(true));
    assert_eq!(rb_v6["restore_servers"], json!(["2606:4700:4700::1111"]));
    let restored_eth = backend.list_interfaces().unwrap();
    assert_eq!(restored_eth[0].current_dns_v6, vec!["2606:4700:4700::1111".to_string()]);

    // Snapshot with previous_state_available=false must be rejected
    let unavail_snap = RollbackSnapshot::new(
        ACTION_SET_DNS_APPLY,
        "{11111111-2222-3333-4444-555555555555}",
        json!({ "previous_state_available": false }),
        "unavailable",
        true,
    );
    let err_resp = reg
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 99,
            "method": "guap/rollback",
            "params": { "snapshot": unavail_snap, "dry_run": false, "confirm_destructive": true }
        }))
        .unwrap();
    assert_eq!(err_resp["error"]["code"], json!(JsonRpcError::INVALID_PARAMS));
}

#[test]
fn test_net_profiles_connect_and_disconnect_rollback_roundtrip() {
    let ctx = NetContext::offline(OfflineConfig::default());
    let backend = Arc::new(MockNetProfilesBackend::default());
    let store = Arc::new(RollbackStore::in_memory());
    let provider = Arc::new(NetProfilesProvider::new(
        ctx,
        Arc::clone(&backend) as Arc<dyn NetProfilesBackend>,
    ));

    let connect_act = Arc::new(
        NetProfileToggleAction::new(Arc::clone(&backend) as Arc<dyn NetProfilesBackend>, true)
            .with_rollback_store(Arc::clone(&store)),
    );
    let disconnect_act = Arc::new(
        NetProfileToggleAction::new(Arc::clone(&backend) as Arc<dyn NetProfilesBackend>, false)
            .with_rollback_store(Arc::clone(&store)),
    );
    assert!(connect_act.supports_rollback());
    assert!(disconnect_act.supports_rollback());

    let mut reg = McpServerRegistry::new(PolicyMode::AllowMutating);
    reg.register_table(provider.clone() as Arc<dyn TableProvider>);
    reg.register_action(connect_act);
    reg.register_action(disconnect_act);

    // 1. Connect HomeLab-LAN (false -> true -> rollback dry_run -> rollback live -> false), capturing optional interface
    let conn_res = rpc_call(
        &reg,
        "tools/call",
        json!({
            "name": ACTION_NET_PROFILES_CONNECT,
            "arguments": {
                "profile_name": "HomeLab-LAN",
                "interface": "Wi-Fi",
                "confirm_destructive": true,
                "dry_run": false
            }
        }),
    );
    let conn_snap = conn_res["rollback_snapshot"].clone();
    assert_eq!(conn_snap["restorable"], json!(true));
    assert_eq!(conn_snap["before_state"]["interface"], json!("Wi-Fi"));
    assert_eq!(
        provider.query(&TableQuery::default()).unwrap().rows[1].cells[5],
        CellValue::Bool(true)
    );

    let conn_rb_dry = rpc_call(&reg, "guap/rollback", json!({ "snapshot": conn_snap, "dry_run": true }));
    assert_eq!(conn_rb_dry["dry_run"], json!(true));
    assert_eq!(conn_rb_dry["already_at_target"], json!(false));
    assert_eq!(conn_rb_dry["target_connected"], json!(false));
    assert_eq!(
        provider.query(&TableQuery::default()).unwrap().rows[1].cells[5],
        CellValue::Bool(true)
    );

    let conn_rb_live = rpc_call(
        &reg,
        "guap/rollback",
        json!({ "snapshot": conn_snap, "dry_run": false, "confirm_destructive": true }),
    );
    assert_eq!(conn_rb_live["applied"], json!(true));
    assert_eq!(
        provider.query(&TableQuery::default()).unwrap().rows[1].cells[5],
        CellValue::Bool(false)
    );

    // 2. Disconnect CorpNet.internal (true -> false -> rollback live -> true)
    let disc_res = rpc_call(
        &reg,
        "tools/call",
        json!({
            "name": ACTION_NET_PROFILES_DISCONNECT,
            "arguments": {
                "profile_name": "CorpNet.internal",
                "confirm_destructive": true,
                "dry_run": false
            }
        }),
    );
    let disc_snap = disc_res["rollback_snapshot"].clone();
    assert_eq!(
        provider.query(&TableQuery::default()).unwrap().rows[0].cells[5],
        CellValue::Bool(false)
    );

    let disc_rb_live = rpc_call(
        &reg,
        "guap/rollback",
        json!({ "snapshot": disc_snap, "dry_run": false, "confirm_destructive": true }),
    );
    assert_eq!(disc_rb_live["applied"], json!(true));
    assert_eq!(
        provider.query(&TableQuery::default()).unwrap().rows[0].cells[5],
        CellValue::Bool(true)
    );
}

#[test]
fn test_set_dns_rollback_fail_closed_on_missing_or_malformed_before_state() {
    let backend = Arc::new(MockDnsBackend::default());
    let action = SetDnsApplyAction::new(Arc::clone(&backend) as Arc<dyn DnsBackend>);

    // Baseline state of Ethernet (Static [1.1.1.1, 1.0.0.1], dhcp_enabled=false)
    // and Wi-Fi (DHCP, current_dns_v6=[], reg_v6_nameserver=None).
    let baseline = backend.list_interfaces().unwrap();
    assert_eq!(
        baseline[0].current_dns_v4,
        vec!["1.1.1.1".to_string(), "1.0.0.1".to_string()]
    );
    assert!(!baseline[0].dhcp_enabled);

    // 1. Static IPv4 missing previous_dns_v4 / previous_servers / previous_reg_v4_nameserver -> InvalidParams
    let missing_static_servers = RollbackSnapshot::new(
        ACTION_SET_DNS_APPLY,
        "{11111111-2222-3333-4444-555555555555}",
        json!({
            "interface_guid": "{11111111-2222-3333-4444-555555555555}",
            "family": "ipv4",
            "previous_dhcp_enabled": false
        }),
        "missing static servers",
        true,
    );
    let err = action.rollback(&missing_static_servers, false).unwrap_err();
    assert!(
        matches!(err, McpToolError::InvalidParams(_)),
        "expected InvalidParams, got {err:?}"
    );

    // 2. Static IPv4 with explicit empty previous_dns_v4: [] and no fallback -> InvalidParams
    let empty_static_servers = RollbackSnapshot::new(
        ACTION_SET_DNS_APPLY,
        "{11111111-2222-3333-4444-555555555555}",
        json!({
            "interface_guid": "{11111111-2222-3333-4444-555555555555}",
            "family": "ipv4",
            "previous_dhcp_enabled": false,
            "previous_dns_v4": []
        }),
        "empty static servers",
        true,
    );
    let err_empty = action.rollback(&empty_static_servers, false).unwrap_err();
    assert!(
        matches!(err_empty, McpToolError::InvalidParams(_)),
        "expected InvalidParams for empty static servers, got {err_empty:?}"
    );

    // 3. IPv4 missing previous_dhcp_enabled -> InvalidParams
    let missing_dhcp_flag = RollbackSnapshot::new(
        ACTION_SET_DNS_APPLY,
        "{11111111-2222-3333-4444-555555555555}",
        json!({
            "interface_guid": "{11111111-2222-3333-4444-555555555555}",
            "family": "ipv4",
            "previous_dns_v4": ["1.1.1.1"]
        }),
        "missing dhcp bool",
        true,
    );
    let err_no_dhcp = action.rollback(&missing_dhcp_flag, false).unwrap_err();
    assert!(
        matches!(err_no_dhcp, McpToolError::InvalidParams(_)),
        "expected InvalidParams for missing previous_dhcp_enabled, got {err_no_dhcp:?}"
    );

    // 4. Missing family -> InvalidParams
    let missing_family = RollbackSnapshot::new(
        ACTION_SET_DNS_APPLY,
        "{11111111-2222-3333-4444-555555555555}",
        json!({
            "interface_guid": "{11111111-2222-3333-4444-555555555555}",
            "previous_dhcp_enabled": false,
            "previous_dns_v4": ["1.1.1.1"]
        }),
        "missing family",
        true,
    );
    let err_no_fam = action.rollback(&missing_family, false).unwrap_err();
    assert!(matches!(err_no_fam, McpToolError::InvalidParams(_)));

    // 5. IPv6 missing both previous_reg_v6_nameserver and previous_dns_v6 -> InvalidParams
    let missing_v6_keys = RollbackSnapshot::new(
        ACTION_SET_DNS_APPLY,
        "{11111111-2222-3333-4444-555555555555}",
        json!({
            "interface_guid": "{11111111-2222-3333-4444-555555555555}",
            "family": "ipv6"
        }),
        "missing ipv6 state keys",
        true,
    );
    let err_no_v6 = action.rollback(&missing_v6_keys, false).unwrap_err();
    assert!(matches!(err_no_v6, McpToolError::InvalidParams(_)));

    // Confirm Ethernet DNS remains completely untouched after all rejected rollbacks!
    let after = backend.list_interfaces().unwrap();
    assert_eq!(after[0].current_dns_v4, baseline[0].current_dns_v4);
    assert_eq!(after[0].dhcp_enabled, baseline[0].dhcp_enabled);
    assert_eq!(after[0].current_dns_v6, baseline[0].current_dns_v6);

    // 6. Genuine IPv6 DHCP snapshot ("previous_reg_v6_nameserver": null, "previous_dns_v6": []) still succeeds
    // First apply a static IPv6 DNS to Wi-Fi, then roll back using genuine IPv6 DHCP snapshot.
    action
        .execute(
            &json!({
                "interface": "Wi-Fi",
                "servers": ["2001:4860:4860::8888"],
                "ipv6": true
            }),
            false,
        )
        .unwrap();
    let genuine_v6_dhcp = RollbackSnapshot::new(
        ACTION_SET_DNS_APPLY,
        "{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}",
        json!({
            "interface_guid": "{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}",
            "family": "ipv6",
            "previous_reg_v6_nameserver": null,
            "previous_dns_v6": []
        }),
        "restore ipv6 dhcp",
        true,
    );
    let rb_v6_dhcp = action.rollback(&genuine_v6_dhcp, false).unwrap();
    assert_eq!(rb_v6_dhcp["applied"], json!(true));
    assert_eq!(rb_v6_dhcp["restore_servers"], json!([]));
    assert!(backend.list_interfaces().unwrap()[1].current_dns_v6.is_empty());
}

use std::sync::Arc;

use guap_mcp::{ActionCommand, ActionRiskLevel, McpToolError, RollbackSnapshot, RollbackStore};
use net2rust_core::NetContext;
use serde_json::{Value, json};

use crate::model::parse_guid_flexible;
use crate::tools::net_profiles::{
    MockNetProfilesBackend, NetProfilesBackend, build_net_profiles_backend, validate_profile_target,
};
use crate::tools::set_dns::{DnsBackend, MockDnsBackend, build_dns_backend, validate_set_dns_args};

pub const ACTION_SET_DNS_APPLY: &str = "osint.set-dns.apply";
pub const ACTION_NET_PROFILES_CONNECT: &str = "osint.net-profiles.connect";
pub const ACTION_NET_PROFILES_DISCONNECT: &str = "osint.net-profiles.disconnect";

pub struct SetDnsApplyAction {
    backend: Arc<dyn DnsBackend>,
    rollback_store: Arc<RollbackStore>,
}

impl SetDnsApplyAction {
    pub fn new(backend: Arc<dyn DnsBackend>) -> Self {
        Self {
            backend,
            rollback_store: Arc::new(RollbackStore::in_memory()),
        }
    }

    pub fn with_rollback_store(mut self, store: Arc<RollbackStore>) -> Self {
        self.rollback_store = store;
        self
    }
}

impl ActionCommand for SetDnsApplyAction {
    fn command_id(&self) -> &'static str {
        ACTION_SET_DNS_APPLY
    }

    fn description(&self) -> &'static str {
        "Apply static DNS servers or reset to DHCP on a network interface (honors dry_run)."
    }

    fn risk_level(&self) -> ActionRiskLevel {
        ActionRiskLevel::PrivilegedMutating
    }

    fn input_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "interface": {
                    "type": "string",
                    "description": "Interface GUID ({...} or 36-char), friendly alias (e.g., Ethernet), or NDIS name"
                },
                "servers": {
                    "type": "array",
                    "description": "DNS server IP addresses (empty array resets to DHCP/automatic)",
                    "items": { "type": "string" },
                    "default": []
                },
                "ipv6": {
                    "type": "boolean",
                    "description": "Target IPv6 DNS settings instead of IPv4",
                    "default": false
                }
            },
            "required": ["interface"]
        })
    }

    fn execute(&self, args: &Value, dry_run: bool) -> Result<Value, McpToolError> {
        let obj = args
            .as_object()
            .ok_or_else(|| McpToolError::InvalidParams("arguments must be a JSON object".into()))?;
        let interface = obj
            .get("interface")
            .and_then(Value::as_str)
            .ok_or_else(|| McpToolError::InvalidParams("missing required string 'interface'".into()))?;

        let servers = match obj.get("servers") {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Array(arr)) => {
                let mut out = Vec::with_capacity(arr.len());
                for item in arr {
                    let s = item
                        .as_str()
                        .ok_or_else(|| McpToolError::InvalidParams("'servers' items must be IP strings".into()))?;
                    out.push(s.to_string());
                }
                out
            }
            Some(_) => {
                return Err(McpToolError::InvalidParams(
                    "'servers' must be an array of IP strings".into(),
                ));
            }
        };

        let ipv6 = match obj.get("ipv6") {
            None | Some(Value::Null) => None,
            Some(Value::Bool(b)) => Some(*b),
            Some(_) => return Err(McpToolError::InvalidParams("'ipv6' must be a boolean".into())),
        };

        let req = validate_set_dns_args(interface, &servers, ipv6)?;
        let norm_guid = parse_guid_flexible(&req.interface).ok();
        let before_iface = self.backend.list_interfaces().ok().and_then(|ifaces| {
            ifaces.into_iter().find(|rec| {
                rec.adapter_name.eq_ignore_ascii_case(&req.interface)
                    || rec.interface_guid.eq_ignore_ascii_case(&req.interface)
                    || norm_guid
                        .as_deref()
                        .is_some_and(|g| rec.interface_guid.eq_ignore_ascii_case(g))
            })
        });

        let res = self.backend.apply_dns(&req, dry_run)?;
        let (before_state, restore_hint) = match before_iface {
            Some(prev) => {
                let prev_servers = if req.ipv6 {
                    prev.current_dns_v6.clone()
                } else {
                    prev.current_dns_v4.clone()
                };
                let restore_servers = if req.ipv6 {
                    prev.reg_v6_nameserver.as_deref().map(|_| prev.current_dns_v6.clone())
                } else if prev.dhcp_enabled && prev.reg_v4_nameserver.is_none() {
                    None
                } else {
                    Some(prev.current_dns_v4.clone())
                };
                let hint = match restore_servers {
                    None => format!(
                        "Invoke {ACTION_SET_DNS_APPLY} with interface='{}', servers=[], ipv6={} to restore DHCP DNS",
                        prev.interface_guid, req.ipv6
                    ),
                    Some(list) => format!(
                        "Invoke {ACTION_SET_DNS_APPLY} with interface='{}', servers={list:?}, ipv6={}",
                        prev.interface_guid, req.ipv6
                    ),
                };
                (
                    json!({
                        "interface_guid": prev.interface_guid,
                        "adapter_name": prev.adapter_name,
                        "family": res.family,
                        "previous_servers": prev_servers,
                        "previous_dns_v4": prev.current_dns_v4,
                        "previous_dns_v6": prev.current_dns_v6,
                        "previous_dhcp_enabled": prev.dhcp_enabled,
                        "previous_dhcp_dns": prev.dhcp_dns,
                        "previous_reg_v4_nameserver": prev.reg_v4_nameserver,
                        "previous_reg_v6_nameserver": prev.reg_v6_nameserver,
                    }),
                    hint,
                )
            }
            None => (
                json!({
                    "interface_guid": res.interface_guid,
                    "adapter_name": res.adapter_alias,
                    "family": res.family,
                    "previous_state_available": false,
                }),
                format!(
                    "Invoke {ACTION_SET_DNS_APPLY} on '{}' with previous DNS servers or servers=[] for DHCP",
                    res.interface_guid
                ),
            ),
        };

        let snapshot = RollbackSnapshot::new(
            ACTION_SET_DNS_APPLY,
            res.interface_guid.clone(),
            before_state,
            restore_hint,
            true,
        );
        let final_snapshot = if dry_run {
            snapshot
        } else {
            self.rollback_store.record(snapshot)?
        };

        let mut val = serde_json::to_value(res).map_err(McpToolError::from)?;
        if let Some(map) = val.as_object_mut() {
            map.insert(
                "rollback_snapshot".to_string(),
                serde_json::to_value(final_snapshot).map_err(McpToolError::from)?,
            );
        }
        Ok(val)
    }
}

pub struct NetProfileToggleAction {
    backend: Arc<dyn NetProfilesBackend>,
    connect: bool,
    rollback_store: Arc<RollbackStore>,
}

impl NetProfileToggleAction {
    pub fn new(backend: Arc<dyn NetProfilesBackend>, connect: bool) -> Self {
        Self {
            backend,
            connect,
            rollback_store: Arc::new(RollbackStore::in_memory()),
        }
    }

    pub fn with_rollback_store(mut self, store: Arc<RollbackStore>) -> Self {
        self.rollback_store = store;
        self
    }
}

impl ActionCommand for NetProfileToggleAction {
    fn command_id(&self) -> &'static str {
        if self.connect {
            ACTION_NET_PROFILES_CONNECT
        } else {
            ACTION_NET_PROFILES_DISCONNECT
        }
    }

    fn description(&self) -> &'static str {
        if self.connect {
            "Connect/enable the adapter associated with a Windows NetworkList profile (honors dry_run)."
        } else {
            "Disconnect/disable the adapter associated with a Windows NetworkList profile (honors dry_run)."
        }
    }

    fn risk_level(&self) -> ActionRiskLevel {
        ActionRiskLevel::PrivilegedMutating
    }

    fn input_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "profile_id": {
                    "type": "string",
                    "description": "NetworkList profile GUID ({...} or 36-char)"
                },
                "profile_name": {
                    "type": "string",
                    "description": "NetworkList profile display name"
                },
                "interface": {
                    "type": "string",
                    "description": "Optional explicit adapter GUID/alias when profile has no active connection"
                }
            }
        })
    }

    fn execute(&self, args: &Value, dry_run: bool) -> Result<Value, McpToolError> {
        let obj = args
            .as_object()
            .ok_or_else(|| McpToolError::InvalidParams("arguments must be a JSON object".into()))?;

        let profile_id = match obj.get("profile_id") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) => Some(s.as_str()),
            Some(_) => return Err(McpToolError::InvalidParams("'profile_id' must be a string".into())),
        };
        let profile_name = match obj.get("profile_name") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) => Some(s.as_str()),
            Some(_) => return Err(McpToolError::InvalidParams("'profile_name' must be a string".into())),
        };
        let interface = match obj.get("interface") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) => Some(s.as_str()),
            Some(_) => return Err(McpToolError::InvalidParams("'interface' must be a string".into())),
        };

        let target = validate_profile_target(profile_id, profile_name, interface)?;
        let before_profile = self.backend.list_profiles().ok().and_then(|profiles| {
            profiles.into_iter().find(|p| {
                if let Some(ref id) = target.profile_id {
                    p.profile_guid.eq_ignore_ascii_case(id)
                } else if let Some(ref name) = target.profile_name {
                    p.profile_name.eq_ignore_ascii_case(name)
                } else {
                    false
                }
            })
        });

        let res = self.backend.set_profile_connection(&target, self.connect, dry_run)?;
        let (before_state, restore_hint) = match before_profile {
            Some(prev) => {
                let hint = if prev.connected {
                    format!(
                        "Invoke {ACTION_NET_PROFILES_CONNECT} with profile_id='{}' to restore connected state",
                        prev.profile_guid
                    )
                } else {
                    format!(
                        "Invoke {ACTION_NET_PROFILES_DISCONNECT} with profile_id='{}' to restore disconnected state",
                        prev.profile_guid
                    )
                };
                (
                    json!({
                        "profile_guid": prev.profile_guid,
                        "profile_name": prev.profile_name,
                        "previous_connected": prev.connected,
                        "category": prev.category,
                        "adapter_guids": prev.adapter_guids,
                    }),
                    hint,
                )
            }
            None => (
                json!({
                    "profile_guid": res.profile_guid,
                    "profile_name": res.profile_name,
                    "adapter_alias": res.adapter_alias,
                    "previous_state_available": false,
                }),
                format!(
                    "Invoke {} with profile_id='{}' to reverse adapter toggle",
                    if self.connect {
                        ACTION_NET_PROFILES_DISCONNECT
                    } else {
                        ACTION_NET_PROFILES_CONNECT
                    },
                    res.profile_guid
                ),
            ),
        };

        let snapshot = RollbackSnapshot::new(
            self.command_id(),
            res.profile_guid.clone(),
            before_state,
            restore_hint,
            true,
        );
        let final_snapshot = if dry_run {
            snapshot
        } else {
            self.rollback_store.record(snapshot)?
        };

        let mut val = serde_json::to_value(res).map_err(McpToolError::from)?;
        if let Some(map) = val.as_object_mut() {
            map.insert(
                "rollback_snapshot".to_string(),
                serde_json::to_value(final_snapshot).map_err(McpToolError::from)?,
            );
        }
        Ok(val)
    }
}

pub fn actions(ctx: &NetContext) -> Vec<Arc<dyn ActionCommand>> {
    actions_with_rollback_store(ctx, Arc::new(RollbackStore::in_memory()))
}

pub fn actions_with_rollback_store(ctx: &NetContext, store: Arc<RollbackStore>) -> Vec<Arc<dyn ActionCommand>> {
    let dns_backend: Arc<dyn DnsBackend> = build_dns_backend(ctx).unwrap_or_else(|e| {
        tracing::warn!(error = %e, "failed to load offline set_dns fixture; falling back to default mock backend");
        Arc::new(MockDnsBackend::default())
    });
    let net_backend: Arc<dyn NetProfilesBackend> = build_net_profiles_backend(ctx).unwrap_or_else(|e| {
        tracing::warn!(error = %e, "failed to load offline net_profiles fixture; falling back to default mock backend");
        Arc::new(MockNetProfilesBackend::default())
    });

    vec![
        Arc::new(SetDnsApplyAction::new(dns_backend).with_rollback_store(Arc::clone(&store))),
        Arc::new(NetProfileToggleAction::new(Arc::clone(&net_backend), true).with_rollback_store(Arc::clone(&store))),
        Arc::new(NetProfileToggleAction::new(net_backend, false).with_rollback_store(store)),
    ]
}

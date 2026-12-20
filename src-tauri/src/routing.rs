use crate::{proxy::LanProxy, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{collections::HashSet, net::IpAddr, path::Path};

pub const VPN_ADAPTER: &str = "CloakLink VPN";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Route {
    Vpn,
    Direct,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessInstance {
    pub pid: u32,
    pub birth: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Match {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exe: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process: Option<ProcessInstance>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip_cidr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wildcard: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub id: String,
    #[serde(default = "enabled")]
    pub enabled: bool,
    pub route: Route,
    pub r#match: Match,
}

fn enabled() -> bool {
    true
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub default: Route,
    pub rules: Vec<Rule>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SavedPolicy {
    pub revision: String,
    pub policy: Policy,
}

impl SavedPolicy {
    pub fn replace(&self, base_revision: &str, policy: Policy) -> Result<Self> {
        policy.validate(true)?;
        if base_revision != self.revision {
            return Err("Saved policy changed; reload before saving.".into());
        }
        Ok(Self {
            revision: next_revision(&self.revision)?,
            policy,
        })
    }
}

pub fn next_revision(revision: &str) -> Result<String> {
    revision
        .parse::<u64>()
        .ok()
        .and_then(|r| r.checked_add(1))
        .map(|r| r.to_string())
        .ok_or_else(|| "Invalid or exhausted policy revision.".into())
}

impl Policy {
    pub fn preset(mode: &str, apps: &[String]) -> Result<Self> {
        let default = match mode {
            "apps" => Route::Direct,
            "system" => Route::Vpn,
            _ => return Err("Unknown routing mode.".into()),
        };
        let policy = Self {
            default,
            rules: if mode == "apps" {
                apps.iter()
                    .enumerate()
                    .map(|(i, exe)| Rule {
                        id: format!("selected-app-{i}"),
                        enabled: true,
                        route: Route::Vpn,
                        r#match: Match {
                            exe: Some(exe.clone()),
                            ..Default::default()
                        },
                    })
                    .collect()
            } else {
                vec![]
            },
        };
        policy.validate(true)?;
        Ok(policy)
    }

    pub fn validate(&self, persistent: bool) -> Result<()> {
        if self.rules.len() > 1000 {
            return Err("At most 1000 policy rules are allowed.".into());
        }
        let mut ids = HashSet::new();
        for rule in &self.rules {
            if rule.id.is_empty() || rule.id.len() > 128 || !ids.insert(&rule.id) {
                return Err("Rules need unique IDs of 1–128 bytes.".into());
            }
            let m = &rule.r#match;
            if m == &Match::default() {
                return Err(format!("Rule {} needs a match condition.", rule.id));
            }
            if let Some(exe) = &m.exe {
                if !Path::new(exe).is_absolute()
                    || !exe.to_ascii_lowercase().ends_with(".exe")
                    || exe.contains('\0')
                {
                    return Err("Applications must be absolute executable paths.".into());
                }
            }
            if let Some(process) = &m.process {
                if persistent {
                    return Err(
                        "PID rules are temporary and cannot be saved, even when disabled.".into(),
                    );
                }
                if matches!(process.pid, 0 | 4)
                    || process.birth.is_empty()
                    || !process.birth.bytes().all(|b| b.is_ascii_digit())
                    || !process.birth.parse::<u64>().is_ok_and(|t| t > 0)
                {
                    return Err(
                        "Process rules need a non-system PID and decimal-string creation time."
                            .into(),
                    );
                }
            }
            if let Some(cidr) = &m.ip_cidr {
                let valid = cidr.split_once('/').is_some_and(|(ip, prefix)| {
                    let Ok(ip) = ip.parse::<IpAddr>() else {
                        return false;
                    };
                    prefix
                        .parse::<u8>()
                        .is_ok_and(|p| p <= if ip.is_ipv4() { 32 } else { 128 })
                        && !prefix.is_empty()
                        && (prefix.len() == 1 || !prefix.starts_with('0'))
                        && prefix.bytes().all(|b| b.is_ascii_digit())
                });
                if !valid {
                    return Err(
                        "Use a literal IP CIDR, such as 203.0.113.7/32 or 2001:db8::/32.".into(),
                    );
                }
            }
            if m.domain.is_some() && m.wildcard.is_some() {
                return Err("Choose an exact domain or a wildcard, not both.".into());
            }
            if let Some(domain) = &m.domain {
                validate_domain(domain)?;
            }
            if let Some(wildcard) = &m.wildcard {
                validate_domain(
                    wildcard
                        .strip_prefix("*.")
                        .ok_or("Wildcard must start with *. and contain no other glob syntax.")?,
                )?;
            }
        }
        // Include disabled rules in the storage bound and leave room for the wire revision.
        if serde_json::to_vec(self).map_err(|e| e.to_string())?.len() + 64 > 1024 * 1024 {
            return Err("Policy exceeds the engine's 1 MiB limit.".into());
        }
        Ok(())
    }

    pub fn engine_update(&self, base_revision: &str) -> Value {
        let rules: Vec<_> = self
            .rules
            .iter()
            .filter(|r| r.enabled)
            .map(|r| json!({"id":r.id,"route":r.route,"match":r.r#match}))
            .collect();
        json!({"baseRevision":base_revision,"default":self.default,"rules":rules})
    }
}

fn validate_domain(domain: &str) -> Result<()> {
    let host = idna::domain_to_ascii(domain.strip_suffix('.').unwrap_or(domain))
        .map_err(|_| "Invalid domain name.")?;
    if host.is_empty()
        || host.len() > 253
        || host.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err("Use a hostname, not a URL, IP pattern or arbitrary glob.".into());
    }
    Ok(())
}

pub fn configuration(
    server_ip: &str,
    physical: &str,
    local_dns: &str,
    local_routes: &[String],
) -> Value {
    let mut excluded = vec![
        "10.0.0.0/8".into(),
        "172.16.0.0/12".into(),
        "192.168.0.0/16".into(),
        "169.254.0.0/16".into(),
        "127.0.0.0/8".into(),
        "224.0.0.0/4".into(),
        "255.255.255.255/32".into(),
        "::1/128".into(),
        "fc00::/7".into(),
        "fe80::/10".into(),
        "ff00::/8".into(),
        format!("{server_ip}/32"),
    ];
    excluded.extend_from_slice(local_routes);
    excluded.sort();
    excluded.dedup();
    let mut rules = vec![];
    let dns_rules = vec![json!({"domain_suffix":["local","lan","home.arpa"],"server":"local"})];
    let inbounds = vec![
        json!({"type":"tun","tag":"capture","interface_name":"CloakLink Route",
        "address":["172.31.255.1/30","fd7a:ca0a:11::1/126"],"mtu":1400,
        "auto_route":true,"strict_route":true,"stack":"mixed","route_exclude_address":excluded}),
    ];
    rules.extend([
        json!({"port":53,"action":"hijack-dns"}),
        json!({"ip_cidr":excluded,"action":"route","outbound":"direct"}),
    ]);
    rules.extend([
        json!({"action":"sniff","timeout":"300ms"}),
        json!({"rule_set":["cloaklink-live"],"ip_version":6,"action":"reject"}),
        json!({"rule_set":["cloaklink-live"],"action":"route","outbound":"vpn"}),
    ]);
    json!({
        "log":{"level":"info","timestamp":true},
        "dns":{
            "servers":[
                {"type":"udp","tag":"remote","server":"1.1.1.1","detour":"vpn"},
                {"type":"udp","tag":"local","server":local_dns,"detour":"direct"}
            ],
            "rules":dns_rules,
            "final":"remote","strategy":"ipv4_only"
        },
        "inbounds":inbounds,
        "outbounds":[
            {"type":"direct","tag":"direct","bind_interface":physical},
            {"type":"direct","tag":"vpn","bind_interface":VPN_ADAPTER}
        ],
        "route":{"rule_set":[{"type":"cloaklink","tag":"cloaklink-live"}],
            "rules":rules,"final":"direct",
            "default_domain_resolver":"remote"}
    })
}

// A separate, capture-free router lets LAN listeners change without touching PC routing or OpenVPN.
pub fn proxy_configuration(proxy: &LanProxy) -> Value {
    let inbounds: Vec<Value> = [
        ("socks", "lan-socks", proxy.settings.socks_port),
        ("http", "lan-http", proxy.settings.http_port),
    ].into_iter().map(|(kind, tag, port)| {
        json!({"type":kind,"tag":tag,"listen":proxy.interface.address,
            "listen_port":port,"users":[{"username":proxy.settings.username,"password":proxy.settings.password}]})
    }).collect();
    json!({
        "log":{"level":"info","timestamp":true},
        "dns":{"servers":[{"type":"udp","tag":"remote","server":"1.1.1.1","detour":"vpn"}],
            "final":"remote","strategy":"ipv4_only","reverse_mapping":true},
        "inbounds":inbounds,
        "outbounds":[{"type":"direct","tag":"vpn","bind_interface":VPN_ADAPTER}],
        "route":{"default_domain_resolver":"remote","rules":[
            {"ip_version":6,"action":"reject"},
            {"network":"udp","action":"reject"},
            {"source_ip_cidr":[proxy.interface.subnet],"action":"route","outbound":"vpn"},
            {"action":"reject"}
        ]}
    })
}

// Proxy mode is a LAN proxy server only: no TUN inbound or capture routes are included.
pub fn proxy_mode_configuration(proxy: &LanProxy, physical: &str, local_dns: &str) -> Value {
    let inbounds: Vec<Value> = [
        ("socks", "lan-socks", proxy.settings.socks_port),
        ("http", "lan-http", proxy.settings.http_port),
    ]
    .into_iter()
    .map(|(kind, tag, port)| {
        json!({"type":kind,"tag":tag,"listen":proxy.interface.address,
            "listen_port":port,"users":[{"username":proxy.settings.username,"password":proxy.settings.password}]})
    })
    .collect();
    json!({
        "log":{"level":"info","timestamp":true},
        "dns":{
            "servers":[
                {"type":"udp","tag":"remote","server":"1.1.1.1","detour":"vpn"},
                {"type":"udp","tag":"local","server":local_dns,"detour":"direct"}
            ],
            "rules":[{"domain_suffix":["local","lan","home.arpa"],"server":"local"}],
            "final":"remote","strategy":"ipv4_only","reverse_mapping":true
        },
        "inbounds":inbounds,
        "outbounds":[
            {"type":"direct","tag":"direct","bind_interface":physical,"domain_resolver":"local"},
            {"type":"direct","tag":"vpn","bind_interface":VPN_ADAPTER,"domain_resolver":"remote"}
        ],
        "route":{
            "rule_set":[{"type":"cloaklink","tag":"cloaklink-live"}],
            "rules":[
                {"ip_version":6,"action":"reject"},
                {"network":"udp","action":"reject"},
                {"source_ip_cidr":[proxy.interface.subnet],"invert":true,"action":"reject"},
                {"action":"sniff","timeout":"300ms"},
                {"rule_set":["cloaklink-live"],"ip_version":6,"action":"reject"},
                {"rule_set":["cloaklink-live"],"action":"route","outbound":"vpn"}
            ],
            "final":"direct"
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn selected_apps_use_exact_paths_and_everything_else_goes_direct() {
        let apps = vec![
            r"C:\Apps\Firefox\firefox.exe".into(),
            r"D:\Tools\curl.exe".into(),
        ];
        let policy = Policy::preset("apps", &apps).unwrap();
        assert_eq!(policy.default, Route::Direct);
        assert_eq!(
            policy
                .rules
                .iter()
                .map(|r| r.r#match.exe.clone().unwrap())
                .collect::<Vec<_>>(),
            apps
        );
        let config = configuration(
            "203.0.113.9",
            "Ethernet",
            "192.168.1.1",
            &["198.51.100.0/24".into()],
        );
        assert_eq!(config["route"]["final"], "direct");
        // sing-box 1.12 applies default_interface after outbound bindings, overriding the VPN NIC.
        assert!(config["route"].get("default_interface").is_none());
        let rules = config["route"]["rules"].as_array().unwrap();
        assert_eq!(rules[0]["action"], "hijack-dns");
        assert_eq!(rules[1]["outbound"], "direct");
        assert_eq!(rules[2]["action"], "sniff");
        assert_eq!(
            rules[3],
            json!({"rule_set":["cloaklink-live"],"ip_version":6,"action":"reject"})
        );
        assert_eq!(rules[4]["rule_set"], json!(["cloaklink-live"]));
        assert_eq!(rules[4]["outbound"], "vpn");
        let excluded = config["inbounds"][0]["route_exclude_address"]
            .as_array()
            .unwrap();
        for cidr in [
            "203.0.113.9/32",
            "198.51.100.0/24",
            "192.168.0.0/16",
            "fe80::/10",
        ] {
            assert!(excluded.contains(&json!(cidr)));
        }
    }
    #[test]
    fn entire_pc_tunnels_public_ipv4_and_blocks_public_ipv6() {
        let policy = Policy::preset("system", &[]).unwrap();
        assert_eq!(policy.default, Route::Vpn);
        assert!(policy.rules.is_empty());
        let config = configuration("203.0.113.9", "Ethernet", "192.168.1.1", &[]);
        assert_eq!(config["route"]["final"], "direct");
        assert_eq!(
            config["route"]["rules"][3],
            json!({"rule_set":["cloaklink-live"],"ip_version":6,"action":"reject"})
        );
        assert_eq!(config["outbounds"][1]["bind_interface"], VPN_ADAPTER);
    }

    #[test]
    fn proxy_only_mode_authenticates_lan_clients_without_tunneling_unselected_apps() {
        use crate::proxy::{LanInterface, ProxySettings};
        let proxy = LanProxy {
            settings: ProxySettings {
                enabled: true,
                address: "192.168.1.100".into(),
                username: "lan-user".into(),
                password: "test-secret".into(),
                ..Default::default()
            },
            interface: LanInterface {
                name: "Ethernet".into(),
                address: "192.168.1.100".into(),
                subnet: "192.168.1.0/24".into(),
                is_default: true,
            },
        };
        let policy = Policy::preset("apps", &[]).unwrap();
        assert_eq!(policy.default, Route::Direct);
        assert!(policy.rules.is_empty());
        let config = configuration("203.0.113.9", "Ethernet", "192.168.1.1", &[]);
        assert_eq!(config["route"]["final"], "direct");
        assert_eq!(config["inbounds"].as_array().unwrap().len(), 1);
        assert!(config["route"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .all(|rule| rule.get("process_path").is_none()));
        let config = proxy_configuration(&proxy);
        let inbounds = config["inbounds"].as_array().unwrap();
        assert_eq!(inbounds.len(), 2);
        for inbound in inbounds {
            assert_eq!(inbound["listen"], "192.168.1.100");
            assert_eq!(
                inbound["users"],
                json!([{"username":"lan-user","password":"test-secret"}])
            );
        }
        let rules = config["route"]["rules"].as_array().unwrap();
        assert_eq!(rules[0]["ip_version"], 6);
        assert_eq!(rules[0]["action"], "reject");
        assert_eq!(rules[1]["network"], "udp");
        assert_eq!(rules[1]["action"], "reject");
        assert_eq!(rules[2]["source_ip_cidr"], json!(["192.168.1.0/24"]));
        assert_eq!(rules[2]["outbound"], "vpn");
        assert_eq!(rules[3], json!({"action":"reject"}));
        assert_eq!(
            config["outbounds"],
            json!([{"type":"direct","tag":"vpn","bind_interface":VPN_ADAPTER}])
        );
        // No empty process matcher may accidentally route all of this PC through the VPN.
        assert!(rules.iter().all(|rule| rule.get("process_path").is_none()));
    }

    #[test]
    fn proxy_mode_configuration_is_capture_free_authenticated_and_policy_aware() {
        use crate::proxy::{LanInterface, ProxySettings};
        let proxy = LanProxy {
            settings: ProxySettings {
                enabled: false,
                address: "192.168.1.100".into(),
                socks_port: 1081,
                http_port: 8081,
                username: "lan-user".into(),
                password: "test-secret".into(),
            },
            interface: LanInterface {
                name: "Ethernet".into(),
                address: "192.168.1.100".into(),
                subnet: "192.168.1.0/24".into(),
                is_default: true,
            },
        };
        let config = proxy_mode_configuration(&proxy, "Ethernet", "192.168.1.1");
        assert!(config["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .all(|inbound| inbound["type"] != "tun"));
        let inbounds = config["inbounds"].as_array().unwrap();
        assert_eq!(inbounds.len(), 2);
        assert_eq!(inbounds[0]["type"], "socks");
        assert_eq!(inbounds[1]["type"], "http");
        for inbound in inbounds {
            assert_eq!(inbound["listen"], "192.168.1.100");
            assert_eq!(
                inbound["users"],
                json!([{"username":"lan-user","password":"test-secret"}])
            );
        }
        assert_eq!(inbounds[0]["listen_port"], 1081);
        assert_eq!(inbounds[1]["listen_port"], 8081);
        assert_eq!(
            config["route"]["rule_set"],
            json!([{"type":"cloaklink","tag":"cloaklink-live"}])
        );
        let rules = config["route"]["rules"].as_array().unwrap();
        assert_eq!(rules[0], json!({"ip_version":6,"action":"reject"}));
        assert_eq!(rules[1], json!({"network":"udp","action":"reject"}));
        assert_eq!(
            rules[2],
            json!({"source_ip_cidr":["192.168.1.0/24"],"invert":true,"action":"reject"})
        );
        assert_eq!(rules[3], json!({"action":"sniff","timeout":"300ms"}));
        assert_eq!(
            rules[4],
            json!({"rule_set":["cloaklink-live"],"ip_version":6,"action":"reject"})
        );
        assert_eq!(
            rules[5],
            json!({"rule_set":["cloaklink-live"],"action":"route","outbound":"vpn"})
        );
        assert_eq!(config["route"]["final"], "direct");
        assert_eq!(
            config["outbounds"],
            json!([
                {"type":"direct","tag":"direct","bind_interface":"Ethernet","domain_resolver":"local"},
                {"type":"direct","tag":"vpn","bind_interface":VPN_ADAPTER,"domain_resolver":"remote"}
            ])
        );
        assert_eq!(
            config["dns"]["servers"],
            json!([
                {"type":"udp","tag":"remote","server":"1.1.1.1","detour":"vpn"},
                {"type":"udp","tag":"local","server":"192.168.1.1","detour":"direct"}
            ])
        );
        assert_eq!(config["dns"]["strategy"], "ipv4_only");
        assert_eq!(config["dns"]["reverse_mapping"], true);
        assert!(config.get("experimental").is_none());
    }
}

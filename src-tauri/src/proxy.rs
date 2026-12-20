use crate::{
    profile::{command, output},
    Result,
};
use serde::{Deserialize, Serialize};
use std::{net::Ipv4Addr, path::Path};

#[derive(Clone, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct ProxySettings {
    pub enabled: bool,
    pub address: String,
    pub socks_port: u16,
    pub http_port: u16,
    pub username: String,
    pub password: String,
}

impl Default for ProxySettings {
    fn default() -> Self {
        Self {
            enabled: false,
            address: String::new(),
            socks_port: 1080,
            http_port: 8080,
            username: String::new(),
            password: String::new(),
        }
    }
}

impl ProxySettings {
    pub fn validate(&self) -> Result<()> {
        if !self.enabled {
            return Ok(());
        }
        self.validate_fields()
    }

    pub fn validate_required(&self) -> Result<()> {
        self.validate_fields()
    }

    fn validate_fields(&self) -> Result<()> {
        if !self.address.is_empty()
            && !self
                .address
                .parse::<Ipv4Addr>()
                .is_ok_and(|ip| ip.is_private())
        {
            return Err("Choose a private IPv4 address on your physical LAN adapter.".into());
        }
        if self.socks_port == 0 || self.http_port == 0 || self.socks_port == self.http_port {
            return Err("SOCKS5 and HTTP need different ports between 1 and 65535.".into());
        }
        for (name, value) in [("username", &self.username), ("password", &self.password)] {
            if value.trim().is_empty() || value.len() > 255 || value.chars().any(char::is_control) {
                return Err(format!(
                    "Proxy {name} must contain 1–255 UTF-8 bytes, without control characters."
                ));
            }
        }
        if self.username.contains(':') {
            return Err("Proxy usernames cannot contain a colon (HTTP authentication).".into());
        }
        Ok(())
    }

    pub fn resolve(&self) -> Result<Option<LanProxy>> {
        self.validate()?;
        if !self.enabled {
            return Ok(None);
        }
        Ok(Some(LanProxy {
            settings: self.clone(),
            interface: self.resolve_interface()?,
        }))
    }

    pub fn resolve_required(&self) -> Result<LanProxy> {
        self.validate_required()?;
        Ok(LanProxy {
            settings: self.clone(),
            interface: self.resolve_interface()?,
        })
    }

    fn resolve_interface(&self) -> Result<LanInterface> {
        interfaces()?
            .into_iter()
            .find(|nic| {
                if self.address.is_empty() {
                    nic.is_default
                } else {
                    nic.address == self.address
                }
            })
            .ok_or_else(|| {
                "No private LAN address is available on the selected adapter/default route. Refresh the adapters or select another one."
                    .into()
            })
    }
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LanInterface {
    pub name: String,
    pub address: String,
    pub subnet: String,
    pub is_default: bool,
}

pub struct LanProxy {
    pub settings: ProxySettings,
    pub interface: LanInterface,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Endpoints {
    pub address: String,
    pub socks_port: u16,
    pub http_port: u16,
}

impl LanProxy {
    pub fn endpoints(&self) -> Endpoints {
        Endpoints {
            address: self.interface.address.clone(),
            socks_port: self.settings.socks_port,
            http_port: self.settings.http_port,
        }
    }
}

// Derive the allowed subnet from Windows, never from a caller-supplied CIDR.
pub fn interfaces() -> Result<Vec<LanInterface>> {
    let script = "$ErrorActionPreference='Stop'; $nics=@(Get-NetAdapter -Physical | Where-Object {$_.Status -eq 'Up'}); $route=Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' | Where-Object {$_.ifIndex -in $nics.ifIndex} | Sort-Object @{Expression={$_.RouteMetric + $_.ifMetric}} | Select-Object -First 1; $items=@($nics | ForEach-Object { $nic=$_; Get-NetIPAddress -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object {$_.AddressState -eq 'Preferred'} | ForEach-Object { @{name=$nic.Name;address=$_.IPAddress;prefix=$_.PrefixLength;is_default=($nic.ifIndex -eq $route.ifIndex)} } }); ConvertTo-Json -InputObject $items -Compress";
    let bytes = output(
        command("powershell.exe").args(["-NoProfile", "-NonInteractive", "-Command", script]),
        &[],
        20,
    )?;
    #[derive(Deserialize)]
    struct Address {
        name: String,
        address: Ipv4Addr,
        prefix: u32,
        is_default: bool,
    }
    let addresses: Vec<Address> = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
    Ok(addresses
        .into_iter()
        .filter_map(|nic| {
            let minimum = match nic.address.octets() {
                [10, ..] => 8,
                [172, 16..=31, ..] => 12,
                [192, 168, ..] => 16,
                _ => return None,
            };
            if !(minimum..=30).contains(&nic.prefix) {
                return None;
            }
            let network = Ipv4Addr::from(u32::from(nic.address) & (u32::MAX << (32 - nic.prefix)));
            Some(LanInterface {
                name: nic.name,
                address: nic.address.to_string(),
                subnet: format!("{network}/{}", nic.prefix),
                is_default: nic.is_default,
            })
        })
        .collect())
}

// Only this session's executable, interface, address, TCP ports and LAN subnet are allowed.
// Rules left by a crash are replaced on the next proxy start; no router/UPnP changes.
pub struct Firewall {
    name: String,
}

impl Firewall {
    pub fn allow(proxy: &LanProxy, executable: &Path) -> Result<Self> {
        let rule = Self {
            name: format!("CloakLink-LAN-{}", uuid::Uuid::new_v4()),
        };
        let quote = |s: &str| format!("'{}'", s.replace('\'', "''"));
        let script = format!(
            "$ErrorActionPreference='Stop'; Get-NetFirewallRule -Group 'CloakLink LAN proxies' -ErrorAction SilentlyContinue | Remove-NetFirewallRule; New-NetFirewallRule -Name {} -DisplayName 'CloakLink authenticated LAN proxies' -Group 'CloakLink LAN proxies' -Direction Inbound -Action Allow -Protocol TCP -LocalAddress {} -LocalPort {},{} -RemoteAddress {} -InterfaceAlias {} -Program {} -Profile Any -EdgeTraversalPolicy Block | Out-Null",
            quote(&rule.name), quote(&proxy.interface.address), proxy.settings.socks_port,
            proxy.settings.http_port, quote(&proxy.interface.subnet), quote(&proxy.interface.name),
            quote(&executable.to_string_lossy()),
        );
        output(
            command("powershell.exe").args(["-NoProfile", "-NonInteractive", "-Command", &script]),
            &[],
            30,
        )
        .map_err(|e| format!("Could not allow LAN proxies through Windows Firewall: {e}"))?;
        Ok(rule)
    }
}

impl Drop for Firewall {
    fn drop(&mut self) {
        let script = format!(
            "Remove-NetFirewallRule -Name '{}' -ErrorAction SilentlyContinue",
            self.name
        );
        let _ = output(
            command("powershell.exe").args(["-NoProfile", "-NonInteractive", "-Command", &script]),
            &[],
            15,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enabled_proxies_require_private_addresses_distinct_ports_and_valid_credentials() {
        let valid = ProxySettings {
            enabled: true,
            address: "192.168.1.100".into(),
            username: "lan-user".into(),
            password: "test-secret".into(),
            ..Default::default()
        };
        assert!(valid.validate().is_ok());
        // Empty means resolve the physical default route, never a wildcard listener.
        assert!(ProxySettings {
            address: String::new(),
            ..valid.clone()
        }
        .validate()
        .is_ok());
        for address in ["0.0.0.0", "127.0.0.1", "8.8.8.8", "::", "::1"] {
            assert!(ProxySettings {
                address: address.into(),
                ..valid.clone()
            }
            .validate()
            .is_err());
        }
        for password in [String::new(), "x".repeat(256), "bad\npassword".into()] {
            assert!(ProxySettings {
                password,
                ..valid.clone()
            }
            .validate()
            .is_err());
        }
        assert!(ProxySettings {
            password: format!("{}x", "é".repeat(127)),
            ..valid.clone()
        }
        .validate()
        .is_ok());
        assert!(ProxySettings {
            password: "é".repeat(128),
            ..valid.clone()
        }
        .validate()
        .is_err());
        assert!(ProxySettings {
            username: "bad:user".into(),
            ..valid.clone()
        }
        .validate()
        .is_err());
        assert!(ProxySettings {
            http_port: valid.socks_port,
            ..valid
        }
        .validate()
        .is_err());
        assert!(ProxySettings::default().validate().is_ok());
    }

    #[test]
    fn proxy_mode_requires_fields_even_when_vpn_toggle_is_off() {
        let disabled_but_valid = ProxySettings {
            enabled: false,
            address: "192.168.1.100".into(),
            username: "lan-user".into(),
            password: "test-secret".into(),
            ..Default::default()
        };
        assert!(disabled_but_valid.validate().is_ok());
        assert!(disabled_but_valid.validate_required().is_ok());
        assert!(!disabled_but_valid.enabled);
        for invalid in [
            ProxySettings {
                username: String::new(),
                ..disabled_but_valid.clone()
            },
            ProxySettings {
                password: " ".into(),
                ..disabled_but_valid.clone()
            },
            ProxySettings {
                http_port: disabled_but_valid.socks_port,
                ..disabled_but_valid.clone()
            },
            ProxySettings {
                address: "8.8.8.8".into(),
                ..disabled_but_valid.clone()
            },
        ] {
            assert!(invalid.validate().is_ok());
            assert!(invalid.validate_required().is_err());
        }
    }
}

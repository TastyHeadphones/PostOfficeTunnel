use anyhow::{anyhow, Result};
use ipnet::IpNet;
use serde::Deserialize;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Deserialize)]
pub struct ServerConfig {
    pub listen_addr: String,
    pub cert_path: String,
    pub key_path: String,
    pub auth_token: Option<String>,
    pub auth_user: Option<String>,
    pub auth_pass: Option<String>,
    pub allow_cidrs: Vec<IpNet>,
    pub deny_cidrs: Vec<IpNet>,
    pub allow_ports: Vec<PortRange>,
    pub deny_ports: Vec<PortRange>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ClientConfig {
    pub server_addr: String,
    pub ca_cert: Option<String>,
    pub auth_token: Option<String>,
    pub auth_user: Option<String>,
    pub auth_pass: Option<String>,
    pub socks_bind: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PortRange {
    pub start: u16,
    pub end: u16,
}

impl PortRange {
    pub fn contains(&self, port: u16) -> bool {
        port >= self.start && port <= self.end
    }
}

pub fn load_server_config(path: &Path) -> Result<ServerConfig> {
    let content = fs::read_to_string(path)?;
    let config: ServerConfig = toml::from_str(&content)?;
    Ok(config)
}

pub fn load_client_config(path: &Path) -> Result<ClientConfig> {
    let content = fs::read_to_string(path)?;
    let config: ClientConfig = toml::from_str(&content)?;
    Ok(config)
}

pub fn parse_port_range(value: &str) -> Result<PortRange> {
    if let Some((start, end)) = value.split_once('-') {
        let start: u16 = start.parse()?;
        let end: u16 = end.parse()?;
        if start > end {
            return Err(anyhow!("invalid port range"));
        }
        Ok(PortRange { start, end })
    } else {
        let port: u16 = value.parse()?;
        Ok(PortRange {
            start: port,
            end: port,
        })
    }
}

pub fn port_allowed(port: u16, allow: &[PortRange], deny: &[PortRange]) -> bool {
    if deny.iter().any(|range| range.contains(port)) {
        return false;
    }
    if allow.is_empty() {
        return true;
    }
    allow.iter().any(|range| range.contains(port))
}

pub fn cidr_allowed(addr: std::net::IpAddr, allow: &[IpNet], deny: &[IpNet]) -> bool {
    if deny.iter().any(|net| net.contains(&addr)) {
        return false;
    }
    if allow.is_empty() {
        return true;
    }
    allow.iter().any(|net| net.contains(&addr))
}

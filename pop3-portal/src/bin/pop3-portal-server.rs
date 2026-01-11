use anyhow::{anyhow, Result};
use clap::{ArgAction, Parser};
use ipnet::IpNet;
use pop3_portal::config::{load_server_config, parse_port_range, PortRange};
use pop3_portal::logging::init_logging;
use pop3_portal::server::{run, ServerOptions};
use pop3_portal::tls::generate_self_signed;
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(author, version, about = "POP3-like tunnel server")]
struct Args {
    #[arg(long, default_value = "0.0.0.0:1100")]
    listen: String,
    #[arg(long)]
    cert: Option<PathBuf>,
    #[arg(long)]
    key: Option<PathBuf>,
    #[arg(long)]
    auth_token: Option<String>,
    #[arg(long)]
    auth_user: Option<String>,
    #[arg(long)]
    auth_pass: Option<String>,
    #[arg(long, action = ArgAction::Append)]
    allow_cidr: Vec<IpNet>,
    #[arg(long, action = ArgAction::Append)]
    deny_cidr: Vec<IpNet>,
    #[arg(long, action = ArgAction::Append)]
    allow_port: Vec<String>,
    #[arg(long, action = ArgAction::Append)]
    deny_port: Vec<String>,
    #[arg(long)]
    config: Option<PathBuf>,
    #[arg(long)]
    json_logs: bool,
    #[arg(long, value_names = ["CERT", "KEY"])]
    generate_self_signed: Option<Vec<PathBuf>>,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    init_logging(args.json_logs);

    if let Some(paths) = args.generate_self_signed {
        if paths.len() != 2 {
            return Err(anyhow!("provide cert and key paths"));
        }
        generate_self_signed(&paths[0], &paths[1])?;
        println!(
            "generated cert at {} and key at {}",
            paths[0].display(),
            paths[1].display()
        );
        return Ok(());
    }

    let mut options = if let Some(config_path) = args.config {
        let config = load_server_config(&config_path)?;
        ServerOptions {
            listen_addr: config.listen_addr,
            cert_path: config.cert_path,
            key_path: config.key_path,
            auth_token: config.auth_token,
            auth_user: config.auth_user,
            auth_pass: config.auth_pass,
            allow_cidrs: config.allow_cidrs,
            deny_cidrs: config.deny_cidrs,
            allow_ports: config.allow_ports,
            deny_ports: config.deny_ports,
        }
    } else {
        ServerOptions {
            listen_addr: args.listen,
            cert_path: args
                .cert
                .clone()
                .ok_or_else(|| anyhow!("missing --cert"))?
                .to_string_lossy()
                .to_string(),
            key_path: args
                .key
                .clone()
                .ok_or_else(|| anyhow!("missing --key"))?
                .to_string_lossy()
                .to_string(),
            auth_token: args.auth_token,
            auth_user: args.auth_user,
            auth_pass: args.auth_pass,
            allow_cidrs: args.allow_cidr,
            deny_cidrs: args.deny_cidr,
            allow_ports: vec![],
            deny_ports: vec![],
        }
    };

    if !args.allow_cidr.is_empty() {
        options.allow_cidrs = args.allow_cidr;
    }
    if !args.deny_cidr.is_empty() {
        options.deny_cidrs = args.deny_cidr;
    }
    if !args.allow_port.is_empty() {
        options.allow_ports = parse_port_ranges(&args.allow_port)?;
    }
    if !args.deny_port.is_empty() {
        options.deny_ports = parse_port_ranges(&args.deny_port)?;
    }
    if let Some(cert) = args.cert {
        options.cert_path = cert.to_string_lossy().to_string();
    }
    if let Some(key) = args.key {
        options.key_path = key.to_string_lossy().to_string();
    }
    if args.auth_token.is_some() {
        options.auth_token = args.auth_token;
        options.auth_user = None;
        options.auth_pass = None;
    }
    if args.auth_user.is_some() || args.auth_pass.is_some() {
        options.auth_user = args.auth_user;
        options.auth_pass = args.auth_pass;
        options.auth_token = None;
    }

    if options.auth_token.is_none() && (options.auth_user.is_none() || options.auth_pass.is_none())
    {
        return Err(anyhow!(
            "authentication required: set --auth-token or --auth-user/--auth-pass"
        ));
    }

    run(options).await
}

fn parse_port_ranges(values: &[String]) -> Result<Vec<PortRange>> {
    values.iter().map(|value| parse_port_range(value)).collect()
}

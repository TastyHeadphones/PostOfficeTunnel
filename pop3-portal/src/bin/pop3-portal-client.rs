use anyhow::{anyhow, Result};
use clap::Parser;
use pop3_portal::client::{run, ClientOptions};
use pop3_portal::config::load_client_config;
use pop3_portal::logging::init_logging;
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(author, version, about = "POP3-like tunnel client")]
struct Args {
    #[arg(long, default_value = "127.0.0.1:1100")]
    server: String,
    #[arg(long)]
    ca_cert: Option<PathBuf>,
    #[arg(long)]
    auth_token: Option<String>,
    #[arg(long)]
    auth_user: Option<String>,
    #[arg(long)]
    auth_pass: Option<String>,
    #[arg(long, default_value = "127.0.0.1:1080")]
    socks_bind: String,
    #[arg(long)]
    config: Option<PathBuf>,
    #[arg(long)]
    json_logs: bool,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    init_logging(args.json_logs);

    let mut options = if let Some(config_path) = args.config {
        let config = load_client_config(&config_path)?;
        ClientOptions {
            server_addr: config.server_addr,
            ca_cert: config.ca_cert,
            auth_token: config.auth_token,
            auth_user: config.auth_user,
            auth_pass: config.auth_pass,
            socks_bind: config.socks_bind,
        }
    } else {
        ClientOptions {
            server_addr: args.server,
            ca_cert: args
                .ca_cert
                .clone()
                .map(|p| p.to_string_lossy().to_string()),
            auth_token: args.auth_token,
            auth_user: args.auth_user,
            auth_pass: args.auth_pass,
            socks_bind: args.socks_bind,
        }
    };

    if let Some(ca) = args.ca_cert {
        options.ca_cert = Some(ca.to_string_lossy().to_string());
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

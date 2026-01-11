use crate::config::{cidr_allowed, port_allowed, PortRange};
use crate::protocol::{format_response, parse_command, parse_response, Command, Response};
use crate::tls;
use crate::utils::{read_line, write_line};
use anyhow::{anyhow, Context, Result};
use ipnet::IpNet;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader, BufWriter};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Mutex};
use tokio::time::{timeout, Duration};
use tokio_rustls::TlsAcceptor;
use tracing::{debug, info, warn};

#[derive(Clone, Debug)]
pub struct ServerOptions {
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

struct RemoteHandle {
    sender: mpsc::Sender<Vec<u8>>,
}

pub async fn run(options: ServerOptions) -> Result<()> {
    let tls_config =
        tls::load_server_config(Path::new(&options.cert_path), Path::new(&options.key_path))?;
    let acceptor = TlsAcceptor::from(tls_config);
    let listener = TcpListener::bind(&options.listen_addr)
        .await
        .with_context(|| format!("bind server {}", options.listen_addr))?;
    info!("server listening on {}", listener.local_addr()?);

    let session_counter = Arc::new(AtomicU64::new(1));
    loop {
        let (stream, peer) = listener.accept().await?;
        let options = options.clone();
        let acceptor = acceptor.clone();
        let session_id = session_counter.fetch_add(1, Ordering::SeqCst);
        tokio::spawn(async move {
            if let Err(err) = handle_client(session_id, stream, peer, acceptor, options).await {
                warn!(error = %err, session_id, peer = %peer, "client session failed");
            }
        });
    }
}

async fn handle_client(
    session_id: u64,
    stream: TcpStream,
    peer: SocketAddr,
    acceptor: TlsAcceptor,
    options: ServerOptions,
) -> Result<()> {
    let tls_stream = acceptor.accept(stream).await?;
    let (read_half, write_half) = tokio::io::split(tls_stream);
    let mut reader = BufReader::new(read_half);
    let mut writer = BufWriter::new(write_half);
    write_line(
        &mut writer,
        &format_response(&Response::Ok("pop3-portal ready".to_string())),
    )
    .await?;

    authenticate(&options, &mut reader, &mut writer).await?;
    info!(session_id, peer = %peer, "authenticated");

    let (tx, mut rx) = mpsc::channel::<String>(128);
    let writer_task = tokio::spawn(async move {
        let mut writer = writer;
        while let Some(line) = rx.recv().await {
            if let Err(err) = write_line(&mut writer, &line).await {
                warn!(error = %err, "writer failed");
                break;
            }
        }
    });

    let connections: Arc<Mutex<HashMap<u64, RemoteHandle>>> = Arc::new(Mutex::new(HashMap::new()));
    let mut reader = reader;

    loop {
        let line = match read_line(&mut reader).await {
            Ok(line) => line,
            Err(err) => {
                warn!(error = %err, session_id, "control connection closed");
                break;
            }
        };
        if line.starts_with("+OK") || line.starts_with("-ERR") {
            match parse_response(&line) {
                Ok(response) => debug!(session_id, response = ?response, "unexpected response"),
                Err(err) => warn!(error = %err, "invalid response"),
            }
            continue;
        }
        match parse_command(&line) {
            Ok(Command::Open { id, host, port }) => {
                let allow = evaluate_destination(&options, &host, port).await;
                match allow {
                    Ok(address) => {
                        let tx_clone = tx.clone();
                        let connections = connections.clone();
                        tokio::spawn(async move {
                            if let Err(err) = open_remote(id, address, tx_clone, connections).await
                            {
                                warn!(error = %err, connection_id = id, "open failed");
                            }
                        });
                    }
                    Err(reason) => {
                        tx.send(format_response(&Response::Err(format!(
                            "OPEN {} {}",
                            id, reason
                        ))))
                        .await?;
                    }
                }
            }
            Ok(Command::Data { id, payload }) => {
                if let Some(handle) = connections.lock().await.get(&id) {
                    if let Err(err) = handle.sender.send(payload).await {
                        warn!(error = %err, connection_id = id, "failed to forward data to remote");
                    }
                }
            }
            Ok(Command::Close { id }) => {
                connections.lock().await.remove(&id);
            }
            Ok(Command::Quit) => {
                tx.send(format_response(&Response::Ok("bye".to_string())))
                    .await?;
                break;
            }
            Ok(Command::Noop) => {
                tx.send(format_response(&Response::Ok("".to_string())))
                    .await?;
            }
            Ok(other) => {
                warn!(session_id, command = ?other, "unexpected command");
            }
            Err(err) => {
                tx.send(format_response(&Response::Err(format!(
                    "protocol error: {}",
                    err
                ))))
                .await?;
            }
        }
    }

    connections.lock().await.clear();
    let _ = writer_task.await;
    Ok(())
}

async fn authenticate<R, W>(
    options: &ServerOptions,
    reader: &mut BufReader<R>,
    writer: &mut BufWriter<W>,
) -> Result<()>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    let line = read_line(reader).await?;
    let command = parse_command(&line)?;
    match command {
        Command::Auth(token) => {
            let expected = options
                .auth_token
                .as_ref()
                .ok_or_else(|| anyhow!("auth token not configured"))?;
            if token == *expected {
                write_line(writer, &format_response(&Response::Ok("AUTH".to_string()))).await?;
                Ok(())
            } else {
                write_line(
                    writer,
                    &format_response(&Response::Err("AUTH failed".to_string())),
                )
                .await?;
                Err(anyhow!("invalid token"))
            }
        }
        Command::User(user) => {
            let expected_user = options
                .auth_user
                .as_ref()
                .ok_or_else(|| anyhow!("auth user not configured"))?;
            if &user != expected_user {
                write_line(
                    writer,
                    &format_response(&Response::Err("USER failed".to_string())),
                )
                .await?;
                return Err(anyhow!("invalid user"));
            }
            write_line(writer, &format_response(&Response::Ok("USER".to_string()))).await?;
            let line = read_line(reader).await?;
            let command = parse_command(&line)?;
            match command {
                Command::Pass(pass) => {
                    let expected_pass = options
                        .auth_pass
                        .as_ref()
                        .ok_or_else(|| anyhow!("auth pass not configured"))?;
                    if &pass == expected_pass {
                        write_line(writer, &format_response(&Response::Ok("AUTH".to_string())))
                            .await?;
                        Ok(())
                    } else {
                        write_line(
                            writer,
                            &format_response(&Response::Err("PASS failed".to_string())),
                        )
                        .await?;
                        Err(anyhow!("invalid password"))
                    }
                }
                _ => {
                    write_line(
                        writer,
                        &format_response(&Response::Err("expected PASS".to_string())),
                    )
                    .await?;
                    Err(anyhow!("expected PASS"))
                }
            }
        }
        _ => {
            write_line(
                writer,
                &format_response(&Response::Err("expected AUTH/USER".to_string())),
            )
            .await?;
            Err(anyhow!("expected auth command"))
        }
    }
}

async fn evaluate_destination(
    options: &ServerOptions,
    host: &str,
    port: u16,
) -> Result<SocketAddr> {
    if !port_allowed(port, &options.allow_ports, &options.deny_ports) {
        return Err("port not allowed".into());
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        if !cidr_allowed(ip, &options.allow_cidrs, &options.deny_cidrs) {
            return Err("address not allowed".into());
        }
        return Ok(SocketAddr::new(ip, port));
    }

    let lookup = timeout(
        Duration::from_secs(10),
        tokio::net::lookup_host((host, port)),
    )
    .await
    .map_err(|_| anyhow!("dns timeout"))??;

    for addr in lookup {
        if cidr_allowed(addr.ip(), &options.allow_cidrs, &options.deny_cidrs) {
            return Ok(addr);
        }
    }
    Err(anyhow!("destination not allowed"))
}

async fn open_remote(
    id: u64,
    address: SocketAddr,
    tx: mpsc::Sender<String>,
    connections: Arc<Mutex<HashMap<u64, RemoteHandle>>>,
) -> Result<()> {
    let stream = match timeout(Duration::from_secs(10), TcpStream::connect(address)).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(err)) => {
            tx.send(format_response(&Response::Err(format!(
                "OPEN {} {}",
                id, err
            ))))
            .await?;
            return Err(err.into());
        }
        Err(_) => {
            tx.send(format_response(&Response::Err(format!(
                "OPEN {} connect timeout",
                id
            ))))
            .await?;
            return Err(anyhow!("connect timeout"));
        }
    };

    tx.send(format_response(&Response::Ok(format!("OPEN {}", id))))
        .await?;

    let (remote_tx, mut remote_rx) = mpsc::channel::<Vec<u8>>(64);
    connections
        .lock()
        .await
        .insert(id, RemoteHandle { sender: remote_tx });

    let mut reader = stream.clone();
    let tx_clone = tx.clone();
    let reader_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        loop {
            let bytes = match reader.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => n,
                Err(err) => {
                    warn!(error = %err, connection_id = id, "remote read failed");
                    break;
                }
            };
            let payload = buf[..bytes].to_vec();
            let cmd = Command::Data { id, payload };
            if let Ok(line) = crate::protocol::format_command(&cmd) {
                if tx_clone.send(line).await.is_err() {
                    break;
                }
            }
        }
        if let Ok(line) = crate::protocol::format_command(&Command::Close { id }) {
            let _ = tx_clone.send(line).await;
        }
    });

    let writer_task = tokio::spawn(async move {
        let mut writer = stream;
        while let Some(payload) = remote_rx.recv().await {
            if let Err(err) = writer.write_all(&payload).await {
                warn!(error = %err, connection_id = id, "remote write failed");
                break;
            }
        }
    });

    let _ = reader_task.await;
    let _ = writer_task.await;
    connections.lock().await.remove(&id);
    Ok(())
}

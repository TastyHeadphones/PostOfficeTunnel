use crate::protocol::{format_command, parse_command, parse_response, Command, Response};
use crate::socks5::{handle_socks5_handshake, send_reply};
use crate::tls;
use crate::utils::{read_line, write_line};
use anyhow::{anyhow, Context, Result};
use rustls::pki_types::ServerName;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader, BufWriter};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, Mutex};
use tokio::time::{timeout, Duration};
use tokio_rustls::TlsConnector;
use tracing::{debug, info, warn};

#[derive(Clone, Debug)]
pub struct ClientOptions {
    pub server_addr: String,
    pub ca_cert: Option<String>,
    pub auth_token: Option<String>,
    pub auth_user: Option<String>,
    pub auth_pass: Option<String>,
    pub socks_bind: String,
}

struct ConnectionHandle {
    sender: mpsc::Sender<Vec<u8>>,
}

pub async fn run(options: ClientOptions) -> Result<()> {
    let stream = TcpStream::connect(&options.server_addr)
        .await
        .with_context(|| format!("connect to {}", options.server_addr))?;

    let tls_config = tls::load_client_config(options.ca_cert.as_deref().map(Path::new))?;
    let connector = TlsConnector::from(tls_config);
    let server_name = server_name_from_addr(&options.server_addr)?;
    let tls_stream = connector.connect(server_name, stream).await?;
    let (read_half, write_half) = tokio::io::split(tls_stream);
    let mut reader = BufReader::new(read_half);
    let mut writer = BufWriter::new(write_half);

    let greeting = read_line(&mut reader).await?;
    let response = parse_response(&greeting)?;
    match response {
        Response::Ok(_) => debug!("received greeting"),
        Response::Err(err) => return Err(anyhow!("server error: {}", err)),
    }

    authenticate(&options, &mut reader, &mut writer).await?;

    let (tx, mut rx) = mpsc::channel::<String>(128);
    let writer_task = tokio::spawn(async move {
        while let Some(line) = rx.recv().await {
            if let Err(err) = write_line(&mut writer, &line).await {
                warn!(error = %err, "writer failed");
                break;
            }
        }
    });

    let connections: Arc<Mutex<HashMap<u64, ConnectionHandle>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let open_waiters: Arc<Mutex<HashMap<u64, oneshot::Sender<Result<()>>>>> =
        Arc::new(Mutex::new(HashMap::new()));

    let connections_reader = connections.clone();
    let open_waiters_reader = open_waiters.clone();
    let reader_task = tokio::spawn(async move {
        let mut reader = reader;
        loop {
            let line = match read_line(&mut reader).await {
                Ok(line) => line,
                Err(err) => {
                    warn!(error = %err, "control connection closed");
                    break;
                }
            };
            if line.starts_with("+OK") || line.starts_with("-ERR") {
                match parse_response(&line) {
                    Ok(Response::Ok(msg)) => {
                        if let Some(id) = parse_open_response_id(&msg) {
                            if let Some(sender) = open_waiters_reader.lock().await.remove(&id) {
                                let _ = sender.send(Ok(()));
                            }
                        }
                    }
                    Ok(Response::Err(msg)) => {
                        if let Some((id, reason)) = parse_open_error(&msg) {
                            if let Some(sender) = open_waiters_reader.lock().await.remove(&id) {
                                let _ = sender.send(Err(anyhow!(reason)));
                            }
                        }
                    }
                    Err(err) => warn!(error = %err, "invalid response"),
                }
                continue;
            }
            match parse_command(&line) {
                Ok(Command::Data { id, payload }) => {
                    if let Some(handle) = connections_reader.lock().await.get(&id) {
                        if let Err(err) = handle.sender.send(payload).await {
                            warn!(error = %err, connection_id = id, "failed to forward data");
                        }
                    }
                }
                Ok(Command::Close { id }) => {
                    connections_reader.lock().await.remove(&id);
                }
                Ok(Command::Noop) => {}
                Ok(other) => {
                    warn!(command = ?other, "unexpected command from server");
                }
                Err(err) => warn!(error = %err, "failed to parse command"),
            }
        }
    });

    let listener = TcpListener::bind(&options.socks_bind)
        .await
        .with_context(|| format!("bind socks listener {}", options.socks_bind))?;
    info!("SOCKS5 listening on {}", listener.local_addr()?);
    let connection_counter = Arc::new(AtomicU64::new(1));

    loop {
        let (stream, addr) = listener.accept().await?;
        let tx = tx.clone();
        let connections = connections.clone();
        let open_waiters = open_waiters.clone();
        let counter = connection_counter.clone();
        tokio::spawn(async move {
            if let Err(err) =
                handle_socks_connection(stream, addr, tx, connections, open_waiters, counter).await
            {
                warn!(error = %err, client = %addr, "socks connection failed");
            }
        });
    }

    #[allow(unreachable_code)]
    {
        let _ = writer_task.await;
        let _ = reader_task.await;
        Ok(())
    }
}

async fn authenticate<R, W>(
    options: &ClientOptions,
    reader: &mut BufReader<R>,
    writer: &mut BufWriter<W>,
) -> Result<()>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    if let Some(token) = &options.auth_token {
        let cmd = format_command(&Command::Auth(token.clone()))?;
        write_line(writer, &cmd).await?;
        let response = read_line(reader).await?;
        return ensure_ok(response);
    }
    let user = options
        .auth_user
        .as_ref()
        .ok_or_else(|| anyhow!("missing auth user"))?;
    let pass = options
        .auth_pass
        .as_ref()
        .ok_or_else(|| anyhow!("missing auth pass"))?;
    let cmd = format_command(&Command::User(user.clone()))?;
    write_line(writer, &cmd).await?;
    ensure_ok(read_line(reader).await?)?;
    let cmd = format_command(&Command::Pass(pass.clone()))?;
    write_line(writer, &cmd).await?;
    ensure_ok(read_line(reader).await?)
}

async fn handle_socks_connection(
    mut stream: TcpStream,
    addr: SocketAddr,
    tx: mpsc::Sender<String>,
    connections: Arc<Mutex<HashMap<u64, ConnectionHandle>>>,
    open_waiters: Arc<Mutex<HashMap<u64, oneshot::Sender<Result<()>>>>>,
    counter: Arc<AtomicU64>,
) -> Result<()> {
    let req = handle_socks5_handshake(&mut stream).await?;
    let connection_id = counter.fetch_add(1, Ordering::SeqCst);

    let (open_tx, open_rx) = oneshot::channel();
    open_waiters.lock().await.insert(connection_id, open_tx);
    let open = Command::Open {
        id: connection_id,
        host: req.host.clone(),
        port: req.port,
    };
    tx.send(format_command(&open)?).await?;

    let open_result = timeout(Duration::from_secs(10), open_rx)
        .await
        .map_err(|_| anyhow!("open timeout"))?;
    let open_result = open_result.map_err(|_| anyhow!("open canceled"))?;
    open_result.context("open rejected")?;

    send_reply(&mut stream, 0x00).await?;

    let (data_tx, mut data_rx) = mpsc::channel(64);
    connections
        .lock()
        .await
        .insert(connection_id, ConnectionHandle { sender: data_tx });

    let mut read_stream = stream.clone();
    let tx_clone = tx.clone();
    let reader_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        loop {
            let bytes = match read_stream.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => n,
                Err(err) => {
                    warn!(error = %err, "socks read failed");
                    break;
                }
            };
            let payload = buf[..bytes].to_vec();
            let cmd = Command::Data {
                id: connection_id,
                payload,
            };
            match format_command(&cmd) {
                Ok(line) => {
                    if let Err(err) = tx_clone.send(line).await {
                        warn!(error = %err, "failed to send data");
                        break;
                    }
                }
                Err(err) => warn!(error = %err, "failed to format data command"),
            }
        }
        if let Ok(line) = format_command(&Command::Close { id: connection_id }) {
            let _ = tx_clone.send(line).await;
        }
    });

    let writer_task = tokio::spawn(async move {
        while let Some(payload) = data_rx.recv().await {
            if let Err(err) = stream.write_all(&payload).await {
                warn!(error = %err, "socks write failed");
                break;
            }
        }
    });

    let _ = reader_task.await;
    let _ = writer_task.await;
    connections.lock().await.remove(&connection_id);
    info!(connection_id, client = %addr, "connection closed");
    Ok(())
}

fn ensure_ok(line: String) -> Result<()> {
    match parse_response(&line)? {
        Response::Ok(_) => Ok(()),
        Response::Err(err) => Err(anyhow!(err)),
    }
}

fn parse_open_response_id(msg: &str) -> Option<u64> {
    let mut parts = msg.split_whitespace();
    if parts.next()? != "OPEN" {
        return None;
    }
    parts.next()?.parse().ok()
}

fn parse_open_error(msg: &str) -> Option<(u64, String)> {
    let mut parts = msg.split_whitespace();
    if parts.next()? != "OPEN" {
        return None;
    }
    let id: u64 = parts.next()?.parse().ok()?;
    let reason = parts.collect::<Vec<_>>().join(" ");
    Some((id, reason))
}

fn server_name_from_addr(addr: &str) -> Result<ServerName<'static>> {
    if let Ok(socket_addr) = addr.parse::<SocketAddr>() {
        return Ok(ServerName::IpAddress(socket_addr.ip().into()));
    }
    let host = addr.rsplit_once(':').map(|(host, _)| host).unwrap_or(addr);
    ServerName::try_from(host.to_string()).map_err(|_| anyhow!("invalid server name"))
}

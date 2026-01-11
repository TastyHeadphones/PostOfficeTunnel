use pop3_portal::client::{run as run_client, ClientOptions};
use pop3_portal::config::PortRange;
use pop3_portal::server::{run as run_server, ServerOptions};
use pop3_portal::tls::generate_self_signed;
use std::net::IpAddr;
use std::time::Duration;
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[tokio::test]
async fn tunnel_allows_tcp_connect() {
    let temp = tempdir().unwrap();
    let cert_path = temp.path().join("cert.pem");
    let key_path = temp.path().join("key.pem");
    generate_self_signed(&cert_path, &key_path).unwrap();

    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut stream, _) = echo_listener.accept().await.unwrap();
        let mut buf = [0u8; 1024];
        let n = stream.read(&mut buf).await.unwrap();
        stream.write_all(&buf[..n]).await.unwrap();
    });

    let server_port = unused_port();
    let server_addr = format!("127.0.0.1:{}", server_port);
    let server_options = ServerOptions {
        listen_addr: server_addr.clone(),
        cert_path: cert_path.to_string_lossy().to_string(),
        key_path: key_path.to_string_lossy().to_string(),
        auth_token: Some("test-token".to_string()),
        auth_user: None,
        auth_pass: None,
        allow_cidrs: vec![format!("{}/32", echo_addr.ip()).parse().unwrap()],
        deny_cidrs: vec![],
        allow_ports: vec![PortRange {
            start: echo_addr.port(),
            end: echo_addr.port(),
        }],
        deny_ports: vec![],
    };
    let server_task = tokio::spawn(run_server(server_options));

    let socks_port = unused_port();
    let client_options = ClientOptions {
        server_addr,
        ca_cert: Some(cert_path.to_string_lossy().to_string()),
        auth_token: Some("test-token".to_string()),
        auth_user: None,
        auth_pass: None,
        socks_bind: format!("127.0.0.1:{}", socks_port),
    };
    let client_task = tokio::spawn(run_client(client_options));

    tokio::time::sleep(Duration::from_millis(300)).await;

    let mut stream = TcpStream::connect(format!("127.0.0.1:{}", socks_port))
        .await
        .unwrap();
    stream.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut resp = [0u8; 2];
    stream.read_exact(&mut resp).await.unwrap();
    assert_eq!(resp, [0x05, 0x00]);

    let ip = match echo_addr.ip() {
        IpAddr::V4(ip) => ip.octets(),
        _ => [127, 0, 0, 1],
    };
    let mut request = vec![0x05, 0x01, 0x00, 0x01];
    request.extend_from_slice(&ip);
    request.extend_from_slice(&echo_addr.port().to_be_bytes());
    stream.write_all(&request).await.unwrap();
    let mut reply = [0u8; 10];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[1], 0x00);

    stream.write_all(b"ping").await.unwrap();
    let mut buf = [0u8; 4];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"ping");

    client_task.abort();
    server_task.abort();
}

fn unused_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

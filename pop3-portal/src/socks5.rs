use anyhow::{anyhow, Result};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Socks5Request {
    pub host: String,
    pub port: u16,
}

pub async fn handle_socks5_handshake(stream: &mut TcpStream) -> Result<Socks5Request> {
    let mut header = [0u8; 2];
    stream.read_exact(&mut header).await?;
    if header[0] != 0x05 {
        return Err(anyhow!("unsupported SOCKS version"));
    }
    let nmethods = header[1] as usize;
    let mut methods = vec![0u8; nmethods];
    stream.read_exact(&mut methods).await?;
    if !methods.contains(&0x00) {
        stream.write_all(&[0x05, 0xFF]).await?;
        return Err(anyhow!("no supported auth method"));
    }
    stream.write_all(&[0x05, 0x00]).await?;

    let mut req_header = [0u8; 4];
    stream.read_exact(&mut req_header).await?;
    if req_header[0] != 0x05 {
        return Err(anyhow!("unsupported SOCKS version"));
    }
    let command = req_header[1];
    if req_header[2] != 0x00 {
        return Err(anyhow!("invalid SOCKS reserved byte"));
    }

    let address = match req_header[3] {
        0x01 => {
            let mut addr = [0u8; 4];
            stream.read_exact(&mut addr).await?;
            std::net::Ipv4Addr::from(addr).to_string()
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut buf = vec![0u8; len[0] as usize];
            stream.read_exact(&mut buf).await?;
            String::from_utf8(buf)?
        }
        0x04 => {
            let mut addr = [0u8; 16];
            stream.read_exact(&mut addr).await?;
            std::net::Ipv6Addr::from(addr).to_string()
        }
        _ => return Err(anyhow!("unsupported address type")),
    };

    let mut port_bytes = [0u8; 2];
    stream.read_exact(&mut port_bytes).await?;
    let port = u16::from_be_bytes(port_bytes);

    match command {
        0x01 => Ok(Socks5Request {
            host: address,
            port,
        }),
        0x03 => {
            send_reply(stream, 0x07).await?;
            Err(anyhow!("UDP associate not supported"))
        }
        _ => {
            send_reply(stream, 0x07).await?;
            Err(anyhow!("command not supported"))
        }
    }
}

pub async fn send_reply(stream: &mut TcpStream, status: u8) -> Result<()> {
    let reply = [0x05, status, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
    stream.write_all(&reply).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn socks5_connect_handshake() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let client = tokio::spawn(async move {
            let mut stream = TcpStream::connect(addr).await.unwrap();
            stream.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
            let mut resp = [0u8; 2];
            stream.read_exact(&mut resp).await.unwrap();
            assert_eq!(resp, [0x05, 0x00]);
            let request = [
                0x05, 0x01, 0x00, 0x03, 0x0b, b'e', b'x', b'a', b'm', b'p', b'l', b'e', b'.', b'c',
                b'o', b'm', 0x1f, 0x90,
            ];
            stream.write_all(&request).await.unwrap();
        });

        let (mut server, _) = listener.accept().await.unwrap();
        let req = handle_socks5_handshake(&mut server).await.unwrap();
        assert_eq!(req.host, "example.com");
        assert_eq!(req.port, 8080);
        client.await.unwrap();
    }
}

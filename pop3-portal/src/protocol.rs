use anyhow::{anyhow, Result};
use base64::{engine::general_purpose::STANDARD, Engine as _};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    User(String),
    Pass(String),
    Auth(String),
    Open { id: u64, host: String, port: u16 },
    Data { id: u64, payload: Vec<u8> },
    Close { id: u64 },
    Quit,
    Noop,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Response {
    Ok(String),
    Err(String),
}

pub fn parse_command(line: &str) -> Result<Command> {
    let mut parts = line.split_whitespace();
    let cmd = parts.next().ok_or_else(|| anyhow!("empty command"))?;
    match cmd.to_uppercase().as_str() {
        "USER" => Ok(Command::User(rest(parts)?)),
        "PASS" => Ok(Command::Pass(rest(parts)?)),
        "AUTH" => Ok(Command::Auth(rest(parts)?)),
        "OPEN" => {
            let id = parts.next().ok_or_else(|| anyhow!("missing id"))?.parse()?;
            let host = parts
                .next()
                .ok_or_else(|| anyhow!("missing host"))?
                .to_string();
            let port = parts
                .next()
                .ok_or_else(|| anyhow!("missing port"))?
                .parse()?;
            Ok(Command::Open { id, host, port })
        }
        "DATA" => {
            let id = parts.next().ok_or_else(|| anyhow!("missing id"))?.parse()?;
            let data = parts.next().ok_or_else(|| anyhow!("missing data"))?;
            let payload = STANDARD.decode(data.as_bytes())?;
            Ok(Command::Data { id, payload })
        }
        "CLOSE" => {
            let id = parts.next().ok_or_else(|| anyhow!("missing id"))?.parse()?;
            Ok(Command::Close { id })
        }
        "QUIT" => Ok(Command::Quit),
        "NOOP" => Ok(Command::Noop),
        _ => Err(anyhow!("unknown command")),
    }
}

pub fn format_command(command: &Command) -> Result<String> {
    Ok(match command {
        Command::User(user) => format!("USER {}", user),
        Command::Pass(pass) => format!("PASS {}", pass),
        Command::Auth(token) => format!("AUTH {}", token),
        Command::Open { id, host, port } => format!("OPEN {} {} {}", id, host, port),
        Command::Data { id, payload } => {
            let data = STANDARD.encode(payload);
            format!("DATA {} {}", id, data)
        }
        Command::Close { id } => format!("CLOSE {}", id),
        Command::Quit => "QUIT".to_string(),
        Command::Noop => "NOOP".to_string(),
    })
}

pub fn parse_response(line: &str) -> Result<Response> {
    if let Some(rest) = line.strip_prefix("+OK") {
        return Ok(Response::Ok(rest.trim().to_string()));
    }
    if let Some(rest) = line.strip_prefix("-ERR") {
        return Ok(Response::Err(rest.trim().to_string()));
    }
    Err(anyhow!("invalid response"))
}

pub fn format_response(response: &Response) -> String {
    match response {
        Response::Ok(msg) => {
            if msg.is_empty() {
                "+OK".to_string()
            } else {
                format!("+OK {}", msg)
            }
        }
        Response::Err(msg) => {
            if msg.is_empty() {
                "-ERR".to_string()
            } else {
                format!("-ERR {}", msg)
            }
        }
    }
}

fn rest<'a>(mut parts: impl Iterator<Item = &'a str>) -> Result<String> {
    let rest: Vec<&str> = parts.collect();
    if rest.is_empty() {
        Err(anyhow!("missing value"))
    } else {
        Ok(rest.join(" "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_data() {
        let command = Command::Data {
            id: 7,
            payload: b"hello".to_vec(),
        };
        let encoded = format_command(&command).unwrap();
        let decoded = parse_command(&encoded).unwrap();
        assert_eq!(command, decoded);
    }

    #[test]
    fn parse_open() {
        let cmd = parse_command("OPEN 3 example.com 443").unwrap();
        assert_eq!(
            cmd,
            Command::Open {
                id: 3,
                host: "example.com".to_string(),
                port: 443
            }
        );
    }

    #[test]
    fn parse_response_ok() {
        let response = parse_response("+OK OPEN 4").unwrap();
        assert_eq!(response, Response::Ok("OPEN 4".to_string()));
    }
}

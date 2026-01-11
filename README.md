# pop3-portal

POP3-portal is a minimal client/server proxy tunnel that speaks a POP3-like, line-based protocol over TLS. The client exposes a local SOCKS5 listener so existing applications can forward TCP traffic through the tunnel for legitimate, controlled network environments, remote administration, and protocol engineering demonstrations.

## Quickstart

```bash
# 1) Generate a self-signed cert for testing
pop3-portal-server --generate-self-signed ./cert.pem ./key.pem

# 2) Start the server
pop3-portal-server --listen 0.0.0.0:1100 --cert ./cert.pem --key ./key.pem --auth-token demo-token

# 3) Start the client (SOCKS5 on localhost:1080)
pop3-portal-client --server 127.0.0.1:1100 --ca-cert ./cert.pem --auth-token demo-token --socks-bind 127.0.0.1:1080

# 4) Use the SOCKS proxy (example with curl)
curl --socks5-hostname 127.0.0.1:1080 https://example.com
```

## Binaries

- `pop3-portal-server`
- `pop3-portal-client`

### Install (one-liner)

Download the release archive for your OS, extract, and run:

```bash
curl -L -o pop3-portal.tar.gz https://github.com/<org>/<repo>/releases/latest/download/pop3-portal-<os>-<arch>.tar.gz
mkdir -p pop3-portal && tar -xzf pop3-portal.tar.gz -C pop3-portal
chmod +x pop3-portal/pop3-portal-*
./pop3-portal/pop3-portal-server --help
```

**Runtime note:** Linux release builds target `x86_64-unknown-linux-gnu` and require glibc.

## How it works (short)

The client connects to the server over TLS and authenticates. After successful auth, the client sends `OPEN` commands to request outbound TCP connections. Both sides exchange `DATA` frames as base64 in line-based messages until a `CLOSE` occurs.

### Protocol overview

**States**

1. **Connected** → server sends greeting banner: `+OK pop3-portal ready`
2. **Auth** → client sends `AUTH <token>` or `USER <user>` / `PASS <pass>`
3. **Tunnel** → client sends `OPEN`, `DATA`, and `CLOSE` commands; server responds with `+OK`/`-ERR` and pushes `DATA`/`CLOSE` back.

**Command format (client → server)**

```
USER <username>
PASS <password>
AUTH <token>
OPEN <id> <host> <port>
DATA <id> <base64>
CLOSE <id>
NOOP
QUIT
```

**Response format (server → client)**

```
+OK <message>
-ERR <message>
```

**Tunnel responses**

- `+OK OPEN <id>`: outbound connection established
- `-ERR OPEN <id> <reason>`: connection rejected (access control, DNS, connect error)
- `DATA <id> <base64>`: server-to-client payload
- `CLOSE <id>`: close stream

### SOCKS5 behavior

- Supports TCP `CONNECT` only.
- `UDP ASSOCIATE` returns `command not supported`.

## Configuration

Use CLI flags or a config file. Examples:

```bash
pop3-portal-server --config ./examples/server-config.toml
pop3-portal-client --config ./examples/client-config.toml
```

Allowlist/denylist examples:

```bash
pop3-portal-server \
  --cert ./cert.pem --key ./key.pem --auth-token demo-token \
  --allow-cidr 10.0.0.0/8 --allow-cidr 192.168.0.0/16 \
  --deny-cidr 10.0.5.0/24 \
  --allow-port 80 --allow-port 443 --deny-port 22
```

## CLI help

```bash
pop3-portal-server --help
pop3-portal-client --help
```

Example output:

```
POP3-like tunnel server
Usage: pop3-portal-server [OPTIONS]

Options:
  --listen <LISTEN>        [default: 0.0.0.0:1100]
  --cert <CERT>
  --key <KEY>
  --auth-token <AUTH_TOKEN>
  --auth-user <AUTH_USER>
  --auth-pass <AUTH_PASS>
```

## Security notes

- TLS is mandatory.
- Authentication is mandatory.
- Secrets are never logged.
- This project is intended for legitimate, controlled environments. Do not deploy where you lack authorization.

## Troubleshooting

- **TLS errors**: ensure the client trusts the server certificate (`--ca-cert`).
- **Auth failures**: confirm both sides use the same token or user/pass.
- **Connection denied**: verify allow/deny CIDR and port settings.
- **SOCKS error**: only TCP CONNECT is supported.

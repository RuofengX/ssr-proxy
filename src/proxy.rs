//! Local mixed proxy: SOCKS5 (no auth) + HTTP proxy (CONNECT and absolute-form
//! requests) on one port. Every request is classified, routed to a node by the
//! router, and relayed through that node's AnyTLS stream.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::probe::Destination;
use crate::router::Router;

const NODE_ATTEMPTS: usize = 3;
const FIRST_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const HALF_CLOSE_IDLE: Duration = Duration::from_secs(5);

pub async fn serve(listener: TcpListener, router: Arc<Router>) {
    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                let router = Arc::clone(&router);
                tokio::spawn(async move {
                    if let Err(err) = handle_client(stream, router).await {
                        eprintln!("ssr-proxy: client {peer}: {err}");
                    }
                });
            }
            Err(err) => {
                eprintln!("ssr-proxy: accept failed: {err}");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

pub async fn bind(port: u16, allow_lan: bool) -> Result<TcpListener, String> {
    let bind_addr = if allow_lan {
        SocketAddr::from(([0, 0, 0, 0], port))
    } else {
        SocketAddr::from(([127, 0, 0, 1], port))
    };
    TcpListener::bind(bind_addr)
        .await
        .map_err(|e| format!("bind proxy {bind_addr}: {e}"))
}

/// A parsed client request that has not been routed yet.
struct ClientRequest {
    dest: Destination,
    /// Bytes received after the destination that must be replayed upstream.
    payload: Vec<u8>,
    /// Whether the destination still needs its protocol inferred from `payload`
    /// (SOCKS5 and HTTP CONNECT cannot announce it).
    needs_scheme_from_payload: bool,
}

async fn handle_client(mut stream: TcpStream, router: Arc<Router>) -> Result<(), String> {
    let mut first = [0u8; 1];
    match tokio::time::timeout(FIRST_REQUEST_TIMEOUT, stream.read_exact(&mut first)).await {
        Ok(Ok(_)) => {}
        Ok(Err(e)) => return Err(format!("read protocol byte: {e}")),
        Err(_) => return Err("client handshake timeout".to_string()),
    }
    let mut request = match tokio::time::timeout(FIRST_REQUEST_TIMEOUT, async {
        if first[0] == 0x05 {
            read_socks5(&mut stream).await
        } else {
            read_http(&mut stream, first[0]).await
        }
    })
    .await
    {
        Ok(result) => result?,
        Err(_) => return Err("client request timeout".to_string()),
    };

    // For SOCKS5 and CONNECT the client sends its first real payload only after
    // the tunnel reply; read it so we know whether it is HTTP, TLS or raw TCP.
    if request.needs_scheme_from_payload && request.payload.is_empty() {
        let mut buf = [0u8; 8192];
        match tokio::time::timeout(FIRST_REQUEST_TIMEOUT, stream.read(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => request.payload.extend_from_slice(&buf[..n]),
            Ok(Ok(_)) => return Ok(()),
            Ok(Err(e)) => return Err(format!("read client request: {e}")),
            Err(_) => return Err("client sent nothing after tunnel opened".to_string()),
        }
    }
    if request.needs_scheme_from_payload {
        request.dest = request.dest.with_payload_scheme(&request.payload);
    }

    let mut last_error = String::new();
    for attempt in 0..NODE_ATTEMPTS {
        let node = router.route_for(&request.dest).await?;
        let mut upstream = match node.open_stream(&request.dest.host, request.dest.port).await {
            Ok(stream) => stream,
            Err(err) => {
                eprintln!(
                    "ssr-proxy: node {} could not open {}: {err}",
                    node.info().name,
                    request.dest.key()
                );
                last_error = err;
                self_fail(&router, &request.dest, &node).await;
                continue;
            }
        };
        if !request.payload.is_empty() {
            if let Err(err) = upstream.write_all(&request.payload).await {
                last_error = format!("write request: {err}");
                self_fail(&router, &request.dest, &node).await;
                continue;
            }
        }
        // Wait for the first response byte: a node that takes the stream but
        // immediately closes it never reached the destination, so try another.
        let mut first_reply = [0u8; 1];
        match tokio::time::timeout(
            router.config().connect_timeout,
            upstream.read(&mut first_reply),
        )
        .await
        {
            Ok(Ok(n)) if n > 0 => {
                stream
                    .write_all(&first_reply[..n])
                    .await
                    .map_err(|e| format!("write first reply: {e}"))?;
            }
            other => {
                last_error = match other {
                    Ok(Ok(_)) => "node closed stream before responding".to_string(),
                    Ok(Err(e)) => format!("node stream error before responding: {e}"),
                    Err(_) => "node stream timeout before responding".to_string(),
                };
                eprintln!(
                    "ssr-proxy: node {} gave no response for {}: {last_error}",
                    node.info().name,
                    request.dest.key()
                );
                self_fail(&router, &request.dest, &node).await;
                if attempt + 1 == NODE_ATTEMPTS {
                    break;
                }
                continue;
            }
        }
        let _ = stream.set_nodelay(true);
        if let Err(err) = relay(stream, upstream).await {
            eprintln!(
                "ssr-proxy: relay {} via {} ended: {err}",
                request.dest.key(),
                node.info().name
            );
            // The pinned node stopped carrying this destination: unpin it so
            // the next request re-races the candidates.
            router.invalidate(&request.dest, Some(node.index())).await;
        }
        return Ok(());
    }
    Err(format!(
        "no usable node for {}: {last_error}",
        request.dest.key()
    ))
}


/// Relay bytes in both directions with bounded lingering close. A client that
/// closes while the upstream keeps an idle keep-alive connection open must not
/// leave the task (and its socket) alive forever. The first direction to end
/// half-closes the peer, then the remaining direction continues while data
/// flows and stops after `HALF_CLOSE_IDLE`.
async fn relay<C, U>(client: C, upstream: U) -> Result<(), String>
where
    C: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    U: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let (mut client_read, mut client_write) = tokio::io::split(client);
    let (mut upstream_read, mut upstream_write) = tokio::io::split(upstream);

    let mut upload = tokio::spawn(async move {
        let result = copy_stream(&mut client_read, &mut upstream_write, None).await;
        if result.is_ok() {
            let _ = tokio::time::timeout(Duration::from_secs(2), upstream_write.shutdown()).await;
        }
        result
    });

    let download = copy_stream(&mut upstream_read, &mut client_write, None);
    tokio::select! {
        upload_result = &mut upload => {
            // Client closed its write side. Send FIN upstream (done in the
            // upload task), then drain the response while bytes keep coming.
            let upload_err = match upload_result {
                Ok(Ok(_)) => None,
                Ok(Err(err)) => Some(err.to_string()),
                Err(err) => Some(format!("upload task: {err}")),
            };
            let download_result = copy_stream(&mut upstream_read, &mut client_write, Some(HALF_CLOSE_IDLE)).await;
            let download_err = match download_result {
                Ok(_) => None,
                Err(err) if err.kind() == std::io::ErrorKind::TimedOut => None,
                Err(err) => Some(err.to_string()),
            };
            if let Some(err) = upload_err.or(download_err) {
                return Err(err);
            }
        }
        download_result = download => {
            // Upstream closed its write side. Propagate EOF to the client and
            // let the client finish sending, but do not wait forever.
            let download_err = match download_result {
                Ok(_) => None,
                Err(err) => Some(err.to_string()),
            };
            let _ = client_write.shutdown().await;
            match tokio::time::timeout(HALF_CLOSE_IDLE, &mut upload).await {
                Ok(Ok(Ok(_))) => {}
                Ok(Ok(Err(err))) => {
                    if let Some(err) = download_err {
                        return Err(err);
                    }
                    return Err(err.to_string());
                }
                Ok(Err(err)) => {
                    if let Some(err) = download_err {
                        return Err(err);
                    }
                    return Err(format!("upload task: {err}"));
                }
                Err(_) => upload.abort(),
            }
            if let Some(err) = download_err {
                return Err(err);
            }
        }
    }
    Ok(())
}

async fn copy_stream<R, W>(
    reader: &mut R,
    writer: &mut W,
    idle: Option<Duration>,
) -> std::io::Result<u64>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = [0u8; 16 * 1024];
    let mut total = 0u64;
    loop {
        let n = match idle {
            Some(limit) => match tokio::time::timeout(limit, reader.read(&mut buf)).await {
                Ok(result) => result?,
                Err(_) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "relay idle timeout",
                    ))
                }
            },
            None => reader.read(&mut buf).await?,
        };
        if n == 0 {
            return Ok(total);
        }
        writer.write_all(&buf[..n]).await?;
        writer.flush().await?;
        total += n as u64;
    }
}

/// Drop the pinned route for `dest`, cool down the node and discard its pooled
/// sessions so the next attempt dials fresh TCP/TLS.
async fn self_fail(router: &Arc<Router>, dest: &Destination, node: &Arc<crate::node::NodePool>) {
    router.invalidate(dest, Some(node.index())).await;
    node.mark_failed();
    node.drop_sessions().await;
}

async fn read_socks5(stream: &mut TcpStream) -> Result<ClientRequest, String> {
    let mut nmethods = [0u8; 1];
    stream
        .read_exact(&mut nmethods)
        .await
        .map_err(|e| format!("socks5 nmethods: {e}"))?;
    let mut methods = vec![0u8; nmethods[0] as usize];
    stream
        .read_exact(&mut methods)
        .await
        .map_err(|e| format!("socks5 methods: {e}"))?;
    stream
        .write_all(&[0x05, 0x00])
        .await
        .map_err(|e| format!("socks5 method reply: {e}"))?;
    let mut header = [0u8; 4];
    stream
        .read_exact(&mut header)
        .await
        .map_err(|e| format!("socks5 request header: {e}"))?;
    if header[0] != 0x05 {
        return Err("unsupported SOCKS version".to_string());
    }
    if header[1] != 0x01 {
        let _ = stream.write_all(&socks_reply(0x07)).await;
        return Err(format!("unsupported SOCKS command 0x{:02x}", header[1]));
    }
    let host = match header[3] {
        0x01 => {
            let mut ip = [0u8; 4];
            stream
                .read_exact(&mut ip)
                .await
                .map_err(|e| format!("socks5 ipv4: {e}"))?;
            std::net::Ipv4Addr::from(ip).to_string()
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream
                .read_exact(&mut len)
                .await
                .map_err(|e| format!("socks5 domain len: {e}"))?;
            let mut name = vec![0u8; len[0] as usize];
            stream
                .read_exact(&mut name)
                .await
                .map_err(|e| format!("socks5 domain: {e}"))?;
            String::from_utf8_lossy(&name).into_owned()
        }
        0x04 => {
            let mut ip = [0u8; 16];
            stream
                .read_exact(&mut ip)
                .await
                .map_err(|e| format!("socks5 ipv6: {e}"))?;
            std::net::Ipv6Addr::from(ip).to_string()
        }
        other => return Err(format!("unsupported SOCKS address type 0x{other:02x}")),
    };
    let mut port = [0u8; 2];
    stream
        .read_exact(&mut port)
        .await
        .map_err(|e| format!("socks5 port: {e}"))?;
    let port = u16::from_be_bytes(port);
    let host = host.trim().trim_end_matches('.').to_lowercase();
    if host.is_empty() || port == 0 {
        let _ = stream.write_all(&socks_reply(0x01)).await;
        return Err("invalid SOCKS target".to_string());
    }
    stream
        .write_all(&socks_reply(0x00))
        .await
        .map_err(|e| format!("socks5 reply: {e}"))?;
    Ok(ClientRequest {
        dest: Destination::parse(&format!("{host}:{port}"), 443, crate::probe::Scheme::Tcp)?,
        payload: Vec::new(),
        needs_scheme_from_payload: true,
    })
}

fn socks_reply(code: u8) -> [u8; 10] {
    [0x05, code, 0x00, 0x01, 0, 0, 0, 0, 0, 0]
}

fn strip_ipv6_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host)
}

/// Read an HTTP proxy request (CONNECT or absolute-form). Returns the
/// destination plus the request bytes to replay (empty for CONNECT).
async fn read_http(stream: &mut TcpStream, first: u8) -> Result<ClientRequest, String> {
    let mut buf = vec![first];
    let mut chunk = [0u8; 4096];
    let header_end;
    loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos;
            break;
        }
        if buf.len() > 64 * 1024 {
            return Err("HTTP header too large".to_string());
        }
        let n = stream
            .read(&mut chunk)
            .await
            .map_err(|e| format!("read HTTP request: {e}"))?;
        if n == 0 {
            return Err("client closed before HTTP headers".to_string());
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = head.split("\r\n");
    let request_line = lines.next().unwrap_or_default();
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or_default().to_string();
    let target = parts.next().unwrap_or_default().to_string();
    let mut host_header = String::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("host") {
                host_header = value.trim().to_string();
            }
        }
    }
    if method.is_empty() || target.is_empty() {
        return Err("bad HTTP request line".to_string());
    }
    let leftover = buf[header_end + 4..].to_vec();

    if method.eq_ignore_ascii_case("CONNECT") {
        let (host, port) = split_authority(&target, 443)?;
        let host = host.trim().trim_end_matches('.').to_lowercase();
        if host.is_empty() {
            return Err("invalid CONNECT target".to_string());
        }
        stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .map_err(|e| format!("write CONNECT reply: {e}"))?;
        return Ok(ClientRequest {
            dest: Destination::parse(&format!("{host}:{port}"), 443, crate::probe::Scheme::Tcp)?,
            payload: leftover,
            needs_scheme_from_payload: true,
        });
    }

    // Absolute-form request (plain HTTP through the proxy).
    let (host, port, scheme, path) = if let Some((scheme_text, rest)) = target.split_once("://") {
        let scheme = if scheme_text.eq_ignore_ascii_case("https") {
            crate::probe::Scheme::Https
        } else {
            crate::probe::Scheme::Http
        };
        let (authority, path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, "/"),
        };
        let default_port = if scheme == crate::probe::Scheme::Https { 443 } else { 80 };
        let (host, port) = split_authority(authority, default_port)?;
        (host, port, scheme, path.to_string())
    } else if !host_header.is_empty() {
        let (host, port) = split_authority(&host_header, 80)?;
        (host, port, crate::probe::Scheme::Http, target.clone())
    } else {
        return Err("HTTP proxy request has no target or Host".to_string());
    };
    let host = strip_ipv6_brackets(&host).trim().trim_end_matches('.').to_lowercase();
    if host.is_empty() {
        return Err("invalid HTTP target".to_string());
    }
    // Rewrite absolute-form to origin-form so the upstream server sees a
    // normal request.
    let mut rewritten = Vec::with_capacity(buf.len() + 32);
    rewritten.extend_from_slice(format!("{method} {path} HTTP/1.1\r\n").as_bytes());
    let after_line = head.find("\r\n").map(|i| i + 2).unwrap_or(head.len());
    rewritten.extend_from_slice(&buf[after_line..header_end + 4]);
    rewritten.extend_from_slice(&leftover);
    Ok(ClientRequest {
        dest: Destination::parse(
            &format!("{host}:{port}"),
            default_port_for(scheme),
            scheme,
        )?,
        payload: rewritten,
        needs_scheme_from_payload: false,
    })
}

fn default_port_for(scheme: crate::probe::Scheme) -> u16 {
    match scheme {
        crate::probe::Scheme::Https => 443,
        _ => 80,
    }
}

fn split_authority(authority: &str, default_port: u16) -> Result<(String, u16), String> {
    let authority = authority.trim().trim_end_matches('/');
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, tail) = rest
            .split_once(']')
            .ok_or_else(|| format!("bad IPv6 authority {authority:?}"))?;
        let port = match tail.strip_prefix(':') {
            Some(port) => port.parse::<u16>().map_err(|_| format!("bad port {port:?}"))?,
            None => default_port,
        };
        return Ok((host.to_string(), port));
    }
    match authority.rsplit_once(':') {
        Some((host, port_text))
            if !port_text.is_empty() && port_text.chars().all(|c| c.is_ascii_digit()) =>
        {
            let port = port_text
                .parse::<u16>()
                .map_err(|_| format!("bad port {port_text:?}"))?;
            Ok((host.to_string(), port))
        }
        _ => Ok((authority.to_string(), default_port)),
    }
}

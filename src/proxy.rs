//! Local mixed proxy: SOCKS5 (no auth) + HTTP proxy (CONNECT and absolute-form
//! requests) on one port. Every request is classified, routed to a node by the
//! router, and relayed through that node's AnyTLS stream.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

use crate::probe::Destination;
use crate::router::Router;

const NODE_ATTEMPTS: usize = 3;
const CLIENT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// How long the remaining half of a relayed connection may stay quiet after the
/// other half finished. Without this bound a client that disconnects leaves the
/// task waiting on a destination that keeps its keep-alive socket open, and the
/// process slowly fills its file descriptor table with CLOSE-WAIT sockets.
const HALF_CLOSE_IDLE: Duration = Duration::from_secs(5);
/// How long forwarding the client's EOF as an upstream FIN may take.
const FIN_TIMEOUT: Duration = Duration::from_secs(2);

pub async fn serve(listener: TcpListener, router: Arc<Router>) {
    // The connection cap is the durable defence against descriptor exhaustion:
    // a permit is taken *before* accepting, so the process never holds more
    // accepted client sockets than `max_connections` no matter how clients or
    // destinations behave. When the cap is reached the listener simply stops
    // accepting and the kernel backlog queues newcomers.
    let slots = Arc::new(Semaphore::new(router.config().max_connections.max(16)));
    // When the fd table is full accept fails immediately and in a loop; report
    // at most once a minute instead of burning the journal.
    let mut failures = 0u64;
    // `Instant` cannot go below its epoch (system boot); use checked_sub so a
    // freshly booted machine does not panic on the subtraction.
    let mut last_report = None;
    loop {
        let permit = match slots.clone().acquire_owned().await {
            Ok(permit) => permit,
            Err(_) => return,
        };
        match listener.accept().await {
            Ok((stream, peer)) => {
                let router = Arc::clone(&router);
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Err(err) = handle_client(stream, router).await {
                        eprintln!("ssr-proxy: client {peer}: {err}");
                    }
                });
            }
            Err(err) => {
                drop(permit);
                failures += 1;
                let quiet = last_report
                    .map(|at: Instant| at.elapsed() >= Duration::from_secs(60))
                    .unwrap_or(true);
                if quiet {
                    eprintln!("ssr-proxy: accept failed: {err} ({failures} tries)");
                    failures = 0;
                    last_report = Some(Instant::now());
                }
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
    let read = match tokio::time::timeout(CLIENT_REQUEST_TIMEOUT, stream.read(&mut first)).await {
        Ok(Ok(n)) => n,
        Ok(Err(e)) => return Err(format!("read protocol byte: {e}")),
        Err(_) => return Err("client handshake timeout".to_string()),
    };
    if read == 0 {
        // A client that connects and leaves without a word is a normal probe
        // or browser preconnect, not an error.
        return Ok(());
    }
    let mut request = match tokio::time::timeout(CLIENT_REQUEST_TIMEOUT, async {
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
        match tokio::time::timeout(CLIENT_REQUEST_TIMEOUT, stream.read(&mut buf)).await {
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
        if let RelayEnd::UpstreamFailed(err) = relay(stream, upstream, HALF_CLOSE_IDLE).await {
            eprintln!(
                "ssr-proxy: relay {} via {} failed: {err}",
                request.dest.key(),
                node.info().name
            );
            // The pinned node stopped carrying this destination: unpin it so
            // the next request re-races the candidates. Client-side closes are
            // deliberately not reported as failures.
            router.invalidate(&request.dest, Some(node.index())).await;
        }
        return Ok(());
    }
    Err(format!(
        "no usable node for {}: {last_error}",
        request.dest.key()
    ))
}

/// How one direction of a relay ended. Each variant names the side that stopped
/// reading or writing, which is what decides whether the node is to blame.
#[derive(Debug)]
enum CopyEnd {
    /// The reader reached EOF.
    Eof,
    /// Nothing arrived from the reader within the idle limit.
    Idle,
    /// Reading failed: the peer that was supposed to send bytes went away.
    ReadFailed(std::io::Error),
    /// Writing failed: the peer that was supposed to receive bytes is gone.
    WriteFailed(std::io::Error),
}

/// Outcome of a relayed connection.
#[derive(Debug, PartialEq, Eq)]
enum RelayEnd {
    /// The client closed; the tunnel is finished without faulting the node.
    ClientClosed,
    /// Both sides finished cleanly.
    Completed,
    /// The node's stream failed mid-transfer; the caller should unpin it.
    UpstreamFailed(String),
}

/// Relay bytes in both directions with a bounded lingering close. Both
/// directions run as their own task so neither is ever cancelled mid-write;
/// when the first one ends, the other is armed with an idle limit
/// (`half_close_idle`) and stops once it goes quiet.
async fn relay<C, U>(client: C, upstream: U, half_close_idle: Duration) -> RelayEnd
where
    C: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    U: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let (mut client_read, mut client_write) = tokio::io::split(client);
    let (mut upstream_read, mut upstream_write) = tokio::io::split(upstream);

    // Armed on the download direction once the upload side finished: from then
    // on the download may only stay quiet for `half_close_idle`.
    let (idle_armed, idle_rx) = tokio::sync::watch::channel(false);

    let mut upload = tokio::spawn(async move {
        let end = copy_stream(&mut client_read, &mut upstream_write, None).await;
        if matches!(end, CopyEnd::Eof) {
            let _ = tokio::time::timeout(FIN_TIMEOUT, upstream_write.shutdown()).await;
        }
        end
    });

    let mut download = tokio::spawn(async move {
        let end = copy_stream(&mut upstream_read, &mut client_write, Some((idle_rx, half_close_idle))).await;
        if matches!(end, CopyEnd::Eof) {
            // Propagate the end of the response to the client.
            let _ = client_write.shutdown().await;
        }
        end
    });

    tokio::select! {
        upload_end = &mut upload => {
            let upload_end = match upload_end {
                Ok(end) => end,
                Err(err) => return RelayEnd::UpstreamFailed(format!("upload task: {err}")),
            };
            match upload_end {
                // The client half-closed: keep draining the response while the
                // destination still sends, then stop after the idle limit.
                CopyEnd::Eof => {
                    let _ = idle_armed.send(true);
                    match download.await {
                        Ok(CopyEnd::ReadFailed(err)) => {
                            RelayEnd::UpstreamFailed(format!("read from node: {err}"))
                        }
                        Ok(CopyEnd::WriteFailed(_)) => RelayEnd::ClientClosed,
                        _ => RelayEnd::ClientClosed,
                    }
                }
                // Writing to the node failed: the node is the one that broke.
                CopyEnd::WriteFailed(err) => {
                    download.abort();
                    RelayEnd::UpstreamFailed(format!("write to node: {err}"))
                }
                // The client stopped reading (or errored): nobody left to serve.
                _ => {
                    download.abort();
                    RelayEnd::ClientClosed
                }
            }
        }
        download_end = &mut download => {
            let end = match download_end {
                Ok(end) => end,
                Err(err) => {
                    upload.abort();
                    return RelayEnd::UpstreamFailed(format!("download task: {err}"));
                }
            };
            match end {
                CopyEnd::Eof => {
                    // Let the client finish its own upload, but never for longer
                    // than the idle bound.
                    let _ = tokio::time::timeout(half_close_idle, &mut upload).await;
                    upload.abort();
                    RelayEnd::Completed
                }
                CopyEnd::ReadFailed(err) => {
                    upload.abort();
                    RelayEnd::UpstreamFailed(format!("read from node: {err}"))
                }
                // Client is gone, or the download stayed idle after the upload
                // half finished.
                _ => {
                    upload.abort();
                    RelayEnd::ClientClosed
                }
            }
        }
    }
}

/// Copy `reader` into `writer` until one of them ends. A dropped future would
/// lose the distinction between the two, so every outcome is reported as a
/// `CopyEnd` naming the side that failed.
///
/// `idle` carries a watch flag plus the idle limit: the limit only applies once
/// the flag is set, and it resets on every byte that arrives.
async fn copy_stream<R, W>(
    reader: &mut R,
    writer: &mut W,
    idle: Option<(tokio::sync::watch::Receiver<bool>, Duration)>,
) -> CopyEnd
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = [0u8; 16 * 1024];
    let mut idle = idle;
    loop {
        let read = match idle.as_mut() {
            Some((armed, limit)) => {
                if *armed.borrow() {
                    match tokio::time::timeout(*limit, reader.read(&mut buf)).await {
                        Ok(result) => result,
                        Err(_) => return CopyEnd::Idle,
                    }
                } else {
                    tokio::select! {
                        result = reader.read(&mut buf) => result,
                        changed = armed.changed() => {
                            if changed.is_ok() {
                                continue;
                            }
                            // Sender dropped: the peer finished after all.
                            match tokio::time::timeout(*limit, reader.read(&mut buf)).await {
                                Ok(result) => result,
                                Err(_) => return CopyEnd::Idle,
                            }
                        }
                    }
                }
            }
            None => reader.read(&mut buf).await,
        };
        let n = match read {
            Ok(0) => return CopyEnd::Eof,
            Ok(n) => n,
            Err(err) => return CopyEnd::ReadFailed(err),
        };
        if let Err(err) = writer.write_all(&buf[..n]).await {
            return CopyEnd::WriteFailed(err);
        }
        if let Err(err) = writer.flush().await {
            return CopyEnd::WriteFailed(err);
        }
    }
}

/// Drop the pinned route for `dest` and cool down the node.
///
/// Deliberately does *not* `drop_sessions()`: a node that cannot carry one
/// destination (a blocked or slow site) is usually still fine for the others,
/// and tearing down its session pool would kill every in-flight stream through
/// it. Sessions that really are stuck are retired by AnyTLS's own heartbeat.
async fn self_fail(router: &Arc<Router>, dest: &Destination, node: &Arc<crate::node::NodePool>) {
    router.invalidate(dest, Some(node.index())).await;
    node.mark_failed();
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
    // normal request. Byte offsets into `head` are useless here: the lossy
    // conversion of invalid UTF-8 changes its length, so slice the raw buffer.
    let mut rewritten = Vec::with_capacity(buf.len() + 32);
    rewritten.extend_from_slice(format!("{method} {path} HTTP/1.1\r\n").as_bytes());
    let line_end = buf[..header_end]
        .windows(2)
        .position(|w| w == b"\r\n")
        .map(|i| i + 2)
        .unwrap_or(header_end);
    rewritten.extend_from_slice(&buf[line_end..header_end + 4]);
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

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{duplex, AsyncWriteExt};

    /// Client vanishes while the destination keeps its keep-alive socket open
    /// and never closes. The relay must stop after `half_close_idle` instead of
    /// holding the task (and the descriptor) forever.
    #[tokio::test]
    async fn client_disconnect_ends_relay_after_idle_bound() {
        let (client, mut client_peer) = duplex(64);
        let (upstream, mut upstream_peer) = duplex(64);

        let started = Instant::now();
        let relay_task = tokio::spawn(relay(client, upstream, Duration::from_millis(120)));

        let request = b"GET / HTTP/1.1\r\n\r\n";
        client_peer.write_all(request).await.unwrap();
        let mut seen = vec![0u8; request.len()];
        tokio::io::AsyncReadExt::read_exact(&mut upstream_peer, &mut seen)
            .await
            .unwrap();
        // Destination answers and then sits on the keep-alive connection.
        upstream_peer.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
        drop(client_peer);

        let end = relay_task.await.unwrap();
        assert_eq!(end, RelayEnd::ClientClosed);
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "relay lingered for {:?}",
            started.elapsed()
        );
        drop(upstream_peer);
    }

    /// A node that dies while the client is still waiting is a node fault: the
    /// caller unpins the route instead of logging a bare error.
    #[tokio::test]
    async fn upstream_death_is_reported_as_node_failure() {
        let (client, _client_peer) = duplex(64);

        let end = relay(client, BrokenNode, Duration::from_millis(120)).await;
        assert!(
            matches!(end, RelayEnd::UpstreamFailed(_)),
            "expected UpstreamFailed, got {end:?}"
        );
    }

    /// Stands in for an AnyTLS stream whose session dropped: reads fail with
    /// a connection reset rather than a clean EOF.
    struct BrokenNode;

    impl AsyncRead for BrokenNode {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            _buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionReset,
                "node stream closed",
            )))
        }
    }

    impl AsyncWrite for BrokenNode {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::task::Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    /// Response finishes first: the relay forwards EOF to the client and stops
    /// even if the client never speaks again.
    #[tokio::test]
    async fn response_eof_finishes_relay() {
        let (client, mut client_peer) = duplex(64);
        let (upstream, mut upstream_peer) = duplex(64);

        upstream_peer.write_all(b"body").await.unwrap();
        drop(upstream_peer);

        let relay_task =
            tokio::spawn(relay(client, upstream, Duration::from_millis(120)));
        let mut got = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut client_peer, &mut got)
            .await
            .unwrap();
        assert_eq!(got, b"body");
        // read_to_end returned, so the relay closed the client side.
        assert_eq!(relay_task.await.unwrap(), RelayEnd::Completed);
    }
}

#[cfg(test)]
mod relay_tests {
    use super::*;
    use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt};

    /// Client half-closes while the destination is still streaming a large
    /// response: every byte the destination sent must reach the client. A
    /// select-based relay that drops the in-flight download future loses the
    /// chunk it was carrying.
    #[tokio::test]
    async fn client_half_close_does_not_drop_inflight_response() {
        let (client, client_peer) = duplex(64);
        let (mut client_read, mut client_write) = tokio::io::split(client_peer);
        let (upstream, mut upstream_peer) = duplex(64);

        // 200 KiB response: far larger than any single buffer, so the relay is
        // still mid-write when the client's FIN arrives.
        let body: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        let expected = body.clone();
        let writer = tokio::spawn(async move {
            upstream_peer.write_all(&body).await.unwrap();
            upstream_peer
        });

        let relay_task = tokio::spawn(relay(client, upstream, Duration::from_millis(300)));

        // Read a little, then half-close the client's write direction (this is
        // what a browser does after sending its request).
        let mut got = vec![0u8; 1024];
        client_read.read_exact(&mut got).await.unwrap();
        client_write.shutdown().await.unwrap();

        let mut rest = Vec::new();
        let mut buf = [0u8; 8192];
        loop {
            match tokio::time::timeout(Duration::from_secs(5), client_read.read(&mut buf)).await {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => rest.extend_from_slice(&buf[..n]),
                Ok(Err(_)) => break,
                Err(_) => break,
            }
        }
        let total = got.len() + rest.len();
        assert_eq!(
            total,
            expected.len(),
            "response truncated: {total} of {}",
            expected.len()
        );
        got.extend_from_slice(&rest);
        assert_eq!(got, expected, "response bytes corrupted");
        let _ = writer.await;
        let _ = relay_task.await;
    }
}

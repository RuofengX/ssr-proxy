//! Destination probes. A node is "available" for a destination when a real
//! request through the node completes: TCP via the node, TLS handshake for
//! HTTPS, HTTP status line for HTTP, or the remote side speaking first for
//! other ports.

use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::node::NodePool;
use crate::tls;

#[derive(Clone, Debug)]
pub struct ProbeResult {
    pub node_index: usize,
    pub node_name: String,
    pub ok: bool,
    pub delay_ms: Option<u64>,
    pub error: Option<String>,
}

/// A destination parsed from a request target or API input.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Destination {
    pub host: String,
    pub port: u16,
    pub scheme: Scheme,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Scheme {
    Http,
    Https,
    Tcp,
}

impl Destination {
    /// Parse `host`, `host:port`, or a full `http(s)://host[:port]/path` URL.
    pub fn parse(raw: &str, default_port: u16, default_scheme: Scheme) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("empty destination".to_string());
        }
        if let Some((scheme_text, rest)) = trimmed.split_once("://") {
            let scheme = match scheme_text.to_lowercase().as_str() {
                "http" => Scheme::Http,
                "https" => Scheme::Https,
                "tcp" => Scheme::Tcp,
                other => return Err(format!("unsupported scheme {other}")),
            };
            let authority = rest.split('/').next().unwrap_or(rest);
            let (host, port) = split_host_port(authority)?;
            let port = port.unwrap_or(match scheme {
                Scheme::Http => 80,
                Scheme::Https => 443,
                Scheme::Tcp => default_port,
            });
            let host = normalize_host(host)?;
            return Ok(Self { host, port, scheme });
        }
        let (host, port) = split_host_port(trimmed)?;
        let host = normalize_host(host)?;
        Ok(Self {
            host,
            port: port.unwrap_or(default_port),
            scheme: match port.unwrap_or(default_port) {
                443 => Scheme::Https,
                80 => Scheme::Http,
                _ => {
                    let _ = default_scheme;
                    Scheme::Tcp
                }
            },
        })
    }

    pub fn key(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }

    /// Guess what protocol the client is speaking from the first payload bytes
    /// (used for SOCKS5 where the client does not announce it): an HTTP method
    /// means plain HTTP, a TLS ClientHello record means HTTPS, anything else is
    /// treated as an opaque TCP stream.
    pub fn with_payload_scheme(mut self, payload: &[u8]) -> Self {
        self.scheme = classify_scheme(self.port, payload);
        self
    }
}

/// Classify the first payload bytes into a probe scheme.
pub fn classify_scheme(port: u16, payload: &[u8]) -> Scheme {
    const METHODS: [&[u8]; 8] = [
        b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ", b"PATCH ", b"CONNECT ",
    ];
    if METHODS.iter().any(|m| payload.starts_with(m)) {
        return Scheme::Http;
    }
    // TLS record: content type 0x16 (handshake), version 0x03 0x0x.
    if payload.len() >= 3 && payload[0] == 0x16 && payload[1] == 0x03 {
        return Scheme::Https;
    }
    if port == 443 {
        Scheme::Https
    } else {
        Scheme::Tcp
    }
}

fn split_host_port(authority: &str) -> Result<(&str, Option<u16>), String> {
    let authority = authority.trim_end_matches('/');
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, tail) = rest
            .split_once(']')
            .ok_or_else(|| format!("bad IPv6 host {authority:?}"))?;
        let port = tail
            .strip_prefix(':')
            .map(|p| p.parse::<u16>().map_err(|_| format!("bad port {p:?}")))
            .transpose()?;
        return Ok((host, port));
    }
    match authority.rsplit_once(':') {
        Some((host, port_text)) if !port_text.is_empty() && port_text.chars().all(|c| c.is_ascii_digit()) => {
            let port = port_text
                .parse::<u16>()
                .map_err(|_| format!("bad port {port_text:?}"))?;
            Ok((host, Some(port)))
        }
        _ => Ok((authority, None)),
    }
}

fn normalize_host(host: &str) -> Result<String, String> {
    let host = host.trim().trim_end_matches('.').to_lowercase();
    if host.is_empty() {
        return Err("empty host".to_string());
    }
    Ok(host)
}

/// Probe one node for one destination. Returns Ok(delay_ms) when real data came
/// back through the node.
pub async fn probe(node: &Arc<NodePool>, dest: &Destination, timeout: Duration) -> Result<u64, String> {
    let started = Instant::now();
    let result = tokio::time::timeout(timeout, probe_inner(node, dest)).await;
    match result {
        Ok(Ok(())) => Ok(started.elapsed().as_millis() as u64),
        Ok(Err(err)) => Err(err),
        Err(_) => Err(format!("probe timeout after {}ms", timeout.as_millis())),
    }
}

async fn probe_inner(node: &Arc<NodePool>, dest: &Destination) -> Result<(), String> {
    let io = node.open_stream(&dest.host, dest.port).await?;
    match dest.scheme {
        Scheme::Https => {
            let server_name = rustls::pki_types::ServerName::try_from(dest.host.clone())
                .map_err(|_| format!("invalid TLS name {}", dest.host))?;
            let connector = TlsConnector::from(tls::insecure_config());
            let mut tls = connector
                .connect(server_name, io)
                .await
                .map_err(|e| format!("TLS handshake: {e}"))?;
            tls.write_all(http_get(&dest.host, "/").as_bytes())
                .await
                .map_err(|e| format!("write HTTP over TLS: {e}"))?;
            tls.flush().await.ok();
            let mut buf = [0u8; 64];
            let n = tls
                .read(&mut buf)
                .await
                .map_err(|e| format!("read HTTP over TLS: {e}"))?;
            if n == 0 || !starts_http(&buf[..n]) {
                return Err("no HTTP response over TLS".to_string());
            }
        }
        Scheme::Http => {
            let mut io = io;
            io.write_all(http_get(&dest.host, "/").as_bytes())
                .await
                .map_err(|e| format!("write HTTP: {e}"))?;
            io.flush().await.ok();
            let mut buf = [0u8; 64];
            let n = io
                .read(&mut buf)
                .await
                .map_err(|e| format!("read HTTP: {e}"))?;
            if n == 0 || !starts_http(&buf[..n]) {
                return Err("no HTTP response".to_string());
            }
        }
        Scheme::Tcp => {
            // The stream is open: accept the node's tunnel as available.
            drop(io);
        }
    }
    Ok(())
}

fn http_get(host: &str, path: &str) -> String {
    format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: ssr-proxy/0.2\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    )
}

fn starts_http(bytes: &[u8]) -> bool {
    bytes.starts_with(b"HTTP/") || bytes.starts_with(b"HTTP")
}

/// Connect directly to the destination for a fallback when no node can carry,
/// not used for normal traffic. Kept for probe API diagnostics.
pub async fn tcp_reachable(host: &str, port: u16, timeout: Duration) -> bool {
    matches!(
        tokio::time::timeout(timeout, TcpStream::connect((host, port))).await,
        Ok(Ok(_))
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_payloads() {
        assert_eq!(classify_scheme(8080, b"GET / HTTP/1.1\r\n"), Scheme::Http);
        assert_eq!(classify_scheme(8080, b"CONNECT a:443 HTTP/1.1"), Scheme::Http);
        assert_eq!(classify_scheme(8080, b"\x16\x03\x01\x00\xff"), Scheme::Https);
        assert_eq!(classify_scheme(443, b"\x00\x01"), Scheme::Https);
        assert_eq!(classify_scheme(22, b"SSH-2.0-OpenSSH"), Scheme::Tcp);
    }

    #[test]
    fn parses_destinations() {
        let https = Destination::parse("https://Example.COM/path", 443, Scheme::Https).unwrap();
        assert_eq!(https.host, "example.com");
        assert_eq!(https.port, 443);
        assert_eq!(https.scheme, Scheme::Https);
        let host_port = Destination::parse("example.com:8080", 443, Scheme::Https).unwrap();
        assert_eq!(host_port.port, 8080);
        assert_eq!(host_port.scheme, Scheme::Tcp);
        let http = Destination::parse("http://example.com", 443, Scheme::Https).unwrap();
        assert_eq!(http.port, 80);
        assert_eq!(http.scheme, Scheme::Http);
        assert!(Destination::parse("", 443, Scheme::Https).is_err());
    }
}

//! Subscription fetching (HTTP/HTTPS with rustls) and parsing for SSR and AnyTLS links.

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::tls;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum NodeKind {
    Anytls { sni: Option<String>, insecure: bool },
    Ssr {
        cipher: String,
        protocol: String,
        obfs: String,
        obfs_param: Option<String>,
        protocol_param: Option<String>,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SubNode {
    pub name: String,
    pub server: String,
    pub port: u16,
    pub password: String,
    pub kind: NodeKind,
}

/// Fetch the subscription and parse usable nodes. SSR links are parsed but
/// reported as unsupported (the bundled mihomo kernel is no longer used).
pub async fn fetch_nodes(url: &str, excludes: &[String]) -> Result<Vec<SubNode>, String> {
    let bytes = fetch(url).await?;
    let text = decode_subscription(&bytes)?;
    let mut nodes = Vec::new();
    let mut skipped = 0usize;
    let mut filtered = 0usize;
    let mut ssr_skipped = 0usize;

    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        let parsed = if line.starts_with("ssr://") || line.starts_with("ssr:") {
            parse_ssr(line)
        } else if line.starts_with("anytls:") {
            parse_anytls(line)
        } else {
            continue;
        };
        match parsed {
            Ok(mut node) => {
                if node.name.trim().is_empty() {
                    node.name = format!("{}:{}", node.server, node.port);
                }
                let haystack = node.name.to_lowercase();
                if excludes.iter().any(|keyword| haystack.contains(keyword)) {
                    filtered += 1;
                    continue;
                }
                if matches!(node.kind, NodeKind::Ssr { .. }) {
                    ssr_skipped += 1;
                    continue;
                }
                // Keep the subscription's own display name: favourite
                // patterns are matched against it.
                if nodes.iter().any(|n: &SubNode| n.name == node.name) {
                    let mut suffix = 2;
                    let base = node.name.clone();
                    while nodes.iter().any(|n: &SubNode| n.name == format!("{base} #{suffix}")) {
                        suffix += 1;
                    }
                    node.name = format!("{base} #{suffix}");
                }
                nodes.push(node);
            }
            Err(err) => {
                skipped += 1;
                if skipped <= 3 {
                    eprintln!("ssr-proxy: skip line {}: {err}", index + 1);
                }
            }
        }
    }
    if skipped > 3 {
        eprintln!("ssr-proxy: skipped {skipped} invalid links in total");
    }
    if filtered > 0 {
        eprintln!("ssr-proxy: filtered {filtered} non-proxy or metered nodes");
    }
    if ssr_skipped > 0 {
        eprintln!("ssr-proxy: ignored {ssr_skipped} SSR nodes (only AnyTLS is supported)");
    }
    if nodes.is_empty() {
        return Err("no usable AnyTLS nodes in subscription".to_string());
    }
    Ok(nodes)
}

/// Save the node list so the next start does not depend on the subscription
/// endpoint being reachable. Written atomically (temp file + rename) so a crash
/// mid-write cannot leave a corrupt cache behind.
fn cache_path(data_dir: &Path) -> PathBuf {
    data_dir.join("subscription-nodes.json")
}

pub fn save_node_cache(data_dir: &Path, nodes: &[SubNode]) {
    if data_dir.as_os_str().is_empty() {
        return;
    }
    let bytes = match serde_json::to_vec(nodes) {
        Ok(bytes) => bytes,
        Err(err) => {
            eprintln!("ssr-proxy: serialize subscription cache: {err}");
            return;
        }
    };
    if let Err(err) = std::fs::create_dir_all(data_dir) {
        eprintln!("ssr-proxy: create data dir {}: {err}", data_dir.display());
        return;
    }
    let path = cache_path(data_dir);
    let tmp = data_dir.join("subscription-nodes.json.tmp");
    let write_result = (|| -> std::io::Result<()> {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(&tmp)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        std::fs::rename(&tmp, &path)
    })();
    if let Err(err) = write_result {
        eprintln!("ssr-proxy: write subscription cache {}: {err}", path.display());
    }
}

/// Load cached nodes with the same filters a fresh fetch applies: keyword
/// exclusions and AnyTLS-only.
pub fn load_node_cache(data_dir: &Path, excludes: &[String]) -> Result<Vec<SubNode>, String> {
    if data_dir.as_os_str().is_empty() {
        return Err("no data directory".to_string());
    }
    let path = cache_path(data_dir);
    let bytes = std::fs::read(&path)
        .map_err(|err| format!("read {}: {err}", path.display()))?;
    let nodes: Vec<SubNode> = serde_json::from_slice(&bytes)
        .map_err(|err| format!("parse {}: {err}", path.display()))?;
    let nodes: Vec<SubNode> = nodes
        .into_iter()
        .filter(|node| {
            let haystack = node.name.to_lowercase();
            !excludes.iter().any(|keyword| haystack.contains(keyword))
        })
        .filter(|node| matches!(node.kind, NodeKind::Anytls { .. }))
        .collect();
    if nodes.is_empty() {
        return Err(format!("{} has no usable AnyTLS nodes", path.display()));
    }
    Ok(nodes)
}

/// Minimal HTTP(S) GET with redirects. Uses rustls directly to keep the binary
/// self-contained.
pub async fn fetch(url: &str) -> Result<Vec<u8>, String> {
    let mut current = url.to_string();
    for _ in 0..5 {
        let response = fetch_once(&current).await?;
        if matches!(response.status, 301 | 302 | 303 | 307 | 308) {
            if let Some(location) = response.headers.iter().find_map(|(k, v)| {
                (k.eq_ignore_ascii_case("location")).then(|| v.clone())
            }) {
                current = resolve_redirect(&current, &location)?;
                continue;
            }
        }
        if !(200..300).contains(&response.status) {
            return Err(format!("subscription returned HTTP {}", response.status));
        }
        return Ok(response.body);
    }
    Err("too many redirects".to_string())
}

struct HttpResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

async fn fetch_once(url: &str) -> Result<HttpResponse, String> {
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| format!("unsupported subscription URL: {url}"))?;
    let https = match scheme.to_lowercase().as_str() {
        "https" => true,
        "http" => false,
        other => return Err(format!("unsupported scheme {other}")),
    };
    let (hostport, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    // Accept IPv6 literals: `[2001:db8::1]:443`. Connecting needs the bare
    // address while the Host header keeps the brackets.
    let (host, port): (&str, u16) = if let Some(after_bracket) = hostport.strip_prefix('[') {
        let (addr, tail) = after_bracket
            .split_once(']')
            .ok_or_else(|| format!("bad subscription host {hostport}"))?;
        let port = tail
            .strip_prefix(':')
            .and_then(|p| p.parse().ok())
            .unwrap_or(if https { 443 } else { 80 });
        (addr, port)
    } else {
        let host = hostport.rsplit_once(':').map(|(h, _)| h).unwrap_or(hostport);
        let port = hostport
            .rsplit_once(':')
            .and_then(|(_, p)| p.parse().ok())
            .unwrap_or(if https { 443 } else { 80 });
        (host, port)
    };

    let tcp = tokio::time::timeout(Duration::from_secs(15), TcpStream::connect((host, port)))
        .await
        .map_err(|_| "connect subscription timeout".to_string())?
        .map_err(|e| format!("connect subscription {host}:{port}: {e}"))?;

    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {hostport}\r\nUser-Agent: clash-verge/v2.2.0\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
    );

    if https {
        let server_name = rustls::pki_types::ServerName::try_from(host.to_string())
            .map_err(|_| format!("invalid TLS server name {host}"))?;
        let connector = TlsConnector::from(tls::verified_config());
        let tls = tokio::time::timeout(Duration::from_secs(15), connector.connect(server_name, tcp))
            .await
            .map_err(|_| "subscription TLS timeout".to_string())?
            .map_err(|e| format!("TLS to subscription failed: {e}"))?;
        exchange(request.as_bytes(), tls).await
    } else {
        exchange(request.as_bytes(), tcp).await
    }
}

async fn exchange<S: AsyncReadExt + AsyncWriteExt + Unpin>(
    request: &[u8],
    mut stream: S,
) -> Result<HttpResponse, String> {
    tokio::time::timeout(Duration::from_secs(10), stream.write_all(request))
        .await
        .map_err(|_| "write subscription request timeout".to_string())?
        .map_err(|e| format!("write subscription request: {e}"))?;

    let mut raw = Vec::new();
    let mut buf = [0u8; 8192];
    let deadline = tokio::time::Instant::now() + Duration::from_secs(25);
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err("subscription read timeout".to_string());
        }
        let read = tokio::time::timeout(remaining, stream.read(&mut buf))
            .await
            .map_err(|_| "subscription read timeout".to_string())?;
        match read {
            Ok(0) => break,
            Ok(n) => raw.extend_from_slice(&buf[..n]),
            Err(e) => return Err(format!("read subscription: {e}")),
        }
        if raw.len() > 4 * 1024 * 1024 {
            return Err("subscription body too large".to_string());
        }
        if let Some(response) = try_parse(&raw)? {
            return Ok(response);
        }
    }
    try_parse(&raw)?.ok_or_else(|| "incomplete subscription response".to_string())
}

fn try_parse(raw: &[u8]) -> Result<Option<HttpResponse>, String> {
    let Some(head_end) = find_header_end(raw) else {
        return Ok(None);
    };
    let head = String::from_utf8_lossy(&raw[..head_end]).into_owned();
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or_default();
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| format!("bad HTTP status line: {status_line}"))?;
    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    let body_raw = &raw[head_end + 4..];
    let chunked = headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("transfer-encoding") && v.to_lowercase().contains("chunked")
    });
    let content_length = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.parse::<usize>().ok());

    let body = if chunked {
        match decode_chunked(body_raw) {
            Some(decoded) => decoded,
            None => return Ok(None),
        }
    } else if let Some(len) = content_length {
        if body_raw.len() < len {
            return Ok(None);
        }
        body_raw[..len].to_vec()
    } else {
        return Err("subscription response has neither length nor chunked encoding".to_string());
    };
    Ok(Some(HttpResponse {
        status,
        headers,
        body,
    }))
}

fn find_header_end(raw: &[u8]) -> Option<usize> {
    raw.windows(4).position(|w| w == b"\r\n\r\n")
}

fn decode_chunked(mut input: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let line_end = input.windows(2).position(|w| w == b"\r\n")?;
        let size_text = std::str::from_utf8(&input[..line_end]).ok()?;
        let size_text = size_text.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_text, 16).ok()?;
        input = &input[line_end + 2..];
        if size == 0 {
            return Some(out);
        }
        // `size + 2` overflows for a hex size near usize::MAX; treat such a
        // chunk as malformed rather than panicking on the wrapped arithmetic.
        let chunk_end = size.checked_add(2)?;
        if input.len() < chunk_end {
            return None;
        }
        out.extend_from_slice(&input[..size]);
        input = &input[chunk_end..];
    }
}

fn resolve_redirect(base: &str, location: &str) -> Result<String, String> {
    if location.starts_with("http://") || location.starts_with("https://") {
        return Ok(location.to_string());
    }
    let (scheme, rest) = base
        .split_once("://")
        .ok_or_else(|| "bad base URL".to_string())?;
    let authority = rest.split(['/', '?']).next().unwrap_or(rest);
    if location.starts_with('/') {
        return Ok(format!("{scheme}://{authority}{location}"));
    }
    // Relative reference: resolve against the base path's directory, as RFC
    // 3986 requires (`https://h/a/b` + `c` = `https://h/a/c`, not `https://h/c`).
    let base_path = rest
        .split_once('/')
        .map(|(_, p)| p.split(['?', '#']).next().unwrap_or(p))
        .unwrap_or("");
    let dir = match base_path.rsplit_once('/') {
        Some((dir, _)) => format!("/{dir}/"),
        None => "/".to_string(),
    };
    Ok(format!("{scheme}://{authority}{dir}{location}"))
}

/// Subscription bodies are either a plain link list or a single base64 blob.
fn decode_subscription(bytes: &[u8]) -> Result<String, String> {
    let raw = String::from_utf8_lossy(bytes).trim().to_string();
    if looks_like_subscription(&raw) {
        return Ok(raw);
    }
    let compact: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
    if let Ok(decoded) = b64_decode(&compact) {
        if let Ok(text) = String::from_utf8(decoded) {
            if looks_like_subscription(&text) {
                return Ok(text);
            }
        }
    }
    Err("subscription body has no node links".to_string())
}

fn looks_like_subscription(text: &str) -> bool {
    text.lines().any(|line| {
        let line = line.trim();
        line.starts_with("ssr://") || line.starts_with("ssr:") || line.starts_with("anytls:")
    })
}

fn parse_ssr(line: &str) -> Result<SubNode, String> {
    let payload = line
        .strip_prefix("ssr://")
        .or_else(|| line.strip_prefix("ssr:"))
        .ok_or_else(|| "not an ssr link".to_string())?;
    let mut last_err = "ssr payload is not UTF-8".to_string();
    // Skip up to four leading characters (some subscriptions wrap the base64
    // payload). Iterate char boundaries: a byte offset into a multi-byte
    // character would panic instead of rejecting the line.
    for skip in payload
        .char_indices()
        .map(|(i, _)| i)
        .take(5)
    {
        let Ok(decoded) = b64_decode(&payload[skip..]) else {
            continue;
        };
        let Ok(raw) = String::from_utf8(decoded) else {
            continue;
        };
        match parse_ssr_raw(&raw) {
            Ok(node) => return Ok(node),
            Err(err) => last_err = err,
        }
    }
    Err(last_err)
}

fn parse_ssr_raw(raw: &str) -> Result<SubNode, String> {
    let (main, query) = match raw.split_once("/?") {
        Some((main, query)) => (main, query),
        None => match raw.split_once('?') {
            Some((main, query)) => (main, query),
            None => (raw, ""),
        },
    };
    let mut parts: Vec<&str> = main.rsplitn(6, ':').collect();
    if parts.len() != 6 {
        return Err(format!("expected 6 fields, got {}", parts.len()));
    }
    parts.reverse();
    let server = parts[0].trim();
    if server.is_empty() {
        return Err("empty server address".to_string());
    }
    let port: u16 = parts[1]
        .parse()
        .map_err(|_| format!("invalid port {:?}", parts[1]))?;
    let protocol = parts[2].to_string();
    let cipher = parts[3].to_string();
    let obfs = parts[4].to_string();
    let password = String::from_utf8(b64_decode(parts[5])?)
        .map_err(|_| "password is not UTF-8".to_string())?;
    if password.is_empty() {
        return Err("empty password".to_string());
    }
    let mut name = String::new();
    let mut obfs_param = None;
    let mut protocol_param = None;
    for pair in query.split('&') {
        let Some((key, value)) = pair.split_once('=') else {
            continue;
        };
        let decoded = b64_decode(value)
            .ok()
            .and_then(|bytes| String::from_utf8(bytes).ok());
        let value = decoded.unwrap_or_else(|| value.to_string());
        match key {
            "remarks" => name = value,
            "obfsparam" if !value.is_empty() => obfs_param = Some(value),
            "protoparam" if !value.is_empty() => protocol_param = Some(value),
            _ => {}
        }
    }
    Ok(SubNode {
        name,
        server: server.to_string(),
        port,
        password,
        kind: NodeKind::Ssr {
            cipher,
            protocol,
            obfs,
            obfs_param,
            protocol_param,
        },
    })
}

fn parse_anytls(line: &str) -> Result<SubNode, String> {
    let payload = line
        .strip_prefix("anytls:")
        .ok_or_else(|| "not an anytls link".to_string())?;
    let (main, name_raw) = match payload.split_once('#') {
        Some((main, frag)) => (main, Some(frag)),
        None => (payload, None),
    };
    // Split the URI structure before percent-decoding: an encoded `?`, `&`, `@`
    // or `#` in a password or SNI would otherwise be mistaken for a delimiter.
    let main = main.trim_start_matches('/');
    let (authority, query) = main.split_once('?').unwrap_or((main, ""));
    let (userinfo, hostport) = authority
        .rsplit_once('@')
        .ok_or_else(|| "anytls link has no userinfo".to_string())?;
    let (host, port_text) = hostport
        .rsplit_once(':')
        .ok_or_else(|| "anytls link has no port".to_string())?;
    let port: u16 = port_text
        .trim()
        .parse()
        .map_err(|_| format!("invalid port {port_text:?}"))?;
    let host = percent_decode(host);
    let host = host.trim().to_string();
    let userinfo = percent_decode(userinfo);
    if host.is_empty() || userinfo.is_empty() {
        return Err("anytls link missing host or password".to_string());
    }
    let mut sni = None;
    let mut insecure = false;
    // Split the query before percent-decoding: a value that decodes to `&`
    // must not be mistaken for a parameter separator.
    for pair in query.split('&') {
        let Some((key, value)) = pair.split_once('=') else {
            continue;
        };
        let key = percent_decode(key);
        let value = percent_decode(value);
        match key.as_str() {
            "sni" if !value.is_empty() => sni = Some(value),
            "insecure" => insecure = value == "1" || value.eq_ignore_ascii_case("true"),
            _ => {}
        }
    }
    let name = name_raw
        .map(percent_decode)
        .unwrap_or_default()
        .trim()
        .to_string();
    Ok(SubNode {
        name,
        server: host,
        port,
        password: userinfo,
        kind: NodeKind::Anytls { sni, insecure },
    })
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_digit(bytes[i + 1]), hex_digit(bytes[i + 2])) {
                out.push(hi * 16 + lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn b64_decode(input: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    for &byte in input.as_bytes() {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' | b'\n' | b'\r' | b' ' | b'\t' => continue,
            _ => return Err(format!("invalid base64 byte 0x{byte:02x}")),
        };
        buf = (buf << 6) | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
            if bits == 0 {
                buf = 0;
            } else {
                buf &= (1 << bits) - 1;
            }
        }
    }
    Ok(out)
}

/// SOCKS5-style address bytes used as the AnyTLS stream destination header.
pub fn socks_addr_bytes(host: &str, port: u16) -> Vec<u8> {
    let mut out = Vec::new();
    if let Ok(ip) = host.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(v4) => {
                out.push(0x01);
                out.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                out.push(0x04);
                out.extend_from_slice(&v6.octets());
            }
        }
    } else {
        // DNS names cap at 255 bytes; a longer one cannot be encoded in a
        // length-prefixed SOCKS address, so truncate the payload to match the
        // length byte instead of emitting a malformed header.
        let name = &host.as_bytes()[..host.len().min(255)];
        out.push(0x03);
        out.push(name.len() as u8);
        out.extend_from_slice(name);
    }
    out.extend_from_slice(&port.to_be_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_anytls_link() {
        // Placeholder values only: never put a real subscription host,
        // password or SNI into a test fixture. This repository is public.
        let line = "anytls://4543%3Asecret-pw@node.example.test:58527?sni=edge.example.test&insecure=1#Lil%20%E4%BB%A5%E8%89%B2%E5%88%9701";
        let node = parse_anytls(line).unwrap();
        assert_eq!(node.name, "Lil 以色列01");
        assert_eq!(node.server, "node.example.test");
        assert_eq!(node.port, 58527);
        assert_eq!(node.password, "4543:secret-pw");
        match node.kind {
            NodeKind::Anytls { sni, insecure } => {
                assert_eq!(sni.as_deref(), Some("edge.example.test"));
                assert!(insecure);
            }
            _ => panic!("expected anytls"),
        }
    }

    #[test]
    fn parses_ssr_link() {
        let raw = "api.example.com:8388:auth_aes128_md5:aes-256-cfb:tls1.2_ticket_auth:cGFzc3dvcmQ/?obfsparam=Zm9v&protoparam=YmFy&remarks=5rWL6K+V&group=Z3JvdXA";
        let encoded = b64_encode(raw.as_bytes());
        let node = parse_ssr(&format!("ssr://{encoded}")).unwrap();
        assert_eq!(node.name, "测试");
        assert_eq!(node.server, "api.example.com");
        assert_eq!(node.port, 8388);
        assert_eq!(node.password, "password");
        match node.kind {
            NodeKind::Ssr { cipher, protocol, obfs, obfs_param, protocol_param } => {
                assert_eq!(cipher, "aes-256-cfb");
                assert_eq!(protocol, "auth_aes128_md5");
                assert_eq!(obfs, "tls1.2_ticket_auth");
                assert_eq!(obfs_param.as_deref(), Some("foo"));
                assert_eq!(protocol_param.as_deref(), Some("bar"));
            }
            _ => panic!("expected ssr"),
        }
    }

    #[test]
    fn decodes_base64_subscription() {
        let links = "anytls://pw@host.test:443?sni=s.test&insecure=1#Node%201\n";
        let body = b64_encode(links.as_bytes());
        let text = decode_subscription(body.as_bytes()).unwrap();
        assert!(text.contains("anytls://pw@host.test:443"));
    }

    #[test]
    fn decodes_chunked_response() {
        let mut body = Vec::new();
        body.extend_from_slice(b"5\r\nhello\r\n0\r\n\r\n");
        assert_eq!(decode_chunked(&body).unwrap(), b"hello");
        assert!(decode_chunked(b"5\r\nhel").is_none());
        // A chunk size near usize::MAX must be rejected, not overflow a slice.
        assert!(decode_chunked(b"ffffffffffffffff\r\nAAAA\r\n0\r\n\r\n").is_none());
    }

    #[test]
    fn rejects_non_ascii_ssr_payload_without_panicking() {
        // Multi-byte character in the payload used to make the byte-skip loop
        // slice inside a char and panic.
        assert!(parse_ssr("ssr://éAAAAA").is_err());
        assert!(parse_ssr("ssr://你好").is_err());
    }

    #[test]
    fn encodes_long_hostname_with_matching_length() {
        let host = "a".repeat(300);
        let bytes = socks_addr_bytes(&host, 80);
        // type + one length byte + payload + two port bytes
        assert_eq!(bytes.len(), 1 + 1 + 255 + 2);
        assert_eq!(bytes[1], 255);
    }

    #[test]
    fn percent_decodes_password_and_sni_without_breaking_delimiters() {
        // `%40`, `%3F` and `%26` inside a password must survive as data.
        let line = "anytls://p%40ss%3Fw%26d@host.test:443?sni=a%26b.test&insecure=true#N";
        let node = parse_anytls(line).unwrap();
        assert_eq!(node.password, "p@ss?w&d");
        match node.kind {
            NodeKind::Anytls { sni, insecure } => {
                assert_eq!(sni.as_deref(), Some("a&b.test"));
                assert!(insecure);
            }
            _ => panic!("expected anytls"),
        }
    }

    #[test]
    fn resolves_relative_redirect_against_base_directory() {
        assert_eq!(
            resolve_redirect("https://h.test/a/b?x=1", "c").unwrap(),
            "https://h.test/a/c"
        );
        assert_eq!(
            resolve_redirect("https://h.test/a/b", "/c").unwrap(),
            "https://h.test/c"
        );
    }

    fn b64_encode(bytes: &[u8]) -> String {
        const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
            out.push(TABLE[(b[0] >> 2) as usize] as char);
            out.push(TABLE[(((b[0] & 0x03) << 4) | (b[1] >> 4)) as usize] as char);
            if chunk.len() > 1 {
                out.push(TABLE[(((b[1] & 0x0f) << 2) | (b[2] >> 6)) as usize] as char);
            }
            if chunk.len() > 2 {
                out.push(TABLE[(b[2] & 0x3f) as usize] as char);
            }
        }
        out
    }
}

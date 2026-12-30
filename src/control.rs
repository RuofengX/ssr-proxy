//! Local control API on 127.0.0.1:CONTROL_PORT (loopback only).
//!
//! - `GET /v1/stats` — favourites, pinned routes, last probe results.
//! - `POST /v1/favorites` — `{"patterns":[...], "nodes":[...]}` replace favourite selector.
//! - `POST /v1/test` — `{"targets":[...], "all_nodes":false}` probe nodes for targets now.
//! - `POST /v1/clear` — `{"target":"host:port"}` or `{}` drop pinned route(s).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::probe::{probe, Destination, ProbeResult, Scheme};
use crate::router::Router;

pub async fn serve(port: u16, router: Arc<Router>) -> Result<(), String> {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let listener = TcpListener::bind(addr)
        .await
        .map_err(|e| format!("bind control {addr}: {e}"))?;
    eprintln!("ssr-proxy: control API at http://{addr}");
    loop {
        let (stream, _) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(err) => {
                eprintln!("ssr-proxy: accept control failed: {err}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let router = Arc::clone(&router);
        tokio::spawn(async move {
            if let Err(err) = handle(stream, router).await {
                eprintln!("ssr-proxy: control request failed: {err}");
            }
        });
    }
}

/// Reads and writes on a control connection must not wait forever: a local
/// client that opens a socket and never sends leaves the task and its fd alive.
const IO_TIMEOUT: Duration = Duration::from_secs(10);
/// Largest request body accepted by the control API.
const MAX_BODY: usize = 1024 * 1024;

async fn handle(mut stream: TcpStream, router: Arc<Router>) -> Result<(), String> {
    let (method, path, body) = read_request(&mut stream).await?;
    let (status, payload) = match (method.as_str(), path.as_str()) {
        ("GET", "/v1/stats") => (200, stats(&router).await),
        ("POST", "/v1/favorites") => match set_favorites(&router, &body).await {
            Ok(value) => (200, value),
            Err(err) => (400, json!({"error": err})),
        },
        ("POST", "/v1/test") => match run_test(&router, &body).await {
            Ok(value) => (200, value),
            Err(err) => (400, json!({"error": err})),
        },
        ("POST", "/v1/clear") => match clear(&router, &body).await {
            Ok(value) => (200, value),
            Err(err) => (400, json!({"error": err})),
        },
        _ => (404, json!({"error": "not found"})),
    };
    let text = serde_json::to_string(&payload).unwrap_or_else(|_| "{}".to_string());
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        _ => "Not Found",
    };
    let response = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
        text.len()
    );
    tokio::time::timeout(IO_TIMEOUT, stream.write_all(response.as_bytes()))
        .await
        .map_err(|_| "write control response timeout".to_string())?
        .map_err(|e| format!("write control response: {e}"))?;
    Ok(())
}

async fn read_request(stream: &mut TcpStream) -> Result<(String, String, Vec<u8>), String> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end;
    loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos;
            break;
        }
        if buf.len() > 64 * 1024 {
            return Err("control header too large".to_string());
        }
        let n = tokio::time::timeout(IO_TIMEOUT, stream.read(&mut chunk))
            .await
            .map_err(|_| "read control request timeout".to_string())?
            .map_err(|e| format!("read control request: {e}"))?;
        if n == 0 {
            return Err("control client closed early".to_string());
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = head.split("\r\n");
    let first = lines.next().unwrap_or_default();
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or_default().to_string();
    let path = parts
        .next()
        .unwrap_or_default()
        .split('?')
        .next()
        .unwrap_or_default()
        .to_string();
    let mut content_length = 0usize;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("content-length") {
                content_length = value.trim().parse().unwrap_or(0);
            }
        }
    }
    if content_length > MAX_BODY {
        return Err(format!("control body too large: {content_length} > {MAX_BODY}"));
    }
    let mut body = buf[header_end + 4..].to_vec();
    while body.len() < content_length {
        let n = tokio::time::timeout(IO_TIMEOUT, stream.read(&mut chunk))
            .await
            .map_err(|_| "read control body timeout".to_string())?
            .map_err(|e| format!("read control body: {e}"))?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_length);
    Ok((method, path, body))
}

async fn stats(router: &Arc<Router>) -> Value {
    let catalog = router.catalog();
    let nodes: Vec<Value> = catalog
        .nodes()
        .iter()
        .map(|pool| {
            let info = pool.info();
            json!({
                "name": info.name,
                "favorite": pool.is_favorite(),
                "server": info.server,
                "port": info.port,
            })
        })
        .collect();
    let routes: Vec<Value> = router
        .snapshot()
        .await
        .into_iter()
        .map(|(target, route)| {
            let remaining = route
                .expires_at
                .saturating_duration_since(std::time::Instant::now());
            json!({
                "target": target,
                "node": route.node_name,
                "delay_ms": route.delay_ms,
                "expires_in_seconds": remaining.as_secs(),
            })
        })
        .collect();
    json!({
        "node_count": nodes.len(),
        "favorite_count": nodes.iter().filter(|n| n["favorite"] == true).count(),
        "nodes": nodes,
        "routes": routes,
    })
}

#[derive(Deserialize, Default)]
struct FavoritesRequest {
    #[serde(default)]
    patterns: Option<Vec<String>>,
    #[serde(default)]
    nodes: Option<Vec<String>>,
}

async fn set_favorites(router: &Arc<Router>, body: &[u8]) -> Result<Value, String> {
    let request: FavoritesRequest =
        serde_json::from_slice(body).map_err(|e| format!("bad JSON: {e}"))?;
    // Missing fields keep current values; empty arrays clear.
    let (patterns, names) = match (request.patterns, request.nodes) {
        (Some(patterns), Some(names)) => (patterns, names),
        (Some(patterns), None) => (patterns, Vec::new()),
        (None, Some(names)) => (router.catalog().favorite_patterns(), names),
        (None, None) => (
            router.catalog().favorite_patterns(),
            router.catalog().favorite_names(),
        ),
    };
    router
        .catalog()
        .set_favorites(patterns.clone(), names.clone())
        .map_err(|e| e.to_string())?;
    let favorites: Vec<String> = router
        .catalog()
        .favorites()
        .iter()
        .map(|pool| pool.info().name.clone())
        .collect();
    Ok(json!({
        "patterns": patterns,
        "nodes": names,
        "favorites": favorites,
    }))
}

#[derive(Deserialize, Default)]
struct TestRequest {
    #[serde(default)]
    targets: Vec<String>,
    #[serde(default)]
    all_nodes: bool,
    #[serde(default)]
    timeout_ms: Option<u64>,
}

async fn run_test(router: &Arc<Router>, body: &[u8]) -> Result<Value, String> {
    let request: TestRequest =
        serde_json::from_slice(body).map_err(|e| format!("bad JSON: {e}"))?;
    if request.targets.is_empty() {
        return Err("targets is required".to_string());
    }
    if request.targets.len() > 8 {
        return Err("at most 8 targets per test".to_string());
    }
    let timeout = request
        .timeout_ms
        .map(Duration::from_millis)
        .unwrap_or(router.config().probe_timeout)
        .clamp(Duration::from_millis(200), Duration::from_secs(30));
    let mut dests = Vec::new();
    for target in &request.targets {
        let dest = parse_target(target)?;
        dests.push(dest);
    }
    let nodes = if request.all_nodes {
        router.catalog().nodes()
    } else {
        let favorites = router.catalog().favorites();
        if favorites.is_empty() {
            router.catalog().nodes()
        } else {
            favorites
        }
    };
    let mut results = Vec::new();
    for dest in &dests {
        let mut rows = Vec::new();
        for node in &nodes {
            let name = node.info().name.clone();
            let outcome = probe(node, dest, timeout).await;
            rows.push(match outcome {
                Ok(delay_ms) => ProbeResult {
                    node_index: node.index(),
                    node_name: name,
                    ok: true,
                    delay_ms: Some(delay_ms),
                    error: None,
                },
                Err(error) => ProbeResult {
                    node_index: node.index(),
                    node_name: name,
                    ok: false,
                    delay_ms: None,
                    error: Some(error),
                },
            });
        }
        let best = rows
            .iter()
            .filter(|r| r.ok)
            .min_by_key(|r| (r.delay_ms.unwrap_or(u64::MAX), r.node_index));
        let rows_json: Vec<Value> = rows
            .iter()
            .map(|r| {
                json!({
                    "node": r.node_name,
                    "ok": r.ok,
                    "delay_ms": r.delay_ms,
                    "error": r.error,
                })
            })
            .collect();
        results.push(json!({
            "target": dest.key(),
            "best": best.map(|r| r.node_name.clone()),
            "best_delay_ms": best.and_then(|r| r.delay_ms),
            "nodes": rows_json,
        }));
    }
    Ok(json!({"results": results}))
}

fn parse_target(target: &str) -> Result<Destination, String> {
    let target = target.trim();
    if target.is_empty() {
        return Err("empty target".to_string());
    }
    if target.contains("://") {
        Destination::parse(target, 443, Scheme::Https)
    } else if target.contains(':') {
        // host:port
        Destination::parse(target, 443, Scheme::Https)
    } else {
        // bare domain or IP: HTTPS root request, matching the README.
        Destination::parse(&format!("https://{target}/"), 443, Scheme::Https)
    }
}

#[derive(Deserialize, Default)]
struct ClearRequest {
    #[serde(default)]
    target: Option<String>,
}

async fn clear(router: &Arc<Router>, body: &[u8]) -> Result<Value, String> {
    let request: ClearRequest = if body.is_empty() {
        ClearRequest::default()
    } else {
        serde_json::from_slice(body).map_err(|e| format!("bad JSON: {e}"))?
    };
    match request.target {
        Some(target) => {
            let key = parse_target(&target)?.key();
            router.clear_route(&key).await;
            Ok(json!({"cleared": key}))
        }
        None => {
            let keys: Vec<String> = router
                .snapshot()
                .await
                .into_iter()
                .map(|(key, _)| key)
                .collect();
            for key in &keys {
                router.clear_route(key).await;
            }
            Ok(json!({"cleared": keys}))
        }
    }
}

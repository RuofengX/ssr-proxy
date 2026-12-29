use crate::controller::{json_quote, parse_json, Json};
use crate::scheduler::target_url;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc::{Sender, SyncSender};
use std::thread;
use std::time::Duration;

#[derive(Debug)]
pub struct TestRequest {
    pub targets: Vec<String>,
    pub target_set: Option<String>,
}

#[derive(Debug)]
pub enum ControlRequest {
    Test(TestRequest, SyncSender<(u16, String)>),
    Stats(SyncSender<String>),
}

pub fn spawn(port: u16, sender: Sender<ControlRequest>) -> Result<(), String> {
    let listener = TcpListener::bind(("127.0.0.1", port))
        .map_err(|e| format!("bind control API at 127.0.0.1:{port}: {e}"))?;
    thread::spawn(move || {
        for stream in listener.incoming() {
            match stream {
                Ok(stream) => {
                    let sender = sender.clone();
                    thread::spawn(move || handle(stream, sender));
                }
                Err(err) => eprintln!("ssr-proxy: control API accept failed: {err}"),
            }
        }
    });
    eprintln!("ssr-proxy: control API at http://127.0.0.1:{port}");
    Ok(())
}

fn handle(mut stream: TcpStream, sender: Sender<ControlRequest>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let response = match read_request(&mut stream) {
        Ok((method, path, body)) => match (method.as_str(), path.as_str()) {
            ("POST", "/v1/test") => match parse_test_request(&body) {
                Ok(request) => {
                    let (respond, response) = std::sync::mpsc::sync_channel(1);
                    if sender.send(ControlRequest::Test(request, respond)).is_err() {
                        text_response(503, "{\"error\":\"scheduler is unavailable\"}")
                    } else {
                        match response.recv() {
                            Ok((status, body)) => text_response(status, &body),
                            Err(_) => text_response(503, "{\"error\":\"scheduler stopped\"}"),
                        }
                    }
                }
                Err(err) => text_response(400, &format!("{{\"error\":{}}}", json_quote(&err))),
            },
            ("GET", "/v1/stats") => {
                let (respond, response) = std::sync::mpsc::sync_channel(1);
                if sender.send(ControlRequest::Stats(respond)).is_err() {
                    text_response(503, "{\"error\":\"scheduler is unavailable\"}")
                } else {
                    match response.recv() {
                        Ok(body) => text_response(200, &body),
                        Err(_) => text_response(503, "{\"error\":\"scheduler stopped\"}"),
                    }
                }
            }
            _ => text_response(404, "{\"error\":\"not found\"}"),
        },
        Err(err) => text_response(400, &format!("{{\"error\":{}}}", json_quote(&err))),
    };
    let _ = stream.write_all(response.as_bytes());
}

fn read_request(stream: &mut TcpStream) -> Result<(String, String, String), String> {
    const MAX_REQUEST: usize = 64 * 1024;
    let mut data = Vec::new();
    let mut buffer = [0u8; 4096];
    let header_end = loop {
        if let Some(position) = data.windows(4).position(|part| part == b"\r\n\r\n") {
            break position;
        }
        if data.len() >= MAX_REQUEST {
            return Err("control request is too large".to_string());
        }
        let count = stream
            .read(&mut buffer)
            .map_err(|e| format!("read control request: {e}"))?;
        if count == 0 {
            return Err("truncated control request".to_string());
        }
        data.extend_from_slice(&buffer[..count]);
    };
    let headers = String::from_utf8_lossy(&data[..header_end]);
    let mut lines = headers.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let path = parts.next().unwrap_or("").to_string();
    if parts.next() != Some("HTTP/1.1") {
        return Err("control API requires HTTP/1.1".to_string());
    }
    let content_length = lines
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .map(|(_, value)| value.trim().parse::<usize>())
        .transpose()
        .map_err(|_| "invalid Content-Length".to_string())?
        .unwrap_or(0);
    if content_length > MAX_REQUEST {
        return Err("control request body is too large".to_string());
    }
    let body_start = header_end + 4;
    while data.len() < body_start + content_length {
        let count = stream
            .read(&mut buffer)
            .map_err(|e| format!("read control request body: {e}"))?;
        if count == 0 {
            return Err("truncated control request body".to_string());
        }
        data.extend_from_slice(&buffer[..count]);
    }
    let body = String::from_utf8(data[body_start..body_start + content_length].to_vec())
        .map_err(|_| "control request body is not UTF-8".to_string())?;
    Ok((method, path, body))
}

fn parse_test_request(body: &str) -> Result<TestRequest, String> {
    let json = parse_json(body)?;
    let object = json.object()?;
    let mut targets = Vec::new();
    let mut target_set = None;
    if let Some(value) = object.get("targets") {
        append_targets(value, &mut targets)?;
    }
    if let Some(value) = object.get("target_set") {
        match value {
            Json::String(name) => target_set = Some(name.clone()),
            Json::Object(set) => {
                if let Some(name) = set.get("name") {
                    target_set = Some(name.string()?.to_string());
                }
                if let Some(values) = set.get("targets") {
                    append_targets(values, &mut targets)?;
                }
            }
            _ => return Err("target_set must be a string or an object".to_string()),
        }
    }
    targets.sort();
    targets.dedup();
    if targets.len() > 16 {
        return Err("at most 16 targets are allowed".to_string());
    }
    Ok(TestRequest {
        targets,
        target_set,
    })
}

fn append_targets(value: &Json, targets: &mut Vec<String>) -> Result<(), String> {
    for value in value.array()? {
        let target = value.string()?.trim();
        if target.is_empty() || target.chars().any(char::is_whitespace) {
            return Err("targets must contain non-empty URLs or domains".to_string());
        }
        if target.contains("://")
            && !target.starts_with("http://")
            && !target.starts_with("https://")
        {
            return Err("only HTTP and HTTPS targets are supported".to_string());
        }
        let target = target_url(target);
        if !target.starts_with("http://") && !target.starts_with("https://") {
            return Err("only HTTP and HTTPS targets are supported".to_string());
        }
        targets.push(target);
    }
    Ok(())
}

fn text_response(status: u16, body: &str) -> String {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        _ => "Service Unavailable",
    };
    format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_targets_and_optional_set() {
        let request = parse_test_request(
            r#"{"targets":["example.com"],"target_set":{"name":"work","targets":["https://example.org/a"]}}"#,
        )
        .unwrap();
        assert_eq!(request.target_set.as_deref(), Some("work"));
        assert_eq!(
            request.targets,
            vec!["https://example.com/", "https://example.org/a"]
        );
    }

    #[test]
    fn empty_targets_mean_connection_stats() {
        let request = parse_test_request("{}").unwrap();
        assert!(request.targets.is_empty());
    }
}

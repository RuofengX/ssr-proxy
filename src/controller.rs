use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::thread;
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct ConnectionTarget {
    pub domain: Option<String>,
    pub target: String,
}

#[derive(Debug, Clone)]
pub struct Controller {
    address: String,
    timeout: Duration,
}

impl Controller {
    pub fn new(port: u16, timeout: Duration) -> Self {
        Self {
            address: format!("127.0.0.1:{port}"),
            timeout,
        }
    }

    pub fn version(&self) -> Result<(), String> {
        self.request("GET", "/version", None).map(|_| ())
    }

    pub fn wait_ready(&self) -> Result<(), String> {
        let mut last_error = String::new();
        for _ in 0..50 {
            match self.request("GET", "/version", None) {
                Ok(_) => return Ok(()),
                Err(err) => last_error = err,
            }
            thread::sleep(Duration::from_millis(100));
        }
        Err(format!("mihomo controller is not ready: {last_error}"))
    }

    pub fn delay(&self, node: &str, url: &str, timeout_ms: u64) -> Result<u64, String> {
        let path = format!(
            "/proxies/{}/delay?url={}&timeout={timeout_ms}",
            url_encode(node),
            url_encode(url)
        );
        let body = self.request("GET", &path, None)?;
        let json = parse_json(&body)?;
        json.object()?
            .get("delay")
            .ok_or_else(|| "delay response has no delay field".to_string())?
            .number()
    }

    pub fn connections(&self) -> Result<Vec<ConnectionTarget>, String> {
        let body = self.request("GET", "/connections", None)?;
        let json = parse_json(&body)?;
        let connections = json
            .object()?
            .get("connections")
            .ok_or_else(|| "connections response has no connections field".to_string())?
            .array()?;
        let mut targets = Vec::new();
        for connection in connections {
            let Ok(connection) = connection.object() else {
                continue;
            };
            let Some(metadata) = connection.get("metadata").and_then(|v| v.object().ok()) else {
                continue;
            };
            let host = metadata
                .get("host")
                .and_then(|v| v.string().ok())
                .map(clean_host)
                .unwrap_or_default();
            let ip = metadata
                .get("destinationIP")
                .and_then(|v| v.string().ok())
                .map(clean_host)
                .unwrap_or_default();
            let (domain, target) = if host.is_empty() {
                (None, ip)
            } else {
                (Some(host.clone()), host)
            };
            if !target.is_empty() {
                targets.push(ConnectionTarget { domain, target });
            }
        }
        Ok(targets)
    }

    pub fn select(&self, group: &str, node: &str) -> Result<(), String> {
        let body = format!("{{\"name\":{}}}", json_quote(node));
        self.request(
            "PUT",
            &format!("/proxies/{}", url_encode(group)),
            Some(&body),
        )?;
        Ok(())
    }

    pub fn reload(&self, config: &Path) -> Result<(), String> {
        let body = format!("{{\"path\":{}}}", json_quote(&config.to_string_lossy()));
        self.request("PUT", "/configs?force=true", Some(&body))?;
        Ok(())
    }

    fn request(&self, method: &str, path: &str, body: Option<&str>) -> Result<String, String> {
        let mut stream = TcpStream::connect(&self.address)
            .map_err(|e| format!("connect to mihomo controller: {e}"))?;
        stream
            .set_read_timeout(Some(self.timeout))
            .map_err(|e| format!("set controller read timeout: {e}"))?;
        stream
            .set_write_timeout(Some(self.timeout))
            .map_err(|e| format!("set controller write timeout: {e}"))?;
        let body = body.unwrap_or("");
        let request = format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nAccept: application/json\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream
            .write_all(request.as_bytes())
            .map_err(|e| format!("write controller request: {e}"))?;
        let mut response = Vec::new();
        stream
            .read_to_end(&mut response)
            .map_err(|e| format!("read controller response: {e}"))?;
        parse_http_response(&response)
    }
}

fn clean_host(value: &str) -> String {
    value.trim().trim_end_matches('.').to_lowercase()
}

fn parse_http_response(response: &[u8]) -> Result<String, String> {
    let header_end = find_bytes(response, b"\r\n\r\n")
        .ok_or_else(|| "invalid controller HTTP response".to_string())?;
    let header = String::from_utf8_lossy(&response[..header_end]);
    let mut lines = header.split("\r\n");
    let status = lines
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| "controller response has no HTTP status".to_string())?;
    if !(200..300).contains(&status) {
        return Err(format!("mihomo controller returned HTTP {status}"));
    }
    let chunked = lines.any(|line| {
        line.split_once(':').is_some_and(|(name, value)| {
            name.eq_ignore_ascii_case("transfer-encoding")
                && value.trim().eq_ignore_ascii_case("chunked")
        })
    });
    let body = &response[header_end + 4..];
    if chunked {
        decode_chunked(body)
    } else {
        String::from_utf8(body.to_vec()).map_err(|_| "controller response is not UTF-8".to_string())
    }
}

fn decode_chunked(mut input: &[u8]) -> Result<String, String> {
    let mut output = Vec::new();
    loop {
        let end = find_bytes(input, b"\r\n")
            .ok_or_else(|| "invalid chunked controller response".to_string())?;
        let size_text = String::from_utf8_lossy(&input[..end]);
        let size = usize::from_str_radix(size_text.split(';').next().unwrap_or("").trim(), 16)
            .map_err(|_| "invalid chunk size in controller response".to_string())?;
        input = &input[end + 2..];
        if size == 0 {
            break;
        }
        if input.len() < size + 2 {
            return Err("truncated chunked controller response".to_string());
        }
        output.extend_from_slice(&input[..size]);
        input = &input[size + 2..];
    }
    String::from_utf8(output).map_err(|_| "controller response is not UTF-8".to_string())
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|part| part == needle)
}

pub fn url_encode(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

pub fn json_quote(value: &str) -> String {
    let mut out = String::from("\"");
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04X}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[derive(Debug)]
pub(crate) enum Json {
    Null,
    Bool,
    Number(u64),
    String(String),
    Array(Vec<Json>),
    Object(BTreeMap<String, Json>),
}

impl Json {
    pub(crate) fn object(&self) -> Result<&BTreeMap<String, Json>, String> {
        match self {
            Json::Object(value) => Ok(value),
            _ => Err("expected a JSON object".to_string()),
        }
    }

    pub(crate) fn array(&self) -> Result<&[Json], String> {
        match self {
            Json::Array(value) => Ok(value),
            _ => Err("expected a JSON array".to_string()),
        }
    }

    pub(crate) fn string(&self) -> Result<&str, String> {
        match self {
            Json::String(value) => Ok(value),
            _ => Err("expected a JSON string".to_string()),
        }
    }

    pub(crate) fn number(&self) -> Result<u64, String> {
        match self {
            Json::Number(value) => Ok(*value),
            _ => Err("expected a JSON number".to_string()),
        }
    }
}

pub(crate) fn parse_json(input: &str) -> Result<Json, String> {
    let mut parser = JsonParser {
        bytes: input.as_bytes(),
        position: 0,
    };
    let value = parser.value(0)?;
    parser.whitespace();
    if parser.position != parser.bytes.len() {
        return Err("trailing data in controller JSON".to_string());
    }
    Ok(value)
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl JsonParser<'_> {
    fn value(&mut self, depth: usize) -> Result<Json, String> {
        if depth > 64 {
            return Err("controller JSON is too deep".to_string());
        }
        self.whitespace();
        match self.peek() {
            Some(b'n') => {
                self.literal(b"null")?;
                Ok(Json::Null)
            }
            Some(b't') => {
                self.literal(b"true")?;
                Ok(Json::Bool)
            }
            Some(b'f') => {
                self.literal(b"false")?;
                Ok(Json::Bool)
            }
            Some(b'"') => self.string().map(Json::String),
            Some(b'[') => self.array(depth + 1),
            Some(b'{') => self.object(depth + 1),
            Some(b'-' | b'0'..=b'9') => self.number(),
            _ => Err("invalid value in controller JSON".to_string()),
        }
    }

    fn array(&mut self, depth: usize) -> Result<Json, String> {
        self.position += 1;
        let mut values = Vec::new();
        loop {
            self.whitespace();
            if self.take(b']') {
                break;
            }
            if !values.is_empty() {
                if !self.take(b',') {
                    return Err("expected a comma in JSON array".to_string());
                }
                self.whitespace();
            }
            values.push(self.value(depth)?);
        }
        Ok(Json::Array(values))
    }

    fn object(&mut self, depth: usize) -> Result<Json, String> {
        self.position += 1;
        let mut values = BTreeMap::new();
        loop {
            self.whitespace();
            if self.take(b'}') {
                break;
            }
            if !values.is_empty() {
                if !self.take(b',') {
                    return Err("expected a comma in JSON object".to_string());
                }
                self.whitespace();
            }
            let key = self.string()?;
            self.whitespace();
            if !self.take(b':') {
                return Err("expected a colon in JSON object".to_string());
            }
            values.insert(key, self.value(depth)?);
        }
        Ok(Json::Object(values))
    }

    fn string(&mut self) -> Result<String, String> {
        if !self.take(b'"') {
            return Err("expected a JSON string".to_string());
        }
        let mut out = String::new();
        while let Some(byte) = self.peek() {
            self.position += 1;
            match byte {
                b'"' => return Ok(out),
                b'\\' => {
                    let escaped = self
                        .peek()
                        .ok_or_else(|| "truncated JSON escape".to_string())?;
                    self.position += 1;
                    match escaped {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.hex4()?;
                            out.push(char::from_u32(code).unwrap_or('\u{FFFD}'));
                        }
                        _ => return Err("invalid JSON string escape".to_string()),
                    }
                }
                0..=31 => return Err("control byte in JSON string".to_string()),
                _ => {
                    self.position -= 1;
                    let remaining = std::str::from_utf8(&self.bytes[self.position..])
                        .map_err(|_| "invalid UTF-8 in JSON string".to_string())?;
                    let ch = remaining
                        .chars()
                        .next()
                        .ok_or_else(|| "truncated JSON string".to_string())?;
                    out.push(ch);
                    self.position += ch.len_utf8();
                }
            }
        }
        Err("unterminated JSON string".to_string())
    }

    fn hex4(&mut self) -> Result<u32, String> {
        if self.position + 4 > self.bytes.len() {
            return Err("truncated JSON Unicode escape".to_string());
        }
        let mut value = 0u32;
        for byte in &self.bytes[self.position..self.position + 4] {
            value = value * 16
                + match byte {
                    b'0'..=b'9' => u32::from(byte - b'0'),
                    b'a'..=b'f' => u32::from(byte - b'a' + 10),
                    b'A'..=b'F' => u32::from(byte - b'A' + 10),
                    _ => return Err("invalid JSON Unicode escape".to_string()),
                };
        }
        self.position += 4;
        Ok(value)
    }

    fn number(&mut self) -> Result<Json, String> {
        let start = self.position;
        while self
            .peek()
            .is_some_and(|b| matches!(b, b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9'))
        {
            self.position += 1;
        }
        let text = std::str::from_utf8(&self.bytes[start..self.position])
            .map_err(|_| "invalid JSON number".to_string())?;
        let integer = text
            .split(['.', 'e', 'E'])
            .next()
            .unwrap_or(text)
            .parse::<u64>()
            .map_err(|_| "expected a non-negative JSON integer".to_string())?;
        Ok(Json::Number(integer))
    }

    fn literal(&mut self, literal: &[u8]) -> Result<(), String> {
        if self.bytes.get(self.position..self.position + literal.len()) == Some(literal) {
            self.position += literal.len();
            Ok(())
        } else {
            Err("invalid JSON literal".to_string())
        }
    }

    fn whitespace(&mut self) {
        while self.peek().is_some_and(|b| b.is_ascii_whitespace()) {
            self.position += 1;
        }
    }

    fn take(&mut self, byte: u8) -> bool {
        if self.peek() == Some(byte) {
            self.position += 1;
            true
        } else {
            false
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.position).copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_connection_targets() {
        let input = r#"{"connections":[{"metadata":{"host":"Example.COM.","destinationIP":"1.2.3.4"}},{"metadata":{"host":"","destinationIP":"2001:db8::1"}}]}"#;
        let json = parse_json(input).unwrap();
        let connections = json.object().unwrap()["connections"].array().unwrap();
        assert_eq!(connections.len(), 2);
        assert_eq!(
            connections[0].object().unwrap()["metadata"]
                .object()
                .unwrap()["host"]
                .string()
                .unwrap(),
            "Example.COM."
        );
    }

    #[test]
    fn decodes_chunked_response() {
        let response =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\ntest\r\n0\r\n\r\n";
        assert_eq!(parse_http_response(response).unwrap(), "test");
    }

    #[test]
    fn quotes_and_encodes_unicode() {
        assert_eq!(json_quote("a\"b\n"), "\"a\\\"b\\n\"");
        assert_eq!(url_encode("节点 a"), "%E8%8A%82%E7%82%B9%20a");
    }
}

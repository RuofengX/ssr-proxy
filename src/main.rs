mod control;
mod controller;
mod prober;
mod scheduler;

use control::ControlRequest;
use controller::Controller;
use scheduler::Scheduler;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

const DEFAULT_PORT: u16 = 7890;
const DEFAULT_REFRESH_MINUTES: u64 = 360;

#[derive(Debug, Clone)]
struct ConfigOptions {
    port: u16,
    allow_lan: bool,
    use_geoip: bool,
    controller_port: u16,
    redir_port: u16,
    dns_port: u16,
    node_hosts: Vec<(String, String)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NodeKind {
    Ssr,
    Anytls,
}

#[derive(Debug, Clone)]
struct Node {
    name: String,
    kind: NodeKind,
    server: String,
    port: u16,
    cipher: String,
    password: String,
    obfs: String,
    protocol: String,
    obfs_param: Option<String>,
    protocol_param: Option<String>,
    sni: Option<String>,
    skip_cert_verify: bool,
}

fn main() {
    if let Err(err) = run() {
        eprintln!("ssr-proxy: {err}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let sub_url = env::var("SUB_URL")
        .map_err(|_| "SUB_URL is required (the SSR subscription URL)".to_string())?;
    if sub_url.trim().is_empty() {
        return Err("SUB_URL is empty".to_string());
    }

    let mut options = ConfigOptions {
        port: env_u16("PROXY_PORT", DEFAULT_PORT),
        allow_lan: env::var("ALLOW_LAN")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false),
        use_geoip: false,
        controller_port: env_u16("CONTROLLER_PORT", 9090),
        redir_port: env_u16("REDIR_PORT", 7892),
        dns_port: env_u16("DNS_PORT", 1053),
        node_hosts: parse_node_hosts(env::var("NODE_HOSTS").ok()),
    };
    let refresh_minutes = env_u64("REFRESH_MINUTES", DEFAULT_REFRESH_MINUTES);
    let probe_interval = env_u64("PROBE_INTERVAL_SECONDS", 60);
    let node_check_interval = env_u64("NODE_CHECK_INTERVAL_SECONDS", 15);
    let target_check_interval = env_u64("TARGET_CHECK_INTERVAL_SECONDS", 20);
    let connection_poll_interval = env_u64("CONNECTION_POLL_INTERVAL_SECONDS", 5);
    let domain_rotate_interval = env_u64("DOMAIN_ROTATE_INTERVAL_SECONDS", 60);
    let min_connections = env_u64("DOMAIN_STATS_MIN_CONNECTIONS", 5);
    let probe_timeout_ms = env_u64("PROBE_TIMEOUT_MS", 5000);
    let control_port = env_u16("CONTROL_PORT", 7893);
    let fast_probe_interval_ms = env_u64("FAST_PROBE_INTERVAL_MS", 2000).max(250);
    let fast_probe_timeout_ms = env::var("FAST_PROBE_TIMEOUT_MS")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(probe_timeout_ms.clamp(100, 3000));
    let probe_redundancy = env_u64("PROBE_REDUNDANCY", 3).clamp(1, 8) as u32;
    let fail_threshold = env_u64("FAIL_THRESHOLD", 2).clamp(1, 8) as u32;
    let probe_workers = env_u64("PROBE_WORKERS", 12).clamp(1, 32) as usize;
    let watchdog_interval_seconds = env_u64("WATCHDOG_INTERVAL_SECONDS", 5);

    let data_dir = env::var("DATA_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| default_data_dir());
    let run_dir = data_dir.join("run");
    fs::create_dir_all(&run_dir).map_err(|e| format!("create {}: {e}", run_dir.display()))?;
    let _ = fs::set_permissions(&run_dir, fs::Permissions::from_mode(0o700));

    let mihomo_bin = env::var("MIHOMO_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            let bundled = data_dir.join("bin/mihomo");
            if bundled.is_file() {
                bundled
            } else {
                PathBuf::from("mihomo")
            }
        });

    let geoip_path = run_dir.join("geoip.dat");
    options.use_geoip = fs::metadata(&geoip_path)
        .map(|m| m.is_file() && m.len() > 1_000_000)
        .unwrap_or(false);

    let config_path = run_dir.join("config.yaml");
    let excludes = exclude_keywords();
    let text = decode_subscription(&fetch_subscription(&sub_url)?)?;
    let mut nodes = parse_nodes(&text, &excludes);
    if nodes.is_empty() {
        return Err("no valid nodes in subscription".to_string());
    }

    let (default_nodes, europe_nodes) = route_nodes(&nodes);
    let candidates: Vec<String> = default_nodes.iter().map(|node| node.name.clone()).collect();
    let all_node_names: Vec<String> = nodes.iter().map(|node| node.name.clone()).collect();
    let has_exchange = !europe_nodes.is_empty();
    let controller = Controller::new(
        options.controller_port,
        scheduler::api_timeout(probe_timeout_ms),
    );
    let mut scheduler = Scheduler::new(
        controller,
        scheduler::SchedulerOptions {
            candidates,
            all_nodes: all_node_names,
            probe_urls: scheduler::probe_urls_from_env(env::var("PROBE_URLS").ok()),
            fast_timeout_ms: fast_probe_timeout_ms,
            slow_timeout_ms: probe_timeout_ms,
            fast_interval: Duration::from_millis(fast_probe_interval_ms),
            probe_redundancy,
            fail_threshold,
            workers: probe_workers,
            min_connections,
            node_check_interval: seconds_option(node_check_interval),
            target_check_interval: seconds_option(target_check_interval),
            active_probe_interval: seconds_option(probe_interval),
            has_exchange,
        },
    );

    let mut config = render_config(&nodes, &options, &[]);
    write_private(&config_path, config.as_bytes())?;
    let mut child = spawn_mihomo(&mihomo_bin, &run_dir, &config_path)?;
    scheduler.controller().wait_ready()?;
    scheduler.after_reload();

    let (control_sender, control_receiver) = mpsc::channel();
    if control_port != 0 {
        control::spawn(control_port, control_sender)?;
    }

    eprintln!(
        "ssr-proxy: {} nodes, mixed HTTP/SOCKS proxy at 127.0.0.1:{}, geoip={}, refresh={} min, probe_workers={}, redundancy={}, fast_interval={}ms",
        nodes.len(),
        options.port,
        options.use_geoip,
        refresh_minutes,
        probe_workers,
        probe_redundancy,
        fast_probe_interval_ms
    );

    let refresh = seconds_option(refresh_minutes.saturating_mul(60));
    let connection_poll_interval = seconds_option(connection_poll_interval);
    let watchdog_interval = seconds_option(watchdog_interval_seconds);
    let (refresh_sender, refresh_receiver) = mpsc::channel::<Result<Vec<Node>, String>>();
    let mut refresh_in_flight = false;
    let (watchdog_sender, watchdog_receiver) = mpsc::channel::<Result<(), String>>();
    if let Some(interval) = watchdog_interval {
        let watchdog_controller =
            Controller::new(options.controller_port, Duration::from_secs(3));
        thread::spawn(move || loop {
            thread::sleep(interval);
            let result = watchdog_controller.version();
            if watchdog_sender.send(result).is_err() {
                break;
            }
        });
    }
    let mut watchdog_failures = 0u32;
    let mut last_refresh = Instant::now();
    let mut last_connection_poll = Instant::now();
    let mut last_domain_reload: Option<Instant> = None;

    loop {
        if let Some(status) = child
            .try_wait()
            .map_err(|e| format!("wait for mihomo: {e}"))?
        {
            return Err(format!("mihomo exited with {status}"));
        }

        while let Ok(result) = watchdog_receiver.try_recv() {
            match result {
                Ok(()) => watchdog_failures = 0,
                Err(err) => {
                    watchdog_failures += 1;
                    eprintln!(
                        "ssr-proxy: mihomo controller watchdog probe failed ({watchdog_failures}): {err}"
                    );
                    if watchdog_failures >= 2 {
                        watchdog_failures = 0;
                        eprintln!("ssr-proxy: mihomo is unresponsive, restarting mihomo");
                        let _ = child.kill();
                        let _ = child.wait();
                        scheduler.reset_pending();
                        child = spawn_mihomo(&mihomo_bin, &run_dir, &config_path)?;
                        scheduler.controller().wait_ready()?;
                        scheduler.after_reload();
                    }
                }
            }
        }

        while let Ok(result) = refresh_receiver.try_recv() {
            refresh_in_flight = false;
            match result {
                Ok(new_nodes) => {
                    let new_config =
                        render_config(&new_nodes, &options, &scheduler.domain_names());
                    if new_config != config {
                        eprintln!("ssr-proxy: subscription changed, reloading mihomo");
                        write_private(&config_path, new_config.as_bytes())?;
                        if let Err(err) = scheduler.controller().reload(&config_path) {
                            eprintln!(
                                "ssr-proxy: subscription reload failed, restarting mihomo: {err}"
                            );
                            let _ = child.kill();
                            let _ = child.wait();
                            scheduler.reset_pending();
                            child = spawn_mihomo(&mihomo_bin, &run_dir, &config_path)?;
                            scheduler.controller().wait_ready()?;
                        }
                        let (default_nodes, _) = route_nodes(&new_nodes);
                        scheduler.set_nodes(
                            default_nodes.iter().map(|node| node.name.clone()).collect(),
                            new_nodes.iter().map(|node| node.name.clone()).collect(),
                        );
                        nodes = new_nodes;
                        config = new_config;
                        scheduler.after_reload();
                    } else {
                        eprintln!("ssr-proxy: subscription unchanged");
                    }
                }
                Err(err) => {
                    eprintln!("ssr-proxy: refresh failed, keep current nodes: {err}");
                }
            }
        }

        scheduler.tick();

        while let Ok(request) = control_receiver.try_recv() {
            match request {
                ControlRequest::Test(mut request, respond) => {
                    let source = if request.targets.is_empty() {
                        request.targets = scheduler.frequent_targets();
                        "connection-stats"
                    } else {
                        "request"
                    };
                    if request.targets.is_empty() {
                        let _ = respond.send((
                            400,
                            "{\"error\":\"no targets and no frequent connection targets\"}"
                                .to_string(),
                        ));
                    } else {
                        scheduler.start_test(
                            request.targets,
                            request.target_set,
                            source,
                            respond,
                        );
                    }
                }
                ControlRequest::Stats(respond) => {
                    let _ = respond.send(scheduler.stats_json());
                }
            }
        }

        if due(last_connection_poll, connection_poll_interval) {
            last_connection_poll = Instant::now();
            if let Err(err) = scheduler.poll_connections() {
                eprintln!("ssr-proxy: connection sampling failed: {err}");
            }
        }

        if scheduler.config_dirty()
            && last_domain_reload
                .is_none_or(|last| last.elapsed() >= Duration::from_secs(domain_rotate_interval))
        {
            last_domain_reload = Some(Instant::now());
            let new_config = render_config(&nodes, &options, &scheduler.domain_names());
            write_private(&config_path, new_config.as_bytes())?;
            if let Err(err) = scheduler.controller().reload(&config_path) {
                eprintln!("ssr-proxy: hot reload failed, restarting mihomo: {err}");
                let _ = child.kill();
                let _ = child.wait();
                scheduler.reset_pending();
                child = spawn_mihomo(&mihomo_bin, &run_dir, &config_path)?;
                scheduler.controller().wait_ready()?;
            }
            config = new_config;
            scheduler.after_reload();
        }

        if due(last_refresh, refresh) && !refresh_in_flight {
            last_refresh = Instant::now();
            refresh_in_flight = true;
            let sender = refresh_sender.clone();
            let sub_url = sub_url.clone();
            let excludes = excludes.clone();
            thread::spawn(move || {
                let result = fetch_subscription_nodes(&sub_url, &excludes);
                let _ = sender.send(result);
            });
        }

        thread::sleep(Duration::from_millis(100));
    }
}

fn env_u16(name: &str, default: u16) -> u16 {
    env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn env_u64(name: &str, default: u64) -> u64 {
    env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn seconds_option(seconds: u64) -> Option<Duration> {
    (seconds != 0).then_some(Duration::from_secs(seconds))
}

fn due(last: Instant, interval: Option<Duration>) -> bool {
    interval.is_some_and(|interval| last.elapsed() >= interval)
}

fn default_data_dir() -> PathBuf {
    if let Ok(xdg) = env::var("XDG_DATA_HOME") {
        if !xdg.is_empty() {
            return PathBuf::from(xdg).join("ssr-proxy");
        }
    }
    let home = env::var("HOME").unwrap_or_else(|_| ".".to_string());
    PathBuf::from(home).join(".local/share/ssr-proxy")
}

fn fetch_subscription(url: &str) -> Result<Vec<u8>, String> {
    let output = Command::new("curl")
        .args([
            "-fsSL",
            "--compressed",
            "--max-time",
            "30",
            "--retry",
            "2",
            "--retry-delay",
            "1",
            "--user-agent",
            "clash-verge/v2.2.0",
            url,
        ])
        .output()
        .map_err(|e| format!("run curl: {e}"))?;

    if !output.status.success() {
        return Err(format!("curl failed with {}", output.status));
    }
    Ok(output.stdout)
}

// 订阅有两种形态：旧版是 ssr:// 链接列表，新版是逐行 `ssr:` / `anytls:` 负载。
fn looks_like_subscription(text: &str) -> bool {
    text.lines().any(|line| {
        let line = line.trim();
        line.starts_with("ssr://") || line.starts_with("ssr:") || line.starts_with("anytls:")
    })
}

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

fn exclude_keywords() -> Vec<String> {
    let raw = env::var("EXCLUDE_KEYWORDS")
        .unwrap_or_else(|_| "官网地址,剩余流量,套餐时间,应急,倍率:10,game".to_string());
    raw.split(',')
        .map(|part| part.trim().to_lowercase())
        .filter(|part| !part.is_empty())
        .collect()
}

fn parse_nodes(text: &str, excludes: &[String]) -> Vec<Node> {
    let mut nodes = Vec::new();
    let mut skipped = 0usize;
    let mut filtered = 0usize;

    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        let parsed = if line.starts_with("ssr://") || line.starts_with("ssr:") {
            Some(parse_ssr(line))
        } else if line.starts_with("anytls:") {
            Some(parse_anytls(line))
        } else {
            None
        };
        let Some(parsed) = parsed else { continue };
        match parsed {
            Ok(mut node) => {
                let fallback = format!("{}:{}", node.server, node.port);
                if node.name.trim().is_empty() {
                    node.name = fallback;
                }
                let haystack = node.name.to_lowercase();
                if excludes.iter().any(|keyword| haystack.contains(keyword)) {
                    filtered += 1;
                    continue;
                }
                node.name = format!("{:03} {}", nodes.len() + 1, node.name);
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
        eprintln!("ssr-proxy: skipped {skipped} invalid ssr links in total");
    }
    if filtered > 0 {
        eprintln!("ssr-proxy: filtered {filtered} non-proxy or metered nodes");
    }
    nodes
}

fn parse_ssr(line: &str) -> Result<Node, String> {
    let payload = line
        .strip_prefix("ssr://")
        .or_else(|| line.strip_prefix("ssr:"))
        .ok_or_else(|| "not an ssr link".to_string())?;
    // 新版订阅的 ssr: 负载前有两个填充字符，按偏移逐个尝试解码。
    let mut last_err = "ssr payload is not UTF-8".to_string();
    for skip in 0..=4usize {
        if skip >= payload.len() {
            break;
        }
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

fn parse_ssr_raw(raw: &str) -> Result<Node, String> {
    let (main, query) = match raw.split_once("/?") {
        Some((main, query)) => (main, query),
        None => match raw.split_once('?') {
            Some((main, query)) => (main, query),
            None => (raw, ""),
        },
    };

    // Split from the right so an IPv6 server address keeps its colons.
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

    Ok(Node {
        name,
        kind: NodeKind::Ssr,
        server: server.to_string(),
        port,
        cipher,
        password,
        obfs,
        protocol,
        obfs_param,
        protocol_param,
        sni: None,
        skip_cert_verify: false,
    })
}

// 新版订阅的 anytls 行：`anytls:` + 百分号编码的 `//userinfo@host:port?sni=..&insecure=1#名称`。
fn parse_anytls(line: &str) -> Result<Node, String> {
    let payload = line
        .strip_prefix("anytls:")
        .ok_or_else(|| "not an anytls link".to_string())?;
    let (main_raw, name_raw) = match payload.split_once('#') {
        Some((main, frag)) => (main, Some(frag)),
        None => (payload, None),
    };
    let main = percent_decode(main_raw);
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
    let host = host.trim();
    if host.is_empty() || userinfo.is_empty() {
        return Err("anytls link missing host or password".to_string());
    }

    let mut sni = None;
    let mut skip_cert_verify = false;
    for pair in query.split('&') {
        let Some((key, value)) = pair.split_once('=') else {
            continue;
        };
        let value = percent_decode(value);
        match key {
            "sni" if !value.is_empty() => sni = Some(value),
            "insecure" => skip_cert_verify = value == "1" || value.eq_ignore_ascii_case("true"),
            _ => {}
        }
    }

    let name = name_raw
        .map(percent_decode)
        .unwrap_or_default()
        .trim()
        .to_string();

    Ok(Node {
        name,
        kind: NodeKind::Anytls,
        server: host.to_string(),
        port,
        cipher: String::new(),
        password: userinfo.to_string(),
        obfs: String::new(),
        protocol: String::new(),
        obfs_param: None,
        protocol_param: None,
        sni,
        skip_cert_verify,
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

fn yaml_quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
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

fn parse_node_hosts(raw: Option<String>) -> Vec<(String, String)> {
    let Some(raw) = raw else {
        return Vec::new();
    };
    let mut hosts = Vec::new();
    for item in raw.split(',') {
        let item = item.trim();
        if item.is_empty() {
            continue;
        }
        let Some((domain, ip)) = item.split_once('=') else {
            eprintln!("ssr-proxy: ignoring malformed NODE_HOSTS entry (missing '=')");
            continue;
        };
        let domain = domain.trim();
        let ip = ip.trim();
        if domain.is_empty() || ip.parse::<std::net::IpAddr>().is_err() {
            eprintln!("ssr-proxy: ignoring malformed NODE_HOSTS entry (need domain=IP)");
            continue;
        }
        hosts.push((domain.to_string(), ip.to_string()));
    }
    hosts
}

fn route_nodes(nodes: &[Node]) -> (Vec<&Node>, Vec<&Node>) {
    // 欧洲节点：保留现有地区限制。Large 节点优先，Lil 节点兜底。
    let mut europe_nodes: Vec<&Node> = nodes
        .iter()
        .filter(|n| {
            let lower = n.name.to_lowercase();
            ["德国", "法国", "意大利", "荷兰", "西班牙"]
                .iter()
                .any(|k| n.name.contains(k))
                || ["germany", "france", "italy", "netherlands", "spain"]
                    .iter()
                    .any(|k| lower.contains(k))
        })
        .collect();
    let pref = ["法国", "德国", "荷兰", "西班牙", "意大利"];
    europe_nodes.sort_by_key(|n| {
        let is_large = !n.name.to_lowercase().contains("large");
        let country = pref
            .iter()
            .position(|k| n.name.contains(k))
            .unwrap_or(usize::MAX);
        (is_large, country)
    });
    let default_nodes: Vec<&Node> = if europe_nodes.is_empty() {
        nodes.iter().collect()
    } else {
        europe_nodes.clone()
    };
    (default_nodes, europe_nodes)
}

fn render_config(nodes: &[Node], options: &ConfigOptions, domains: &[String]) -> String {
    let mut out = String::new();
    out.push_str(&format!("mixed-port: {}\n", options.port));
    out.push_str(&format!("redir-port: {}\n", options.redir_port));
    out.push_str(&format!(
        "external-controller: 127.0.0.1:{}\n",
        options.controller_port
    ));
    out.push_str(&format!("allow-lan: {}\n", options.allow_lan));
    if options.allow_lan {
        out.push_str("bind-address: \"*\"\n");
    } else {
        out.push_str("bind-address: 127.0.0.1\n");
    }
    out.push_str("mode: rule\n");
    out.push_str("log-level: info\n");
    out.push_str("ipv6: false\n");
    out.push_str("unified-delay: true\n");
    out.push_str("tcp-concurrent: true\n");
    if options.use_geoip {
        out.push_str("geodata-mode: true\n");
        out.push_str("geo-auto-update: false\n");
    }
    out.push_str("profile:\n  store-selected: true\n  store-fake-ip: true\n");

    if !options.node_hosts.is_empty() {
        out.push_str("hosts:\n");
        for (domain, ip) in &options.node_hosts {
            out.push_str(&format!("  {}: {}\n", yaml_quote(domain), yaml_quote(ip)));
        }
    }

    out.push_str("dns:\n");
    out.push_str("  enable: true\n");
    if !options.node_hosts.is_empty() {
        out.push_str("  use-hosts: true\n");
    }
    out.push_str(&format!("  listen: 127.0.0.1:{}\n", options.dns_port));
    out.push_str("  ipv6: false\n");
    out.push_str("  enhanced-mode: fake-ip\n");
    out.push_str("  fake-ip-range: 198.18.0.1/16\n");
    out.push_str("  fake-ip-filter:\n");
    out.push_str("    - \"*.lan\"\n");
    out.push_str("    - \"*.local\"\n");
    out.push_str("    - \"+.msftconnecttest.com\"\n");
    out.push_str("    - \"+.msftncsi.com\"\n");
    out.push_str("  default-nameserver: [223.5.5.5, 119.29.29.29]\n");
    out.push_str("  proxy-server-nameserver: [223.5.5.5, 119.29.29.29]\n");
    if options.use_geoip {
        out.push_str("  nameserver:\n");
        out.push_str("    - \"https://dns.alidns.com/dns-query\"\n");
        out.push_str("    - \"https://doh.pub/dns-query\"\n");
        out.push_str("  fallback:\n");
        out.push_str("    - \"https://1.1.1.1/dns-query#PROXY\"\n");
        out.push_str("    - \"https://8.8.8.8/dns-query#PROXY\"\n");
        out.push_str("  fallback-filter:\n");
        out.push_str("    geoip: true\n");
        out.push_str("    geoip-code: CN\n");
        out.push_str("    ipcidr:\n");
        out.push_str("      - 240.0.0.0/4\n");
    } else {
        out.push_str("  nameserver:\n");
        out.push_str("    - \"https://1.1.1.1/dns-query#PROXY\"\n");
        out.push_str("    - \"https://8.8.8.8/dns-query#PROXY\"\n");
    }

    out.push_str("proxies:\n");
    for node in nodes {
        out.push_str(&format!("  - name: {}\n", yaml_quote(&node.name)));
        match node.kind {
            NodeKind::Anytls => {
                out.push_str("    type: anytls\n");
                out.push_str(&format!("    server: {}\n", yaml_quote(&node.server)));
                out.push_str(&format!("    port: {}\n", node.port));
                out.push_str(&format!("    password: {}\n", yaml_quote(&node.password)));
                if let Some(sni) = &node.sni {
                    out.push_str(&format!("    sni: {}\n", yaml_quote(sni)));
                }
                if node.skip_cert_verify {
                    out.push_str("    skip-cert-verify: true\n");
                }
                out.push_str("    udp: true\n");
            }
            NodeKind::Ssr => {
                out.push_str("    type: ssr\n");
                out.push_str(&format!("    server: {}\n", yaml_quote(&node.server)));
                out.push_str(&format!("    port: {}\n", node.port));
                out.push_str(&format!("    cipher: {}\n", yaml_quote(&node.cipher)));
                out.push_str(&format!("    password: {}\n", yaml_quote(&node.password)));
                out.push_str(&format!("    obfs: {}\n", yaml_quote(&node.obfs)));
                out.push_str(&format!("    protocol: {}\n", yaml_quote(&node.protocol)));
                if let Some(param) = &node.obfs_param {
                    out.push_str(&format!("    obfs-param: {}\n", yaml_quote(param)));
                }
                if let Some(param) = &node.protocol_param {
                    out.push_str(&format!("    protocol-param: {}\n", yaml_quote(param)));
                }
            }
        }
    }

    let (default_nodes, europe_nodes) = route_nodes(nodes);

    let has_fallback_group = default_nodes.len() < nodes.len();

    out.push_str("proxy-groups:\n");
    if has_fallback_group {
        out.push_str("  - name: ALL_NODES\n");
        out.push_str("    type: select\n");
        out.push_str("    proxies:\n");
        for node in nodes {
            out.push_str(&format!("      - {}\n", yaml_quote(&node.name)));
        }
    }
    out.push_str("  - name: PROXY\n");
    out.push_str("    type: select\n");
    out.push_str("    proxies:\n");
    for node in &default_nodes {
        out.push_str(&format!("      - {}\n", yaml_quote(&node.name)));
    }
    if has_fallback_group {
        out.push_str("      - ALL_NODES\n");
    }

    let use_exchange = !europe_nodes.is_empty();
    if use_exchange {
        out.push_str("  - name: EXCHANGE\n");
        out.push_str("    type: select\n");
        out.push_str("    proxies:\n");
        for node in &europe_nodes {
            out.push_str(&format!("      - {}\n", yaml_quote(&node.name)));
        }
        if has_fallback_group {
            out.push_str("      - ALL_NODES\n");
        }
    }

    // 每个域名使用独立 select 组。Rust 只在探测失败时改选择。
    for domain in domains {
        out.push_str(&format!("  - name: {}\n", scheduler::domain_group(domain)));
        out.push_str("    type: select\n");
        out.push_str("    proxies:\n");
        for node in &default_nodes {
            out.push_str(&format!("      - {}\n", yaml_quote(&node.name)));
        }
        if has_fallback_group {
            out.push_str("      - ALL_NODES\n");
        }
    }

    out.push_str("rules:\n");
    out.push_str("  - IP-CIDR,127.0.0.0/8,DIRECT,no-resolve\n");
    out.push_str("  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve\n");
    out.push_str("  - IP-CIDR,172.16.0.0/12,DIRECT,no-resolve\n");
    out.push_str("  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve\n");
    out.push_str("  - IP-CIDR,100.64.0.0/10,DIRECT,no-resolve\n");
    if use_exchange {
        out.push_str("  - DOMAIN-SUFFIX,binance.com,EXCHANGE\n");
        out.push_str("  - DOMAIN-SUFFIX,binance.vision,EXCHANGE\n");
        out.push_str("  - DOMAIN-SUFFIX,okx.com,EXCHANGE\n");
        out.push_str("  - DOMAIN-SUFFIX,okex.com,EXCHANGE\n");
    }
    for domain in domains {
        out.push_str(&format!(
            "  - DOMAIN,{},{}\n",
            domain,
            scheduler::domain_group(domain)
        ));
    }
    if options.use_geoip {
        out.push_str("  - GEOIP,CN,DIRECT\n");
    }
    out.push_str("  - MATCH,PROXY\n");
    out
}

fn fetch_subscription_nodes(sub_url: &str, excludes: &[String]) -> Result<Vec<Node>, String> {
    let text = decode_subscription(&fetch_subscription(sub_url)?)?;
    let nodes = parse_nodes(&text, excludes);
    if nodes.is_empty() {
        return Err("no valid nodes in refreshed subscription".to_string());
    }
    Ok(nodes)
}

fn write_private(path: &Path, data: &[u8]) -> Result<(), String> {
    let mut file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("open {}: {e}", path.display()))?;
    file.write_all(data)
        .map_err(|e| format!("write {}: {e}", path.display()))?;
    file.sync_all()
        .map_err(|e| format!("sync {}: {e}", path.display()))?;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    Ok(())
}

fn spawn_mihomo(bin: &Path, run_dir: &Path, config: &Path) -> Result<Child, String> {
    if !bin.is_file() {
        return Err(format!(
            "mihomo binary not found at {} (set MIHOMO_BIN)",
            bin.display()
        ));
    }
    Command::new(bin)
        .arg("-d")
        .arg(run_dir)
        .arg("-f")
        .arg(config)
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| format!("start {}: {e}", bin.display()))
}

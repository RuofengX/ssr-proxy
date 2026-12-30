use std::env;
use std::path::PathBuf;
use std::time::Duration;

#[derive(Clone, Debug)]
pub struct Config {
    pub sub_url: String,
    pub proxy_port: u16,
    pub control_port: u16,
    pub allow_lan: bool,
    pub data_dir: PathBuf,
    pub refresh_interval: Option<Duration>,
    pub exclude_keywords: Vec<String>,
    pub node_hosts: Vec<(String, String)>,
    pub favorite_patterns: Vec<String>,
    pub favorite_nodes: Vec<String>,
    pub route_ttl: Duration,
    pub probe_timeout: Duration,
    pub connect_timeout: Duration,
    pub probe_concurrency: usize,
    pub max_connections: usize,
    pub session_max_streams: usize,
    pub session_max_age: Duration,
    pub fail_cooldown: Duration,
}

impl Config {
    pub fn from_env() -> Result<Self, String> {
        let sub_url = env::var("SUB_URL")
            .map_err(|_| "SUB_URL is required (the subscription URL)".to_string())?;
        if sub_url.trim().is_empty() {
            return Err("SUB_URL is empty".to_string());
        }
        let data_dir = env::var("DATA_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|_| default_data_dir());
        let refresh_minutes = env_u64("REFRESH_MINUTES", 360);
        let favorite_patterns = split_list(
            &env::var("FAVORITE_PATTERNS").unwrap_or_else(|_| "^Large".to_string()),
            ';',
        );
        let favorite_nodes = split_list(
            &env::var("FAVORITE_NODES").unwrap_or_default(),
            ',',
        );
        let exclude_raw = env::var("EXCLUDE_KEYWORDS")
            .unwrap_or_else(|_| "官网地址,剩余流量,套餐时间,应急,倍率:10,game".to_string());
        let exclude_keywords = exclude_raw
            .split(',')
            .map(|part| part.trim().to_lowercase())
            .filter(|part| !part.is_empty())
            .collect();
        Ok(Self {
            sub_url,
            proxy_port: env_u16("PROXY_PORT", 7890),
            control_port: env_u16("CONTROL_PORT", 7893),
            allow_lan: matches!(
                env::var("ALLOW_LAN").unwrap_or_default().to_lowercase().as_str(),
                "1" | "true"
            ),
            data_dir,
            refresh_interval: (refresh_minutes != 0)
                .then(|| Duration::from_secs(refresh_minutes.saturating_mul(60))),
            exclude_keywords,
            node_hosts: parse_node_hosts(env::var("NODE_HOSTS").ok()),
            favorite_patterns,
            favorite_nodes,
            route_ttl: Duration::from_secs(env_u64("ROUTE_TTL_SECONDS", 180).max(1)),
            probe_timeout: Duration::from_millis(env_u64("PROBE_TIMEOUT_MS", 3000).clamp(200, 30000)),
            connect_timeout: Duration::from_millis(env_u64("CONNECT_TIMEOUT_MS", 5000).clamp(200, 60000)),
            probe_concurrency: env_u64("PROBE_CONCURRENCY", 16).clamp(1, 64) as usize,
            // One permit per accepted client connection: with this bound the
            // process cannot run out of file descriptors no matter how many
            // sockets the clients leave half-closed.
            max_connections: env_u64("MAX_CONNECTIONS", 1024).clamp(16, 65536) as usize,
            session_max_streams: env_u64("SESSION_MAX_STREAMS", 32).clamp(1, 512) as usize,
            session_max_age: Duration::from_secs(env_u64("SESSION_MAX_AGE_SECONDS", 1800).clamp(10, 86400)),
            fail_cooldown: Duration::from_secs(env_u64("FAIL_COOLDOWN_SECONDS", 30).max(1)),
        })
    }
}

/// Minimal config for unit tests (no environment access).
#[cfg(test)]
pub fn test_config() -> Config {
    Config {
        sub_url: String::new(),
        proxy_port: 0,
        control_port: 0,
        allow_lan: false,
        data_dir: PathBuf::new(),
        refresh_interval: None,
        exclude_keywords: Vec::new(),
        node_hosts: Vec::new(),
        favorite_patterns: vec!["^Large".to_string()],
        favorite_nodes: Vec::new(),
        route_ttl: Duration::from_secs(180),
        probe_timeout: Duration::from_secs(3),
        connect_timeout: Duration::from_secs(5),
        probe_concurrency: 4,
        max_connections: 64,
        session_max_streams: 4,
        session_max_age: Duration::from_secs(60),
        fail_cooldown: Duration::from_secs(30),
    }
}

pub fn env_u16(name: &str, default: u16) -> u16 {
    env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

pub fn env_u64(name: &str, default: u64) -> u64 {
    env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

fn split_list(raw: &str, sep: char) -> Vec<String> {
    raw.split(sep)
        .map(|part| part.trim())
        .filter(|part| !part.is_empty())
        .map(str::to_string)
        .collect()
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

fn parse_node_hosts(raw: Option<String>) -> Vec<(String, String)> {
    let Some(raw) = raw else { return Vec::new() };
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

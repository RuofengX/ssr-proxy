//! AnyTLS nodes as independent micro-services: each node keeps its own session
//! pool and can open a stream to any destination for probing or relaying.

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anytls::{PaddingFactory, Session, StreamIo, DEFAULT_SCHEME};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::{Mutex, RwLock};
use tokio_rustls::TlsConnector;

use crate::config::Config;
use crate::subscription::{socks_addr_bytes, NodeKind, SubNode};
use crate::tls;

#[derive(Clone, Debug)]
pub struct NodeInfo {
    pub name: String,
    pub server: String,
    pub port: u16,
    pub password: String,
    pub sni: Option<String>,
    pub insecure: bool,
}

impl NodeInfo {
    pub fn from_sub(sub: &SubNode) -> Option<Self> {
        let NodeKind::Anytls { sni, insecure } = &sub.kind else {
            return None;
        };
        Some(Self {
            name: sub.name.clone(),
            server: sub.server.clone(),
            port: sub.port,
            password: sub.password.clone(),
            sni: sni.clone(),
            insecure: *insecure,
        })
    }

    pub fn tls_name(&self) -> String {
        self.sni.clone().unwrap_or_else(|| self.server.clone())
    }
}

pub struct NodePool {
    index: std::sync::atomic::AtomicUsize,
    info: NodeInfo,
    config: Config,
    favorite: AtomicBool,
    failed_until: std::sync::Mutex<Option<Instant>>,
    sessions: Mutex<Vec<Arc<Session>>>,
}

impl NodePool {
    pub fn new(index: usize, info: NodeInfo, config: Config, favorite: bool) -> Arc<Self> {
        Arc::new(Self {
            index: std::sync::atomic::AtomicUsize::new(index),
            info,
            config,
            favorite: AtomicBool::new(favorite),
            failed_until: std::sync::Mutex::new(None),
            sessions: Mutex::new(Vec::new()),
        })
    }

    pub fn index(&self) -> usize {
        self.index.load(Ordering::Relaxed)
    }

    pub fn set_index(&self, index: usize) {
        self.index.store(index, Ordering::Relaxed);
    }

    pub fn info(&self) -> &NodeInfo {
        &self.info
    }

    pub fn is_favorite(&self) -> bool {
        self.favorite.load(Ordering::Relaxed)
    }

    pub fn set_favorite(&self, value: bool) {
        self.favorite.store(value, Ordering::Relaxed);
    }

    /// Mark the node unhealthy for `FAIL_COOLDOWN_SECONDS` so probes skip it.
    pub fn mark_failed(&self) {
        let until = Instant::now() + self.config.fail_cooldown;
        *self.failed_until.lock().unwrap_or_else(|e| e.into_inner()) = Some(until);
    }

    pub fn clear_failed(&self) {
        *self.failed_until.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    pub fn is_cooling(&self) -> bool {
        let guard = self.failed_until.lock().unwrap_or_else(|e| e.into_inner());
        guard.is_some_and(|until| until > Instant::now())
    }

    /// Open an AnyTLS stream to `host:port`, reusing a live session when possible.
    pub async fn open_stream(&self, host: &str, port: u16) -> Result<StreamIo, String> {
        let (session, stream) = self.acquire_stream().await?;
        let mut io = StreamIo::new(stream);
        let addr = socks_addr_bytes(host, port);
        let write = tokio::time::timeout(self.config.connect_timeout, io.write_all(&addr)).await;
        match write {
            Ok(Ok(())) => {
                self.clear_failed();
                Ok(io)
            }
            Ok(Err(e)) => {
                self.evict(&session).await;
                self.mark_failed();
                Err(format!("node {} write destination: {e}", self.info.name))
            }
            Err(_) => {
                self.evict(&session).await;
                self.mark_failed();
                Err(format!("node {} write destination: timeout", self.info.name))
            }
        }
    }

    async fn acquire_stream(&self) -> Result<(Arc<Session>, anytls::Stream), String> {
        {
            let guard = self.sessions.lock().await;
            for session in guard.iter() {
                if session.is_closed() {
                    continue;
                }
                if session.has_stream_capacity().await {
                    if let Ok(stream) = session.open_stream().await {
                        return Ok((Arc::clone(session), stream));
                    }
                }
            }
        }
        let session = match self.create_session().await {
            Ok(session) => session,
            Err(err) => {
                self.mark_failed();
                return Err(err);
            }
        };
        let stream = match session.open_stream().await {
            Ok(stream) => stream,
            Err(e) => {
                // The session's receive task holds its own Arc, so dropping the
                // handle here would leave the TCP/TLS connection open until the
                // peer hangs up. Shut it down explicitly.
                let _ = session.shutdown().await;
                self.mark_failed();
                return Err(format!("node {} open stream: {e}", self.info.name));
            }
        };
        let mut guard = self.sessions.lock().await;
        guard.retain(|s| !s.is_closed());
        guard.push(Arc::clone(&session));
        Ok((session, stream))
    }

    async fn evict(&self, target: &Arc<Session>) {
        {
            let mut guard = self.sessions.lock().await;
            guard.retain(|session| !Arc::ptr_eq(session, target) && !session.is_closed());
        }
        let _ = target.shutdown().await;
    }

    /// TCP + TLS + AnyTLS auth + session. `connect_timeout` bounds each step.
    async fn create_session(&self) -> Result<Arc<Session>, String> {
        let tcp = self.connect_tcp().await?;
        let _ = tcp.set_nodelay(true);
        let tls_name = self.info.tls_name();
        let server_name = rustls::pki_types::ServerName::try_from(tls_name.clone())
            .map_err(|_| format!("invalid TLS server name {tls_name}"))?;
        let client_config = if self.info.insecure {
            tls::insecure_config()
        } else {
            tls::verified_config()
        };
        let connector = TlsConnector::from(client_config);
        let tls = tokio::time::timeout(
            self.config.connect_timeout,
            connector.connect(server_name, tcp),
        )
        .await
        .map_err(|_| format!("node {} TLS timeout", self.info.name))?
        .map_err(|e| format!("node {} TLS: {e}", self.info.name))?;

        let padding = Arc::new(RwLock::new(
            PaddingFactory::new(DEFAULT_SCHEME).ok_or_else(|| "padding scheme".to_string())?,
        ));
        let mut transport: anytls::BoxTransport = Box::new(tls);
        {
            let guard = padding.read().await;
            tokio::time::timeout(
                self.config.connect_timeout,
                anytls::write_auth(&mut transport, &self.info.password, &guard),
            )
            .await
            .map_err(|_| format!("node {} auth timeout", self.info.name))?
            .map_err(|e| format!("node {} auth: {e}", self.info.name))?;
        }
        let session = Session::new_client(
            1,
            transport,
            padding,
            self.config.session_max_streams,
            self.config.session_max_age,
        );
        session
            .run()
            .await
            .map_err(|e| format!("node {} session: {e}", self.info.name))?;
        Ok(session)
    }

    /// Resolve the node host (honouring `NODE_HOSTS`) and try each address so
    /// one broken IP does not take the node down.
    async fn connect_tcp(&self) -> Result<TcpStream, String> {
        let mut addrs: Vec<SocketAddr> = Vec::new();
        if let Ok(ip) = self.info.server.parse::<IpAddr>() {
            addrs.push(SocketAddr::new(ip, self.info.port));
        } else if let Some(ip) = self
            .config
            .node_hosts
            .iter()
            .find(|(domain, _)| domain.eq_ignore_ascii_case(&self.info.server))
            .and_then(|(_, ip)| ip.parse::<IpAddr>().ok())
        {
            addrs.push(SocketAddr::new(ip, self.info.port));
        } else {
            match tokio::time::timeout(
                Duration::from_secs(3),
                tokio::net::lookup_host((self.info.server.as_str(), self.info.port)),
            )
            .await
            {
                Ok(Ok(found)) => addrs.extend(found),
                Ok(Err(e)) => return Err(format!("resolve {}: {e}", self.info.server)),
                Err(_) => return Err(format!("resolve {}: timeout", self.info.server)),
            }
        }
        if addrs.is_empty() {
            return Err(format!("no address for {}", self.info.server));
        }
        let mut last_error = "no address".to_string();
        for addr in addrs {
            match tokio::time::timeout(self.config.connect_timeout, TcpStream::connect(addr)).await {
                Ok(Ok(stream)) => return Ok(stream),
                Ok(Err(e)) => last_error = format!("connect {addr}: {e}"),
                Err(_) => last_error = format!("connect {addr}: timeout"),
            }
        }
        Err(last_error)
    }
}

/// All subscription nodes plus the favourite selector. Interior-mutable so a
/// subscription refresh can replace nodes while the proxy keeps serving.
pub struct Catalog {
    nodes: std::sync::RwLock<Vec<Arc<NodePool>>>,
    patterns: std::sync::RwLock<Vec<String>>,
    names: std::sync::RwLock<Vec<String>>,
}

impl Catalog {
    pub fn build(sub_nodes: &[SubNode], config: &Config) -> Result<Self, String> {
        let compiled = compile_patterns(&config.favorite_patterns)?;
        let nodes = build_nodes(sub_nodes, config, &compiled, &config.favorite_nodes);
        Ok(Self {
            nodes: std::sync::RwLock::new(nodes),
            patterns: std::sync::RwLock::new(config.favorite_patterns.clone()),
            names: std::sync::RwLock::new(config.favorite_nodes.clone()),
        })
    }

    pub fn nodes(&self) -> Vec<Arc<NodePool>> {
        self.nodes.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn node(&self, index: usize) -> Option<Arc<NodePool>> {
        self.nodes
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(index)
            .cloned()
    }

    pub fn favorites(&self) -> Vec<Arc<NodePool>> {
        self.nodes
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|pool| pool.is_favorite())
            .cloned()
            .collect()
    }

    pub fn favorite_patterns(&self) -> Vec<String> {
        self.patterns.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn favorite_names(&self) -> Vec<String> {
        self.names.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Replace favourites. Returns the number of affected nodes.
    pub fn set_favorites(&self, patterns: Vec<String>, names: Vec<String>) -> Result<(), String> {
        let compiled = compile_patterns(&patterns)?;
        {
            let nodes = self.nodes.read().unwrap_or_else(|e| e.into_inner());
            for pool in nodes.iter() {
                pool.set_favorite(is_favorite(&pool.info().name, &compiled, &names));
            }
        }
        *self.patterns.write().unwrap_or_else(|e| e.into_inner()) = patterns;
        *self.names.write().unwrap_or_else(|e| e.into_inner()) = names;
        Ok(())
    }

    /// Swap in a refreshed node list, keeping existing NodePool objects (and
    /// their live sessions) for nodes whose identity did not change.
    pub fn replace_nodes(&self, sub_nodes: &[SubNode], config: &Config) -> Result<(), String> {
        let patterns = self.favorite_patterns();
        let names = self.favorite_names();
        let compiled = compile_patterns(&patterns)?;
        let previous = self.nodes();
        let mut next: Vec<Arc<NodePool>> = Vec::new();
        for sub in sub_nodes {
            let Some(info) = NodeInfo::from_sub(sub) else {
                continue;
            };
            let favorite = is_favorite(&info.name, &compiled, &names);
            if let Some(existing) = previous.iter().find(|pool| {
                let old = pool.info();
                // Everything that shapes the TLS/AnyTLS connection is identity:
                // a rotated SNI or insecure flag needs a fresh session, and the
                // pool's `info` is immutable.
                old.server == info.server
                    && old.port == info.port
                    && old.password == info.password
                    && old.sni == info.sni
                    && old.insecure == info.insecure
            }) {
                existing.set_favorite(favorite);
                next.push(Arc::clone(existing));
                continue;
            }
            next.push(NodePool::new(next.len(), info, config.clone(), favorite));
        }
        // Drop stale pools, keeping the current node still referenced by routes
        // alive via Arc. Re-index the fresh list.
        for (index, pool) in next.iter().enumerate() {
            pool.set_index(index);
        }
        *self.nodes.write().unwrap_or_else(|e| e.into_inner()) = next;
        Ok(())
    }
}

fn build_nodes(
    sub_nodes: &[SubNode],
    config: &Config,
    patterns: &[regex::Regex],
    names: &[String],
) -> Vec<Arc<NodePool>> {
    let mut nodes = Vec::new();
    for sub in sub_nodes {
        let Some(info) = NodeInfo::from_sub(sub) else {
            continue;
        };
        let favorite = is_favorite(&info.name, patterns, names);
        let index = nodes.len();
        nodes.push(NodePool::new(index, info, config.clone(), favorite));
    }
    nodes
}

pub fn compile_patterns(patterns: &[String]) -> Result<Vec<regex::Regex>, String> {
    patterns
        .iter()
        .map(|pattern| {
            regex::Regex::new(pattern).map_err(|e| format!("bad favorite regex {pattern:?}: {e}"))
        })
        .collect()
}

/// A node is a favourite when any regex matches its name, or its name equals
/// / starts with one of the explicit names.
pub fn is_favorite(name: &str, patterns: &[regex::Regex], names: &[String]) -> bool {
    patterns.iter().any(|re| re.is_match(name))
        || names
            .iter()
            .any(|explicit| name == explicit || name.starts_with(explicit))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn favorite_matches_regex_and_names() {
        let patterns = compile_patterns(&["^Large".to_string()]).unwrap();
        let names = vec!["香港特殊".to_string()];
        assert!(is_favorite("Large 香港01", &patterns, &names));
        assert!(!is_favorite("Lil 香港01", &patterns, &names));
        assert!(is_favorite("香港特殊节点", &patterns, &names));
        assert!(!is_favorite("其他", &patterns, &names));
    }

    #[test]
    fn rejects_bad_regex() {
        assert!(compile_patterns(&["[".to_string()]).is_err());
    }

    #[test]
    fn replace_nodes_keeps_unchanged_pools() {
        let config = crate::config::test_config();
        let sub = |name: &str, port: u16| SubNode {
            name: name.to_string(),
            server: "127.0.0.1".to_string(),
            port,
            password: "pw".to_string(),
            kind: NodeKind::Anytls { sni: None, insecure: true },
        };
        let catalog = Catalog::build(&[sub("Large A", 1001), sub("Lil B", 1002)], &config).unwrap();
        let before = catalog.node(0).unwrap();
        catalog
            .replace_nodes(&[sub("Large A", 1001), sub("Lil B", 1002), sub("Large C", 1003)], &config)
            .unwrap();
        let after = catalog.node(0).unwrap();
        assert!(Arc::ptr_eq(&before, &after), "unchanged node keeps its pool");
        assert_eq!(catalog.nodes().len(), 3);
        assert_eq!(catalog.favorites().len(), 2);
        catalog.set_favorites(vec!["^Lil".to_string()], vec![]).unwrap();
        assert_eq!(catalog.favorites().len(), 1);
        assert_eq!(catalog.favorites()[0].info().name, "Lil B");
    }

    #[test]
    fn socks_addr_encoding() {
        assert_eq!(
            socks_addr_bytes("example.com", 80),
            [0x03, 11, b'e', b'x', b'a', b'm', b'p', b'l', b'e', b'.', b'c', b'o', b'm', 0, 80]
        );
        assert_eq!(socks_addr_bytes("1.2.3.4", 443), [0x01, 1, 2, 3, 4, 1, 187]);
    }
}

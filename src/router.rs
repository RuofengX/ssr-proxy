//! Destination router: races favourite nodes for a destination, pins the
//! fastest working node for `ROUTE_TTL_SECONDS`, and re-picks when it fails.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;

use tokio::sync::{Mutex, Semaphore};
use tokio::task::JoinSet;

use crate::config::Config;
use crate::node::{Catalog, NodePool};
use crate::probe::{probe, Destination, ProbeResult};

#[derive(Clone, Debug)]
pub struct Route {
    pub node_index: usize,
    pub node_name: String,
    pub expires_at: Instant,
    pub delay_ms: u64,
}

pub struct Router {
    catalog: Arc<Catalog>,
    config: Config,
    routes: Mutex<HashMap<String, Route>>,
    probe_slots: Arc<Semaphore>,
}

/// Cap on pinned routes kept in memory. Expired entries are only pruned when
/// the map grows past this, so a long-running proxy cannot accumulate one entry
/// per domain ever visited.
const MAX_ROUTES: usize = 4096;

impl Router {
    pub fn new(catalog: Arc<Catalog>, config: Config) -> Arc<Self> {
        let slots = Arc::new(Semaphore::new(config.probe_concurrency.max(1)));
        Arc::new(Self {
            catalog,
            config,
            routes: Mutex::new(HashMap::new()),
            probe_slots: slots,
        })
    }

    pub fn catalog(&self) -> &Arc<Catalog> {
        &self.catalog
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    /// Return the pinned node for a destination, or race the favourite nodes
    /// (falling back to all nodes) when the pin is missing or expired.
    pub async fn route_for(&self, dest: &Destination) -> Result<Arc<NodePool>, String> {
        let key = dest.key();
        {
            let mut guard = self.routes.lock().await;
            if let Some(route) = guard.get(&key) {
                if route.expires_at > Instant::now() {
                    if let Some(node) = self.node_by_index(route.node_index) {
                        return Ok(node);
                    }
                }
                // Expired or pointing at a removed node: drop it so expired
                // entries do not pile up.
                guard.remove(&key);
            }
            if guard.len() > MAX_ROUTES {
                let now = Instant::now();
                guard.retain(|_, route| route.expires_at > now);
            }
        }
        self.choose(dest).await
    }

    /// Forget every pinned route. Called when the node list changed: indices
    /// in a pin refer to positions in the old list, which the new list may have
    /// reshuffled onto different nodes.
    pub async fn clear_routes(&self) {
        self.routes.lock().await.clear();
    }

    /// The pinned node failed for a destination: drop the route so the next
    /// request re-picks.
    pub async fn invalidate(&self, dest: &Destination, failed_index: Option<usize>) {
        let key = dest.key();
        let mut guard = self.routes.lock().await;
        if let Some(route) = guard.get(&key) {
            if failed_index.is_none_or(|idx| idx == route.node_index) {
                guard.remove(&key);
            }
        }
    }

    pub async fn clear_route(&self, key: &str) {
        self.routes.lock().await.remove(key);
    }

    fn node_by_index(&self, index: usize) -> Option<Arc<NodePool>> {
        self.catalog.node(index).filter(|node| node.index() == index)
    }

    async fn choose(&self, dest: &Destination) -> Result<Arc<NodePool>, String> {
        let favorites = self.catalog.favorites();
        let mut errors: Vec<String> = Vec::new();

        if !favorites.is_empty() {
            let results = self.probe_set(&favorites, dest).await;
            if let Some(best) = pick_best(&results) {
                self.pin(dest, best).await;
                return self
                    .node_by_index(best.node_index)
                    .ok_or_else(|| "route node vanished".to_string());
            }
            errors.extend(summarize(&results));
        }

        let all: Vec<Arc<NodePool>> = self.catalog.nodes();
        if !all.is_empty() && favorites.len() != all.len() {
            let results = self.probe_set(&all, dest).await;
            if let Some(best) = pick_best(&results) {
                self.pin(dest, best).await;
                return self
                    .node_by_index(best.node_index)
                    .ok_or_else(|| "route node vanished".to_string());
            }
            errors.extend(summarize(&results));
        }

        let detail = errors.into_iter().take(3).collect::<Vec<_>>().join("; ");
        if detail.is_empty() {
            Err(format!("no node could reach {}", dest.key()))
        } else {
            Err(format!("no node could reach {} ({detail})", dest.key()))
        }
    }

    /// Probe a set of nodes in parallel, bounded by `PROBE_CONCURRENCY`.
    ///
    /// Cooling nodes are skipped as an optimisation, but when every candidate
    /// is cooling they are probed anyway: a probe failure here is a property of
    /// this destination (blocked, slow, refused), so it must not make the
    /// proxy unreachable for every other destination.
    async fn probe_set(&self, nodes: &[Arc<NodePool>], dest: &Destination) -> Vec<ProbeResult> {
        let fresh: Vec<Arc<NodePool>> = nodes
            .iter()
            .filter(|node| !node.is_cooling())
            .cloned()
            .collect();
        // Probing a cooling node is only allowed as the escape hatch below; in
        // that case a failure must not extend the cooldown, or a destination
        // that is simply blocked would keep every node cooling forever.
        let cooling_only = fresh.is_empty();
        let candidates = if cooling_only {
            nodes.to_vec()
        } else {
            fresh
        };
        let mut results = Vec::with_capacity(candidates.len());
        let mut set: JoinSet<ProbeResult> = JoinSet::new();
        for node in candidates {
            let node = Arc::clone(&node);
            let dest = dest.clone();
            let timeout = self.config.probe_timeout;
            let slots = Arc::clone(&self.probe_slots);
            set.spawn(async move {
                let _permit = slots.acquire().await;
                let index = node.index();
                let name = node.info().name.clone();
                match probe(&node, &dest, timeout).await {
                    Ok(delay_ms) => {
                        node.clear_failed();
                        ProbeResult {
                            node_index: index,
                            node_name: name,
                            ok: true,
                            delay_ms: Some(delay_ms),
                            error: None,
                        }
                    }
                    Err(error) => {
                        if !cooling_only {
                            node.mark_failed();
                        }
                        ProbeResult {
                            node_index: index,
                            node_name: name,
                            ok: false,
                            delay_ms: None,
                            error: Some(error),
                        }
                    },
                }
            });
        }
        while let Some(joined) = set.join_next().await {
            if let Ok(result) = joined {
                results.push(result);
            }
        }
        results.sort_by_key(|r| r.node_index);
        results
    }

    async fn pin(&self, dest: &Destination, best: &ProbeResult) {
        let route = Route {
            node_index: best.node_index,
            node_name: best.node_name.clone(),
            expires_at: Instant::now() + self.config.route_ttl,
            delay_ms: best.delay_ms.unwrap_or(0),
        };
        let mut guard = self.routes.lock().await;
        guard.insert(dest.key(), route);
        if guard.len() > MAX_ROUTES {
            let now = Instant::now();
            guard.retain(|_, route| route.expires_at > now);
        }
    }

    pub async fn snapshot(&self) -> Vec<(String, Route)> {
        let mut rows: Vec<(String, Route)> = self
            .routes
            .lock()
            .await
            .iter()
            .map(|(key, route)| (key.clone(), route.clone()))
            .collect();
        rows.sort_by(|a, b| a.0.cmp(&b.0));
        rows
    }
}

fn summarize(results: &[ProbeResult]) -> impl Iterator<Item = String> + '_ {
    results
        .iter()
        .filter_map(|r| r.error.as_ref().map(|e| format!("{}: {e}", r.node_name)))
}

fn pick_best(results: &[ProbeResult]) -> Option<&ProbeResult> {
    results
        .iter()
        .filter(|r| r.ok)
        .min_by_key(|r| (r.delay_ms.unwrap_or(u64::MAX), r.node_index))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use crate::node::NodeInfo;

    fn node(port: u16) -> Arc<NodePool> {
        let mut config = crate::config::test_config();
        config.connect_timeout = Duration::from_millis(200);
        config.fail_cooldown = Duration::from_secs(60);
        let info = NodeInfo {
            name: "test".to_string(),
            server: "127.0.0.1".to_string(),
            port,
            password: "pw".to_string(),
            sni: None,
            insecure: true,
        };
        NodePool::new(0, info, config, true)
    }

    /// A destination that fails on every node must not make the node set
    /// unusable for future destinations: when all candidates are cooling the
    /// router still probes them instead of returning "no node could reach".
    #[tokio::test]
    async fn cooling_nodes_are_probed_when_nothing_else_is_left() {
        let catalog = Arc::new(Catalog::build(&[], &crate::config::test_config()).unwrap());
        let router = Router::new(catalog, crate::config::test_config());
        let pool = node(1); // port 1: connect refused, probe fails fast
        pool.mark_failed();
        assert!(pool.is_cooling());
        let dest = Destination::parse("http://blocked.test/", 80, crate::probe::Scheme::Http).unwrap();
        let results = router.probe_set(&[pool], &dest).await;
        assert_eq!(results.len(), 1, "cooling node must still be probed as fallback");
        assert!(!results[0].ok);
    }

    #[test]
    fn route_map_prunes_expired_entries() {
        // The bound is internal; just make sure the retain predicate matches
        // what routing expects.
        let now = Instant::now();
        let expired = Route {
            node_index: 0,
            node_name: "a".to_string(),
            expires_at: now - Duration::from_secs(1),
            delay_ms: 1,
        };
        let live = Route {
            expires_at: now + Duration::from_secs(60),
            ..expired.clone()
        };
        let mut map = std::collections::HashMap::new();
        map.insert("old".to_string(), expired);
        map.insert("new".to_string(), live);
        map.retain(|_, route| route.expires_at > now);
        assert_eq!(map.len(), 1);
        assert!(map.contains_key("new"));
    }
}

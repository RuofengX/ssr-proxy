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
    last_probe: Mutex<HashMap<String, Vec<ProbeResult>>>,
}

impl Router {
    pub fn new(catalog: Arc<Catalog>, config: Config) -> Arc<Self> {
        let slots = Arc::new(Semaphore::new(config.probe_concurrency.max(1)));
        Arc::new(Self {
            catalog,
            config,
            routes: Mutex::new(HashMap::new()),
            probe_slots: slots,
            last_probe: Mutex::new(HashMap::new()),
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
        }
        self.choose(dest).await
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
    async fn probe_set(&self, nodes: &[Arc<NodePool>], dest: &Destination) -> Vec<ProbeResult> {
        let mut set: JoinSet<ProbeResult> = JoinSet::new();
        for node in nodes {
            // Skip nodes still in failure cooldown; they rejoin after the
            // cooldown expires.
            if node.is_cooling() {
                continue;
            }
            let node = Arc::clone(node);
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
                        node.mark_failed();
                        ProbeResult {
                            node_index: index,
                            node_name: name,
                            ok: false,
                            delay_ms: None,
                            error: Some(error),
                        }
                    }
                }
            });
        }
        let mut results = Vec::with_capacity(nodes.len());
        while let Some(joined) = set.join_next().await {
            if let Ok(result) = joined {
                results.push(result);
            }
        }
        results.sort_by_key(|r| r.node_index);
        self.last_probe
            .lock()
            .await
            .insert(dest.key(), results.clone());
        results
    }

    async fn pin(&self, dest: &Destination, best: &ProbeResult) {
        let route = Route {
            node_index: best.node_index,
            node_name: best.node_name.clone(),
            expires_at: Instant::now() + self.config.route_ttl,
            delay_ms: best.delay_ms.unwrap_or(0),
        };
        self.routes.lock().await.insert(dest.key(), route);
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

    pub async fn last_probe(&self, key: &str) -> Vec<ProbeResult> {
        self.last_probe
            .lock()
            .await
            .get(key)
            .cloned()
            .unwrap_or_default()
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

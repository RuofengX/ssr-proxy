use crate::controller::{ConnectionTarget, Controller};
use crate::prober::{ProbeJob, Prober};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::mpsc::{self, Receiver, Sender, SyncSender};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

pub const ALL_GROUP: &str = "ALL_NODES";

#[derive(Debug, Clone, Default)]
pub struct Health {
    pub checked: bool,
    pub ok: bool,
    pub delay_ms: Option<u64>,
}

#[derive(Debug, Clone)]
struct DomainState {
    node: String,
}

#[derive(Debug, Clone, Default)]
struct NodeState {
    checked: bool,
    ok: bool,
    delay_ms: Option<u64>,
    consecutive_failures: u32,
    last_ok: Option<Instant>,
    last_probe_start: Option<Instant>,
    in_flight: u32,
    down_handled: bool,
}

#[derive(Debug)]
struct Batch {
    node: String,
    target: Option<String>,
    remaining: u32,
    ok: u32,
    min_delay: Option<u64>,
    last_error: Option<String>,
}

#[derive(Debug)]
struct Replacement {
    node: String,
    use_all: bool,
}

pub struct SchedulerOptions {
    pub candidates: Vec<String>,
    pub all_nodes: Vec<String>,
    pub probe_urls: Vec<String>,
    pub fast_timeout_ms: u64,
    pub slow_timeout_ms: u64,
    pub fast_interval: Duration,
    pub probe_redundancy: u32,
    pub fail_threshold: u32,
    pub workers: usize,
    pub min_connections: u64,
    pub node_check_interval: Option<Duration>,
    pub target_check_interval: Option<Duration>,
    pub active_probe_interval: Option<Duration>,
    pub has_exchange: bool,
}

pub struct TestRecord {
    pub target: String,
    pub node: String,
    pub health: Health,
}

pub struct Scheduler {
    controller: Controller,
    prober: Prober,
    candidates: Vec<String>,
    all_nodes: Vec<String>,
    probe_urls: Vec<String>,
    fast_timeout_ms: u64,
    slow_timeout_ms: u64,
    fast_interval: Duration,
    probe_redundancy: u32,
    fail_threshold: u32,
    min_connections: u64,
    node_check_interval: Option<Duration>,
    target_check_interval: Option<Duration>,
    active_probe_interval: Option<Duration>,
    has_exchange: bool,
    nodes: BTreeMap<String, NodeState>,
    target_health: BTreeMap<String, BTreeMap<String, Health>>,
    domains: BTreeMap<String, DomainState>,
    default_node: String,
    exchange_node: Option<String>,
    all_nodes_pick: Option<String>,
    connection_counts: BTreeMap<String, u64>,
    config_dirty: bool,
    batches: BTreeMap<u64, Batch>,
    job_batch: BTreeMap<u64, u64>,
    next_job_id: u64,
    next_batch_id: u64,
    in_flight: u64,
    hot_cursor: usize,
    active_cursor: usize,
    node_cursor: usize,
    target_cursor: usize,
    active_domain_cursor: usize,
    last_node_check: Option<Instant>,
    last_target_check: Option<Instant>,
    last_active_probe: Option<Instant>,
    last_reconcile: Option<Instant>,
    domain_retry_at: BTreeMap<String, Instant>,
    test_tx: Sender<TestRecord>,
    test_rx: Receiver<TestRecord>,
}

impl Scheduler {
    pub fn new(controller: Controller, options: SchedulerOptions) -> Self {
        let prober = Prober::spawn(controller.clone(), options.workers);
        let (test_tx, test_rx) = mpsc::channel();
        let mut scheduler = Self {
            controller,
            prober,
            candidates: options.candidates,
            all_nodes: options.all_nodes,
            probe_urls: options.probe_urls,
            fast_timeout_ms: options.fast_timeout_ms,
            slow_timeout_ms: options.slow_timeout_ms,
            fast_interval: options.fast_interval,
            probe_redundancy: options.probe_redundancy.max(1),
            fail_threshold: options.fail_threshold.max(1),
            min_connections: options.min_connections,
            node_check_interval: options.node_check_interval,
            target_check_interval: options.target_check_interval,
            active_probe_interval: options.active_probe_interval,
            has_exchange: options.has_exchange,
            nodes: BTreeMap::new(),
            target_health: BTreeMap::new(),
            domains: BTreeMap::new(),
            default_node: String::new(),
            exchange_node: None,
            all_nodes_pick: None,
            connection_counts: BTreeMap::new(),
            config_dirty: false,
            batches: BTreeMap::new(),
            job_batch: BTreeMap::new(),
            next_job_id: 1,
            next_batch_id: 1,
            in_flight: 0,
            hot_cursor: 0,
            active_cursor: 0,
            node_cursor: 0,
            target_cursor: 0,
            active_domain_cursor: 0,
            last_node_check: None,
            last_target_check: None,
            last_active_probe: None,
            last_reconcile: None,
            domain_retry_at: BTreeMap::new(),
            test_tx,
            test_rx,
        };
        let first = scheduler.initial_node().unwrap_or_default();
        scheduler.default_node = first.clone();
        scheduler.exchange_node = scheduler.has_exchange.then(|| first.clone());
        scheduler
    }

    pub fn controller(&self) -> &Controller {
        &self.controller
    }

    pub fn domain_names(&self) -> Vec<String> {
        self.domains.keys().cloned().collect()
    }

    pub fn config_dirty(&self) -> bool {
        self.config_dirty
    }

    pub fn set_nodes(&mut self, candidates: Vec<String>, all_nodes: Vec<String>) {
        self.candidates = candidates;
        self.all_nodes = all_nodes;
        let valid: BTreeSet<String> = self.candidates.iter().cloned().collect();
        let mut removed = Vec::new();
        self.domains.retain(|domain, state| {
            let keep = valid.contains(&state.node);
            if !keep {
                removed.push(domain.clone());
            }
            keep
        });
        if !removed.is_empty() {
            self.config_dirty = true;
        }
        if !valid.contains(&self.default_node) {
            if let Some(replacement) = self.choose_replacement(None, "") {
                self.default_node = replacement.node;
            } else {
                self.default_node = self.candidates.first().cloned().unwrap_or_default();
            }
            self.config_dirty = true;
        }
        if self.has_exchange
            && !self
                .exchange_node
                .as_ref()
                .is_some_and(|node| valid.contains(node))
        {
            self.exchange_node = Some(self.default_node.clone());
            self.config_dirty = true;
        }
        if let Some(pick) = &self.all_nodes_pick {
            if !self.all_nodes.contains(pick) {
                self.all_nodes_pick = None;
            }
        }
        let all_set: BTreeSet<String> = self.all_nodes.iter().cloned().collect();
        self.nodes.retain(|name, _| all_set.contains(name));
        self.node_cursor = 0;
        self.hot_cursor = 0;
    }

    pub fn reset_pending(&mut self) {
        self.batches.clear();
        self.job_batch.clear();
        self.in_flight = 0;
        for state in self.nodes.values_mut() {
            state.in_flight = 0;
            state.last_probe_start = None;
        }
    }

    pub fn after_reload(&mut self) {
        self.config_dirty = false;
        let mut assignments: Vec<(String, String)> = Vec::new();
        if !self.default_node.is_empty() {
            let selection = if self.candidates.contains(&self.default_node) {
                self.default_node.clone()
            } else {
                ALL_GROUP.to_string()
            };
            assignments.push(("PROXY".to_string(), selection));
        }
        if self.has_exchange {
            if let Some(node) = &self.exchange_node {
                let selection = if self.candidates.contains(node) {
                    node.clone()
                } else {
                    ALL_GROUP.to_string()
                };
                assignments.push(("EXCHANGE".to_string(), selection));
            }
        }
        let mut all_pick = self.all_nodes_pick.clone();
        if !self.default_node.is_empty() && !self.candidates.contains(&self.default_node) {
            all_pick = Some(self.default_node.clone());
        }
        for state in self.domains.values() {
            if !self.candidates.contains(&state.node) {
                all_pick = Some(state.node.clone());
                break;
            }
        }
        if let Some(node) = &all_pick {
            assignments.push((ALL_GROUP.to_string(), node.clone()));
        }
        self.all_nodes_pick = all_pick;
        for (domain, state) in &self.domains {
            let selection = if self.candidates.contains(&state.node) {
                state.node.clone()
            } else {
                ALL_GROUP.to_string()
            };
            assignments.push((domain_group(domain), selection));
        }
        for (group, selection) in assignments {
            if !try_select(&self.controller, &group, &selection) {
                self.config_dirty = true;
            }
        }
    }

    pub fn poll_connections(&mut self) -> Result<(), String> {
        for connection in self.controller.connections()? {
            self.observe(connection);
        }
        Ok(())
    }

    fn observe(&mut self, connection: ConnectionTarget) {
        let count = self
            .connection_counts
            .entry(connection.target.clone())
            .or_insert(0);
        *count = count.saturating_add(1);
        if *count == self.min_connections {
            eprintln!(
                "ssr-proxy: target {} reached {} connection samples",
                connection.target, self.min_connections
            );
        }
        let Some(domain) = connection.domain else {
            return;
        };
        if !is_dynamic_domain(&domain) || self.domains.contains_key(&domain) {
            return;
        }
        let Some(node) = self.initial_node() else {
            return;
        };
        eprintln!("ssr-proxy: pin domain {domain} to {node}");
        self.domains.insert(domain, DomainState { node });
        self.config_dirty = true;
    }

    fn initial_node(&self) -> Option<String> {
        if !self.default_node.is_empty() && !self.node_unusable(&self.default_node) {
            return Some(self.default_node.clone());
        }
        let now = Instant::now();
        let fresh = self.fresh_window();
        self.candidates
            .iter()
            .filter(|node| self.node_fresh_ok(node, now, fresh))
            .min_by_key(|node| {
                self.nodes
                    .get(*node)
                    .and_then(|state| state.delay_ms)
                    .unwrap_or(u64::MAX)
            })
            .cloned()
            .or_else(|| self.candidates.first().cloned())
    }

    fn fresh_window(&self) -> Duration {
        self.fast_interval
            .saturating_mul(5)
            .max(Duration::from_secs(10))
    }

    fn node_fresh_ok(&self, node: &str, now: Instant, fresh: Duration) -> bool {
        self.nodes.get(node).is_some_and(|state| {
            state.ok
                && state
                    .last_ok
                    .is_some_and(|last| now.duration_since(last) <= fresh)
        })
    }

    pub fn tick(&mut self) {
        self.reap_results();
        self.drain_test_records();
        self.reconcile();
        self.dispatch();
    }

    fn node_unusable(&self, node: &str) -> bool {
        if node.is_empty() {
            return true;
        }
        self.nodes
            .get(node)
            .is_some_and(|state| state.checked && !state.ok)
    }

    fn reconcile(&mut self) {
        if self
            .last_reconcile
            .is_some_and(|last| last.elapsed() < Duration::from_secs(1))
        {
            return;
        }
        self.last_reconcile = Some(Instant::now());
        if self.node_unusable(&self.default_node) {
            let current = self.default_node.clone();
            if let Some(replacement) = self.choose_replacement(None, &current) {
                if self.select_group("PROXY", &replacement) {
                    eprintln!(
                        "ssr-proxy: reconcile PROXY from {current} to {}",
                        replacement.node
                    );
                    self.default_node = replacement.node;
                }
            }
        }
        if let Some(current) = self.exchange_node.clone() {
            if self.node_unusable(&current) {
                if let Some(replacement) = self.choose_replacement(None, &current) {
                    if self.select_group("EXCHANGE", &replacement) {
                        eprintln!(
                            "ssr-proxy: reconcile EXCHANGE from {current} to {}",
                            replacement.node
                        );
                        self.exchange_node = Some(replacement.node);
                    }
                }
            }
        }
        let stale: Vec<(String, String)> = self
            .domains
            .iter()
            .filter(|(_, state)| self.node_unusable(&state.node))
            .map(|(domain, state)| (domain.clone(), state.node.clone()))
            .collect();
        for (domain, current) in stale {
            if self.choose_replacement(Some(&domain), &current).is_some() {
                self.switch_domain(&domain);
            }
        }
    }

    fn drain_test_records(&mut self) {
        while let Ok(record) = self.test_rx.try_recv() {
            self.record_target_health(&record.target, &record.node, record.health);
        }
    }

    fn reap_results(&mut self) {
        while let Some(outcome) = self.prober.try_recv() {
            let Some(batch_id) = self.job_batch.remove(&outcome.id) else {
                continue;
            };
            self.in_flight = self.in_flight.saturating_sub(1);
            if let Some(state) = self.nodes.get_mut(&outcome.node) {
                state.in_flight = state.in_flight.saturating_sub(1);
            }
            let Some(batch) = self.batches.get_mut(&batch_id) else {
                continue;
            };
            match outcome.delay_ms {
                Some(delay) => {
                    batch.ok += 1;
                    batch.min_delay = Some(
                        batch
                            .min_delay
                            .map_or(delay, |current| current.min(delay)),
                    );
                }
                None => batch.last_error = outcome.error,
            }
            batch.remaining = batch.remaining.saturating_sub(1);
            if batch.remaining == 0 {
                if let Some(batch) = self.batches.remove(&batch_id) {
                    self.finish_batch(batch);
                }
            }
        }
    }

    fn finish_batch(&mut self, batch: Batch) {
        let ok = batch.ok > 0;
        let health = Health {
            checked: true,
            ok,
            delay_ms: batch.min_delay,
        };
        if let Some(target) = batch.target.clone() {
            self.record_target_health(&target, &batch.node, health);
            if !ok
                && self
                    .domains
                    .get(&target)
                    .is_some_and(|state| state.node == batch.node)
            {
                eprintln!(
                    "ssr-proxy: target probe failed for {target} via {}",
                    batch.node
                );
                self.switch_domain(&target);
            }
            return;
        }

        let now = Instant::now();
        let mut newly_down = false;
        let mut recovered = false;
        {
            let state = self
                .nodes
                .entry(batch.node.clone())
                .or_insert_with(NodeState::default);
            state.checked = true;
            if ok {
                if !state.ok && state.consecutive_failures >= self.fail_threshold {
                    recovered = true;
                }
                state.ok = true;
                state.delay_ms = batch.min_delay;
                state.consecutive_failures = 0;
                state.last_ok = Some(now);
                state.down_handled = false;
            } else {
                state.consecutive_failures = state.consecutive_failures.saturating_add(1);
                if state.consecutive_failures >= self.fail_threshold {
                    if !state.down_handled {
                        newly_down = true;
                        state.down_handled = true;
                    }
                    state.ok = false;
                    state.delay_ms = None;
                }
            }
        }
        if ok {
            if recovered {
                eprintln!("ssr-proxy: node {} is up again", batch.node);
            }
            return;
        }
        if newly_down {
            eprintln!(
                "ssr-proxy: node {} marked down after {} failed redundant probe rounds ({})",
                batch.node,
                self.fail_threshold,
                batch.last_error.unwrap_or_default()
            );
            self.handle_node_down(&batch.node);
        }
    }

    fn handle_node_down(&mut self, node: &str) {
        if self.default_node == node {
            if let Some(replacement) = self.choose_replacement(None, node) {
                if self.select_group("PROXY", &replacement) {
                    eprintln!(
                        "ssr-proxy: switch PROXY from {node} to {}",
                        replacement.node
                    );
                    self.default_node = replacement.node;
                }
            }
        }
        if self.exchange_node.as_deref() == Some(node) {
            if let Some(replacement) = self.choose_replacement(None, node) {
                if self.select_group("EXCHANGE", &replacement) {
                    eprintln!(
                        "ssr-proxy: switch EXCHANGE from {node} to {}",
                        replacement.node
                    );
                    self.exchange_node = Some(replacement.node);
                }
            }
        }
        let domains: Vec<String> = self
            .domains
            .iter()
            .filter(|(_, state)| state.node == node)
            .map(|(domain, _)| domain.clone())
            .collect();
        for domain in domains {
            self.switch_domain(&domain);
        }
    }

    fn switch_domain(&mut self, domain: &str) {
        if self
            .domain_retry_at
            .get(domain)
            .is_some_and(|until| Instant::now() < *until)
        {
            return;
        }
        let Some(current) = self.domains.get(domain).map(|state| state.node.clone()) else {
            return;
        };
        let Some(replacement) = self.choose_replacement(Some(domain), &current) else {
            eprintln!("ssr-proxy: no working alternative for {domain}, keep {current}");
            return;
        };
        if self.select_group(&domain_group(domain), &replacement) {
            eprintln!(
                "ssr-proxy: switch domain {domain} from {current} to {}",
                replacement.node
            );
            if let Some(state) = self.domains.get_mut(domain) {
                state.node = replacement.node;
            }
            self.domain_retry_at.remove(domain);
        } else {
            self.domain_retry_at
                .insert(domain.to_string(), Instant::now() + Duration::from_secs(20));
        }
    }

    fn select_group(&mut self, group: &str, replacement: &Replacement) -> bool {
        let selection = if replacement.use_all {
            if self.all_nodes_pick.as_deref() != Some(replacement.node.as_str()) {
                if !try_select(&self.controller, ALL_GROUP, &replacement.node) {
                    self.config_dirty = true;
                    return false;
                }
                self.all_nodes_pick = Some(replacement.node.clone());
            }
            ALL_GROUP.to_string()
        } else {
            replacement.node.clone()
        };
        if !try_select(&self.controller, group, &selection) {
            self.config_dirty = true;
            return false;
        }
        true
    }

    fn has_fallback_group(&self) -> bool {
        self.all_nodes
            .iter()
            .any(|node| !self.candidates.contains(node))
    }

    fn choose_replacement(&self, target: Option<&str>, exclude: &str) -> Option<Replacement> {
        let now = Instant::now();
        let fresh = self.fresh_window();
        let fallback_mode = self.has_fallback_group()
            && !self.default_node.is_empty()
            && !self.candidates.contains(&self.default_node);

        let mut candidate_pool: Vec<String> = if fallback_mode {
            Vec::new()
        } else {
            self.candidates
                .iter()
                .filter(|node| node.as_str() != exclude)
                .filter(|node| self.node_fresh_ok(node, now, fresh))
                .cloned()
                .collect()
        };
        candidate_pool.sort_by_key(|node| self.candidate_key(target, node));
        if let Some(node) = candidate_pool.into_iter().next() {
            return Some(Replacement {
                node,
                use_all: false,
            });
        }

        if self.has_fallback_group() {
            let mut broad_pool: Vec<String> = self
                .all_nodes
                .iter()
                .filter(|node| node.as_str() != exclude)
                .filter(|node| self.nodes.get(*node).is_some_and(|state| state.ok))
                .cloned()
                .collect();
            broad_pool.sort_by_key(|node| self.candidate_key(target, node));
            if let Some(node) = broad_pool.into_iter().next() {
                return Some(Replacement { node, use_all: true });
            }
        }

        let pool_source: Vec<String> = if fallback_mode {
            self.all_nodes.clone()
        } else {
            self.candidates.clone()
        };
        let mut unknown_pool: Vec<String> = pool_source
            .iter()
            .filter(|node| node.as_str() != exclude)
            .filter(|node| {
                !self
                    .nodes
                    .get(*node)
                    .is_some_and(|state| state.checked && !state.ok)
            })
            .cloned()
            .collect();
        unknown_pool.sort_by_key(|node| self.candidate_key(target, node));
        if let Some(node) = unknown_pool.into_iter().next() {
            return Some(Replacement {
                node,
                use_all: fallback_mode,
            });
        }

        if fallback_mode {
            let mut all_pool: Vec<String> = self
                .all_nodes
                .iter()
                .filter(|node| node.as_str() != exclude)
                .cloned()
                .collect();
            all_pool.sort_by_key(|node| self.candidate_key(target, node));
            return all_pool.into_iter().next().map(|node| Replacement {
                node,
                use_all: true,
            });
        }

        self.candidates
            .iter()
            .find(|node| node.as_str() != exclude)
            .cloned()
            .map(|node| Replacement {
                node,
                use_all: false,
            })
    }

    fn candidate_key(&self, target: Option<&str>, node: &str) -> (u8, u64) {
        let target_health = target.and_then(|target| {
            self.target_health
                .get(target)
                .and_then(|results| results.get(node))
        });
        let failed = target_health.is_some_and(|health| health.checked && !health.ok) as u8;
        let delay = target_health
            .filter(|health| health.checked && health.ok)
            .and_then(|health| health.delay_ms)
            .or_else(|| self.nodes.get(node).and_then(|state| state.delay_ms))
            .unwrap_or(u64::MAX);
        (failed, delay)
    }

    fn active_nodes(&self) -> Vec<String> {
        let mut set = BTreeSet::new();
        if !self.default_node.is_empty() {
            set.insert(self.default_node.clone());
        }
        if let Some(node) = &self.exchange_node {
            set.insert(node.clone());
        }
        if let Some(node) = &self.all_nodes_pick {
            set.insert(node.clone());
        }
        for state in self.domains.values() {
            set.insert(state.node.clone());
        }
        set.into_iter().collect()
    }

    fn dispatch(&mut self) {
        if self.probe_urls.is_empty() {
            return;
        }
        self.dispatch_active();
        self.dispatch_hot_candidates();
        self.dispatch_targets();
        self.dispatch_node_sweep();
        self.dispatch_active_domains();
    }

    fn capacity_available(&self) -> bool {
        self.in_flight + u64::from(self.probe_redundancy) <= self.prober.workers as u64
    }

    fn start_batch(
        &mut self,
        node: &str,
        target_key: Option<String>,
        urls: &[String],
        timeout_ms: u64,
    ) -> bool {
        if urls.is_empty() || !self.capacity_available() {
            return false;
        }
        let redundancy = self.probe_redundancy.max(1);
        let batch_id = self.next_batch_id;
        self.next_batch_id += 1;
        let mut remaining = 0u32;
        for offset in 0..redundancy {
            let url = urls[(batch_id as usize + offset as usize) % urls.len()].clone();
            let job_id = self.next_job_id;
            self.next_job_id += 1;
            let job = ProbeJob {
                id: job_id,
                node: node.to_string(),
                url,
                timeout_ms,
            };
            if !self.prober.submit(job) {
                break;
            }
            self.job_batch.insert(job_id, batch_id);
            self.in_flight += 1;
            remaining += 1;
        }
        if remaining == 0 {
            return false;
        }
        self.batches.insert(
            batch_id,
            Batch {
                node: node.to_string(),
                target: target_key,
                remaining,
                ok: 0,
                min_delay: None,
                last_error: None,
            },
        );
        let state = self
            .nodes
            .entry(node.to_string())
            .or_insert_with(NodeState::default);
        state.in_flight += remaining;
        state.last_probe_start = Some(Instant::now());
        true
    }

    fn node_due(&self, node: &str) -> bool {
        self.nodes.get(node).is_none_or(|state| {
            let interval = if state.checked && !state.ok {
                self.fast_interval.saturating_mul(4)
            } else {
                self.fast_interval
            };
            state.in_flight == 0
                && state
                    .last_probe_start
                    .is_none_or(|last| last.elapsed() >= interval)
        })
    }

    fn dispatch_active(&mut self) {
        let active = self.active_nodes();
        let count = active.len();
        if count == 0 {
            return;
        }
        let urls = self.probe_urls.clone();
        let start = self.active_cursor % count;
        for offset in 0..count {
            if !self.capacity_available() {
                break;
            }
            let index = (start + offset) % count;
            let node = active[index].clone();
            if !self.node_due(&node) {
                continue;
            }
            self.start_batch(&node, None, &urls, self.fast_timeout_ms);
        }
        self.active_cursor = self.active_cursor.wrapping_add(1);
    }

    fn dispatch_hot_candidates(&mut self) {
        let candidates = self.candidates.clone();
        let count = candidates.len();
        if count == 0 {
            return;
        }
        let active: BTreeSet<String> = self.active_nodes().into_iter().collect();
        let urls = self.probe_urls.clone();
        let start = self.hot_cursor % count;
        for offset in 0..count {
            if !self.capacity_available() {
                break;
            }
            let index = (start + offset) % count;
            let node = candidates[index].clone();
            if active.contains(&node) || !self.node_due(&node) {
                continue;
            }
            self.start_batch(&node, None, &urls, self.fast_timeout_ms);
        }
        self.hot_cursor = self.hot_cursor.wrapping_add(1);
    }

    fn dispatch_targets(&mut self) {
        let Some(interval) = self.target_check_interval else {
            return;
        };
        if self
            .last_target_check
            .is_some_and(|last| last.elapsed() < interval)
        {
            return;
        }
        if !self.capacity_available() {
            return;
        }
        let targets: Vec<String> = self
            .connection_counts
            .iter()
            .filter(|(_, count)| **count >= self.min_connections)
            .map(|(target, _)| target.clone())
            .collect();
        if targets.is_empty() || self.all_nodes.is_empty() {
            return;
        }
        let pairs = targets.len() * self.all_nodes.len();
        for _ in 0..pairs.min(64) {
            let index = self.target_cursor % pairs;
            self.target_cursor = self.target_cursor.wrapping_add(1);
            let target = targets[index % targets.len()].clone();
            let node = self.all_nodes[index / targets.len()].clone();
            if self.nodes.get(&node).is_some_and(|state| state.in_flight > 0) {
                continue;
            }
            if !self.capacity_available() {
                return;
            }
            let urls = vec![target_url(&target)];
            if self.start_batch(&node, Some(target), &urls, self.slow_timeout_ms) {
                self.last_target_check = Some(Instant::now());
                return;
            }
        }
        self.last_target_check = Some(Instant::now());
    }

    fn urgent_sweep_needed(&self) -> bool {
        let now = Instant::now();
        let fresh = self.fresh_window();
        let candidate_ok = self
            .candidates
            .iter()
            .any(|node| self.node_fresh_ok(node, now, fresh));
        if candidate_ok {
            return false;
        }
        !self
            .all_nodes
            .iter()
            .any(|node| self.node_fresh_ok(node, now, fresh))
    }

    fn dispatch_node_sweep(&mut self) {
        let Some(interval) = self.node_check_interval else {
            return;
        };
        let urgent = self.urgent_sweep_needed();
        if !urgent
            && self
                .last_node_check
                .is_some_and(|last| last.elapsed() < interval)
        {
            return;
        }
        if self.all_nodes.is_empty() || !self.capacity_available() {
            return;
        }
        let urls = self.probe_urls.clone();
        let timeout_ms = if urgent {
            self.fast_timeout_ms
        } else {
            self.slow_timeout_ms
        };
        let mut sent = 0;
        for _ in 0..self.all_nodes.len() {
            if urgent && !self.capacity_available() {
                break;
            }
            let index = self.node_cursor % self.all_nodes.len();
            self.node_cursor = self.node_cursor.wrapping_add(1);
            let node = self.all_nodes[index].clone();
            if self.nodes.get(&node).is_some_and(|state| state.in_flight > 0) {
                continue;
            }
            if self.start_batch(&node, None, &urls, timeout_ms) {
                sent += 1;
                if !urgent {
                    self.last_node_check = Some(Instant::now());
                    return;
                }
            }
        }
        if sent > 0 || !urgent {
            self.last_node_check = Some(Instant::now());
        }
    }

    fn dispatch_active_domains(&mut self) {
        let Some(interval) = self.active_probe_interval else {
            return;
        };
        if self
            .last_active_probe
            .is_some_and(|last| last.elapsed() < interval)
        {
            return;
        }
        if self.domains.is_empty() || !self.capacity_available() {
            return;
        }
        for _ in 0..self.domains.len() {
            let index = self.active_domain_cursor % self.domains.len();
            self.active_domain_cursor = self.active_domain_cursor.wrapping_add(1);
            let Some((domain, _)) = self.domains.iter().nth(index) else {
                continue;
            };
            let domain = domain.clone();
            let node = self.domains[&domain].node.clone();
            if self.nodes.get(&node).is_some_and(|state| state.in_flight > 0) {
                continue;
            }
            if !self.capacity_available() {
                return;
            }
            let urls = vec![target_url(&domain)];
            if self.start_batch(&node, Some(domain), &urls, self.fast_timeout_ms) {
                self.last_active_probe = Some(Instant::now());
                return;
            }
        }
        self.last_active_probe = Some(Instant::now());
    }

    fn record_target_health(&mut self, target: &str, node: &str, health: Health) {
        self.target_health
            .entry(target.to_string())
            .or_default()
            .insert(node.to_string(), health);
    }

    pub fn frequent_targets(&self) -> Vec<String> {
        self.connection_counts
            .iter()
            .filter(|(_, count)| **count >= self.min_connections)
            .map(|(target, _)| target_url(target))
            .collect()
    }

    pub fn stats_json(&self) -> String {
        let connections = self
            .connection_counts
            .iter()
            .map(|(target, count)| {
                format!("{{\"target\":{},\"samples\":{count}}}", json_string(target))
            })
            .collect::<Vec<_>>()
            .join(",");
        let domains = self
            .domains
            .iter()
            .map(|(domain, state)| {
                format!(
                    "{{\"domain\":{},\"node\":{},\"group\":{}}}",
                    json_string(domain),
                    json_string(&state.node),
                    json_string(&domain_group(domain))
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        let node_health = self
            .nodes
            .iter()
            .map(|(node, state)| {
                format!(
                    "{{\"node\":{},\"checked\":{},\"ok\":{},\"delay_ms\":{},\"failures\":{}}}",
                    json_string(node),
                    state.checked,
                    state.ok,
                    optional_number(state.delay_ms),
                    state.consecutive_failures
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        let target_health = self
            .target_health
            .iter()
            .flat_map(|(target, results)| {
                results.iter().map(move |(node, health)| {
                    format!(
                        "{{\"target\":{},\"node\":{},\"ok\":{},\"delay_ms\":{}}}",
                        json_string(target),
                        json_string(node),
                        health.ok,
                        optional_number(health.delay_ms)
                    )
                })
            })
            .collect::<Vec<_>>()
            .join(",");
        let pool = format!(
            "{{\"workers\":{},\"in_flight\":{},\"redundancy\":{},\"fast_interval_ms\":{},\"fast_timeout_ms\":{}}}",
            self.prober.workers,
            self.in_flight,
            self.probe_redundancy,
            self.fast_interval.as_millis(),
            self.fast_timeout_ms
        );
        format!(
            "{{\"connections\":[{connections}],\"domains\":[{domains}],\"node_health\":[{node_health}],\"target_health\":[{target_health}],\"proxy_node\":{},\"exchange_node\":{},\"all_nodes_node\":{},\"pool\":{pool}}}",
            json_string(&self.default_node),
            self.exchange_node
                .as_deref()
                .map(json_string)
                .unwrap_or_else(|| "null".to_string()),
            self.all_nodes_pick
                .as_deref()
                .map(json_string)
                .unwrap_or_else(|| "null".to_string())
        )
    }

    pub fn start_test(
        &self,
        targets: Vec<String>,
        target_set: Option<String>,
        source: &str,
        respond: SyncSender<(u16, String)>,
    ) {
        let controller = self.controller.clone();
        let nodes = self.all_nodes.clone();
        let updates = self.test_tx.clone();
        let source = source.to_string();
        let timeout_ms = self.slow_timeout_ms;
        thread::spawn(move || {
            let json = run_all_node_test(
                &controller,
                &nodes,
                &targets,
                target_set.as_deref(),
                &source,
                timeout_ms,
                updates,
            );
            let _ = respond.send((200, json));
        });
    }
}

fn try_select(controller: &Controller, group: &str, selection: &str) -> bool {
    match controller.select(group, selection) {
        Ok(()) => true,
        Err(err) => {
            eprintln!("ssr-proxy: select {group} -> {selection} failed: {err}");
            false
        }
    }
}

struct NodeTestResult {
    success: u64,
    delay_sum: u64,
    results: Vec<(String, bool, Option<u64>)>,
}

impl Default for NodeTestResult {
    fn default() -> Self {
        Self {
            success: 0,
            delay_sum: 0,
            results: Vec::new(),
        }
    }
}

fn run_all_node_test(
    controller: &Controller,
    nodes: &[String],
    targets: &[String],
    target_set: Option<&str>,
    source: &str,
    timeout_ms: u64,
    updates: Sender<TestRecord>,
) -> String {
    let worker_count = nodes.len().clamp(1, 8);
    let slots: Vec<Mutex<Option<NodeTestResult>>> =
        (0..nodes.len()).map(|_| Mutex::new(None)).collect();
    thread::scope(|scope| {
        for worker in 0..worker_count {
            let controller = controller.clone();
            let updates = updates.clone();
            let slots = &slots;
            scope.spawn(move || {
                let mut index = worker;
                while index < nodes.len() {
                    let node = &nodes[index];
                    let mut result = NodeTestResult::default();
                    for target in targets {
                        let health = match controller.delay(node, target, timeout_ms) {
                            Ok(delay) => Health {
                                checked: true,
                                ok: true,
                                delay_ms: Some(delay),
                            },
                            Err(_) => Health {
                                checked: true,
                                ok: false,
                                delay_ms: None,
                            },
                        };
                        if health.ok {
                            result.success += 1;
                            result.delay_sum =
                                result.delay_sum.saturating_add(health.delay_ms.unwrap_or(0));
                        }
                        result.results.push((
                            target.clone(),
                            health.ok,
                            health.delay_ms,
                        ));
                        let _ = updates.send(TestRecord {
                            target: target.clone(),
                            node: node.to_string(),
                            health,
                        });
                    }
                    *slots[index].lock().unwrap_or_else(|e| e.into_inner()) = Some(result);
                    index += worker_count;
                }
            });
        }
    });

    let mut node_jsons: Vec<String> = Vec::with_capacity(nodes.len());
    let mut best: Option<(usize, u64, u64)> = None;
    for (index, slot) in slots.into_iter().enumerate() {
        let result = slot
            .into_inner()
            .unwrap_or_else(|e| e.into_inner())
            .unwrap_or_default();
        let average = result.delay_sum.checked_div(result.success);
        if result.success > 0 && !targets.is_empty() {
            let rate = u64::MAX - (result.success * 1_000_000 / targets.len() as u64);
            let delay = average.unwrap_or(u64::MAX);
            let replace = best.is_none_or(|(_, best_rate, best_delay)| {
                rate < best_rate || (rate == best_rate && delay < best_delay)
            });
            if replace {
                best = Some((index, rate, delay));
            }
        }
        let results_json = result
            .results
            .iter()
            .map(|(target, ok, delay)| {
                format!(
                    "{{\"target\":{},\"ok\":{},\"delay_ms\":{}}}",
                    json_string(target),
                    ok,
                    optional_number(*delay)
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        node_jsons.push(format!(
            "{{\"node\":{},\"success\":{},\"total\":{},\"success_rate\":{},\"average_delay_ms\":{},\"results\":[{}]}}",
            json_string(&nodes[index]),
            result.success,
            targets.len(),
            if targets.is_empty() {
                0.0
            } else {
                result.success as f64 / targets.len() as f64
            },
            optional_number(average),
            results_json
        ));
    }
    let best_json = best
        .map(|(index, _, _)| node_jsons[index].clone())
        .unwrap_or_else(|| "null".to_string());
    format!(
        "{{\"target_set\":{},\"source\":{},\"targets\":{},\"best\":{},\"nodes\":[{}]}}",
        target_set
            .map(json_string)
            .unwrap_or_else(|| "null".to_string()),
        json_string(source),
        json_string_array(targets),
        best_json,
        node_jsons.join(",")
    )
}

fn optional_number(value: Option<u64>) -> String {
    value
        .map(|value| value.to_string())
        .unwrap_or_else(|| "null".to_string())
}

fn json_string_array(values: &[String]) -> String {
    format!(
        "[{}]",
        values
            .iter()
            .map(|value| json_string(value))
            .collect::<Vec<_>>()
            .join(",")
    )
}

fn json_string(value: &str) -> String {
    crate::controller::json_quote(value)
}

pub fn domain_group(domain: &str) -> String {
    let mut hash = 0xcbf29ce484222325u64;
    for byte in domain.bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    format!("D_{hash:016X}")
}

pub fn target_url(target: &str) -> String {
    if target.starts_with("http://") || target.starts_with("https://") {
        target.to_string()
    } else if let Ok(address) = target.parse::<std::net::IpAddr>() {
        match address {
            std::net::IpAddr::V4(_) => format!("http://{target}/"),
            std::net::IpAddr::V6(_) => format!("http://[{target}]/"),
        }
    } else {
        format!("https://{target}/")
    }
}

fn is_dynamic_domain(domain: &str) -> bool {
    if domain.parse::<std::net::IpAddr>().is_ok()
        || domain == "localhost"
        || domain.ends_with(".local")
        || domain.ends_with(".lan")
    {
        return false;
    }
    !["binance.com", "binance.vision", "okx.com", "okex.com"]
        .iter()
        .any(|suffix| domain == *suffix || domain.ends_with(&format!(".{suffix}")))
}

pub fn probe_urls_from_env(value: Option<String>) -> Vec<String> {
    value
        .unwrap_or_else(|| {
            "https://www.gstatic.com/generate_204,https://www.google.com/generate_204".to_string()
        })
        .split(',')
        .map(str::trim)
        .filter(|url| !url.is_empty())
        .map(str::to_string)
        .collect()
}

pub fn api_timeout(probe_timeout_ms: u64) -> Duration {
    Duration::from_millis(probe_timeout_ms.saturating_add(2_000).max(2_000))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_groups_are_stable_and_distinct() {
        assert_eq!(domain_group("example.com"), domain_group("example.com"));
        assert_ne!(domain_group("example.com"), domain_group("example.org"));
    }

    #[test]
    fn creates_target_urls() {
        assert_eq!(target_url("example.com"), "https://example.com/");
        assert_eq!(target_url("1.2.3.4"), "http://1.2.3.4/");
        assert_eq!(target_url("2001:db8::1"), "http://[2001:db8::1]/");
        assert_eq!(target_url("http://example.com/a"), "http://example.com/a");
    }

    #[test]
    fn exchange_domains_keep_existing_group() {
        assert!(!is_dynamic_domain("www.okx.com"));
        assert!(is_dynamic_domain("example.com"));
    }

}

use std::sync::Arc;
use std::time::Duration;

use ssr_proxy::config::Config;
use ssr_proxy::control;
use ssr_proxy::node::Catalog;
use ssr_proxy::proxy;
use ssr_proxy::router::Router;
use ssr_proxy::subscription;

/// Retry delay after a failed subscription refresh, capped at this value.
const RETRY_REFRESH: Duration = Duration::from_secs(60);

#[tokio::main]
async fn main() {
    if let Err(err) = run().await {
        eprintln!("ssr-proxy: {err}");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), String> {
    let config = Config::from_env()?;
    raise_fd_limit();
    // Start immediately from the cached node list when it exists; refresh the
    // subscription in the background. Without a cache, fetch once up front.
    let (sub_nodes, from_cache) =
        match subscription::load_node_cache(&config.data_dir, &config.exclude_keywords) {
            Ok(nodes) => {
                eprintln!("ssr-proxy: using cached subscription, {} nodes", nodes.len());
                (nodes, true)
            }
            Err(cache_err) => {
                let nodes = subscription::fetch_nodes(&config.sub_url, &config.exclude_keywords)
                    .await
                    .map_err(|err| format!("{err}; cached subscription unavailable: {cache_err}"))?;
                subscription::save_node_cache(&config.data_dir, &nodes);
                (nodes, false)
            }
        };
    let catalog = Arc::new(Catalog::build(&sub_nodes, &config)?);
    eprintln!(
        "ssr-proxy: {} nodes, {} favourites",
        catalog.nodes().len(),
        catalog.favorites().len()
    );
    let router = Router::new(Arc::clone(&catalog), config.clone());

    let listener = proxy::bind(config.proxy_port, config.allow_lan).await?;
    let listen_desc = if config.allow_lan { "0.0.0.0" } else { "127.0.0.1" };
    eprintln!(
        "ssr-proxy: mixed HTTP/SOCKS proxy at {listen_desc}:{} (route TTL {}s)",
        config.proxy_port,
        config.route_ttl.as_secs()
    );

    if config.control_port != 0 {
        let router = Arc::clone(&router);
        let port = config.control_port;
        tokio::spawn(async move {
            if let Err(err) = control::serve(port, router).await {
                eprintln!("ssr-proxy: control API stopped: {err}");
            }
        });
    }

    if let Some(interval) = config.refresh_interval {
        let router = Arc::clone(&router);
        let sub_url = config.sub_url.clone();
        let excludes = config.exclude_keywords.clone();
        let base = config.clone();
        let data_dir = config.data_dir.clone();
        tokio::spawn(async move {
            // A cached start is stale by definition: refresh right away, and
            // retry on the short interval while the endpoint is unhappy.
            let mut delay = if from_cache {
                Duration::ZERO
            } else {
                interval
            };
            loop {
                tokio::time::sleep(delay).await;
                delay = match subscription::fetch_nodes(&sub_url, &excludes).await {
                    Ok(nodes) => {
                        subscription::save_node_cache(&data_dir, &nodes);
                        match router.catalog().replace_nodes(&nodes, &base) {
                            Ok(()) => {
                                // A pin stores an index into the old node list;
                                // the refreshed list may have moved a different
                                // node into that slot, so drop all pins.
                                router.clear_routes().await;
                                eprintln!(
                                    "ssr-proxy: subscription refreshed, {} nodes",
                                    router.catalog().nodes().len()
                                )
                            }
                            Err(err) => eprintln!("ssr-proxy: subscription refresh rejected: {err}"),
                        }
                        interval
                    }
                    Err(err) => {
                        eprintln!("ssr-proxy: subscription refresh failed: {err}");
                        interval.min(RETRY_REFRESH)
                    }
                };
            }
        });
    }

    proxy::serve(listener, router).await;
    Ok(())
}

/// Lift the soft `RLIMIT_NOFILE` to the hard limit. `systemd` user units default
/// to a soft limit of 1024, which a proxy exhausts as soon as clients leave
/// connections half-closed; the unit file sets `LimitNOFILE`, and this also
/// covers runs outside systemd (shell, container, nohup).
fn raise_fd_limit() {
    // Safe: getrlimit/setrlimit only read and write the process's own limit.
    unsafe {
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) != 0 {
            return;
        }
        if limit.rlim_cur < limit.rlim_max {
            limit.rlim_cur = limit.rlim_max;
            if libc::setrlimit(libc::RLIMIT_NOFILE, &limit) == 0 {
                eprintln!(
                    "ssr-proxy: fd limit raised to {}",
                    limit.rlim_cur
                );
            }
        }
    }
}

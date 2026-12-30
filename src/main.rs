use std::sync::Arc;

use ssr_proxy::config::Config;
use ssr_proxy::control;
use ssr_proxy::node::Catalog;
use ssr_proxy::proxy;
use ssr_proxy::router::Router;
use ssr_proxy::subscription;

#[tokio::main]
async fn main() {
    if let Err(err) = run().await {
        eprintln!("ssr-proxy: {err}");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), String> {
    let config = Config::from_env()?;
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
            if !from_cache {
                tokio::time::sleep(interval).await;
            }
            loop {
                let next = match subscription::fetch_nodes(&sub_url, &excludes).await {
                    Ok(nodes) => {
                        subscription::save_node_cache(&data_dir, &nodes);
                        match router.catalog().replace_nodes(&nodes, &base) {
                            Ok(()) => eprintln!(
                                "ssr-proxy: subscription refreshed, {} nodes",
                                router.catalog().nodes().len()
                            ),
                            Err(err) => eprintln!("ssr-proxy: subscription refresh rejected: {err}"),
                        }
                        interval
                    }
                    Err(err) => {
                        eprintln!("ssr-proxy: subscription refresh failed: {err}");
                        interval.min(std::time::Duration::from_secs(60))
                    }
                };
                tokio::time::sleep(next).await;
            }
        });
    }

    proxy::serve(listener, router).await;
    Ok(())
}

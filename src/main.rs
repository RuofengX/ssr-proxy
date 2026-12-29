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
    let sub_nodes = subscription::fetch_nodes(&config.sub_url, &config.exclude_keywords).await?;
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
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            ticker.tick().await;
            loop {
                ticker.tick().await;
                match subscription::fetch_nodes(&sub_url, &excludes).await {
                    Ok(nodes) => match router.catalog().replace_nodes(&nodes, &base) {
                        Ok(()) => eprintln!(
                            "ssr-proxy: subscription refreshed, {} nodes",
                            router.catalog().nodes().len()
                        ),
                        Err(err) => eprintln!("ssr-proxy: subscription refresh rejected: {err}"),
                    },
                    Err(err) => eprintln!("ssr-proxy: subscription refresh failed: {err}"),
                }
            }
        });
    }

    proxy::serve(listener, router).await;
    Ok(())
}

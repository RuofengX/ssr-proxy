//! ssr-proxy: a single-process subscription-to-local-proxy with per-domain smart routing.
//!
//! The binary speaks SOCKS5 and HTTP proxy on a mixed local port, dials AnyTLS
//! nodes from the subscription directly (no external proxy kernel), races the
//! favourite nodes for each new destination and pins the first working node for
//! a short TTL.

pub mod config;
pub mod control;
pub mod node;
pub mod probe;
pub mod proxy;
pub mod router;
pub mod subscription;
pub mod tls;

//! Authenticated, stale-fenced endpoint router process.

use faultkeep_services::{
    edge::RouterHttpHandler,
    edge_feed::{EdgeFeedClient, spawn_edge_feed},
    production::{Authentication, ListenerPolicy, RouterProcessConfig, TlsFiles, serve},
};
use signal_hook::{consts::TERM_SIGNALS, iterator::Signals};
use std::{
    collections::BTreeMap, env, error::Error, net::SocketAddr, path::Path, sync::Arc,
    time::Duration,
};

fn main() {
    tracing_subscriber::fmt().with_target(false).json().init();
    if let Err(error) = run(env::args().skip(1).collect()) {
        tracing::error!(error = %error, "router terminated");
        std::process::exit(1);
    }
}

fn run(arguments: Vec<String>) -> Result<(), Box<dyn Error>> {
    let options = parse_options(&arguments)?;
    let (controller, listen, health, policy, stale_after, authentication, tls) =
        if let Some(config) = options.get("config") {
            if options.len() != 1 {
                return Err("--config cannot be combined with direct listener flags".into());
            }
            let config = RouterProcessConfig::load(Path::new(config))?;
            (
                config.controller,
                config.listen,
                config.health_listen,
                config.listener,
                config.endpoint_stale_after,
                Authentication::mutual_tls(),
                Some(config.tls),
            )
        } else {
            require_exact(
                &options,
                &["listen", "controller", "tls-ca", "tls-cert", "tls-key"],
                &[
                    "health-listen",
                    "maximum-body-bytes",
                    "maximum-concurrency",
                    "request-timeout-ms",
                    "endpoint-stale-after-seconds",
                ],
            )?;
            require_https(required(&options, "controller")?)?;
            let listen = required(&options, "listen")?.parse::<SocketAddr>()?;
            let health = options
                .get("health-listen")
                .map_or(Ok(SocketAddr::from(([127, 0, 0, 1], 7082))), |value| {
                    value.parse()
                })?;
            let maximum_body = parse_or(&options, "maximum-body-bytes", 1024 * 1024)?;
            let maximum_concurrency = parse_or(&options, "maximum-concurrency", 4096)?;
            let timeout_ms = parse_or(&options, "request-timeout-ms", 30_000_u64)?;
            let stale_seconds = parse_or(&options, "endpoint-stale-after-seconds", 600_u64)?;
            if !(600..=86_400).contains(&stale_seconds) {
                return Err("endpoint staleness must preserve at least ten minutes".into());
            }
            (
                required(&options, "controller")?.to_owned(),
                listen,
                health,
                ListenerPolicy::new(
                    maximum_body,
                    maximum_concurrency,
                    Duration::from_millis(timeout_ms),
                )?,
                Duration::from_secs(stale_seconds),
                Authentication::mutual_tls(),
                Some(TlsFiles {
                    client_ca: required(&options, "tls-ca")?.into(),
                    certificate: required(&options, "tls-cert")?.into(),
                    private_key: required(&options, "tls-key")?.into(),
                }),
            )
        };
    let feed_tls = tls.clone().ok_or("TLS identity is required")?;
    let handler = Arc::new(RouterHttpHandler::with_upstream_tls(
        stale_after,
        &feed_tls,
    )?);
    let feed = spawn_edge_feed(
        EdgeFeedClient::new(&controller, &feed_tls, policy.request_timeout)?,
        handler.clone(),
        Duration::from_secs(1),
    );
    let server = serve(listen, health, policy, authentication, tls, handler)?;
    tracing::info!(listen = %server.listen, health_listen = %server.health_listen, "router started");
    let mut signals = Signals::new(TERM_SIGNALS)?;
    let _ = signals.forever().next();
    feed.shutdown();
    server.shutdown();
    tracing::info!("router stopped");
    Ok(())
}

fn parse_options(arguments: &[String]) -> Result<BTreeMap<String, String>, Box<dyn Error>> {
    let mut options = BTreeMap::new();
    let mut arguments = arguments.iter();
    while let Some(option) = arguments.next() {
        let name = option
            .strip_prefix("--")
            .filter(|name| !name.is_empty())
            .ok_or("arguments must be named options")?;
        let value = arguments.next().ok_or("option requires a value")?;
        if value.starts_with("--") || options.insert(name.to_owned(), value.clone()).is_some() {
            return Err("invalid or duplicate option".into());
        }
    }
    Ok(options)
}

fn require_exact(
    options: &BTreeMap<String, String>,
    required_names: &[&str],
    optional_names: &[&str],
) -> Result<(), Box<dyn Error>> {
    if required_names
        .iter()
        .any(|name| !options.contains_key(*name))
        || options.keys().any(|name| {
            !required_names.contains(&name.as_str()) && !optional_names.contains(&name.as_str())
        })
    {
        return Err("missing or unknown direct listener option".into());
    }
    Ok(())
}

fn required<'a>(
    options: &'a BTreeMap<String, String>,
    name: &str,
) -> Result<&'a str, Box<dyn Error>> {
    options
        .get(name)
        .map(String::as_str)
        .ok_or_else(|| "missing required option".into())
}

fn parse_or<T: std::str::FromStr>(
    options: &BTreeMap<String, String>,
    name: &str,
    default: T,
) -> Result<T, Box<dyn Error>>
where
    T::Err: Error + 'static,
{
    options
        .get(name)
        .map_or(Ok(default), |value| value.parse().map_err(Into::into))
}

fn require_https(value: &str) -> Result<(), Box<dyn Error>> {
    if value.starts_with("https://") && value.len() > "https://".len() {
        Ok(())
    } else {
        Err("controller must use https".into())
    }
}

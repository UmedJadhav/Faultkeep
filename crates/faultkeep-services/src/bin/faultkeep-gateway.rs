//! Authenticated, bounded function invocation gateway process.

use faultkeep_control::store::PostgresTlsConfig;
use faultkeep_functions::postgres_store::{InvocationStoreBounds, PostgresInvocationStore};
use faultkeep_services::{
    async_dispatch::{
        AsyncDispatcher, AsyncDispatcherService, CurrentRevisionCatalog, spawn_async_dispatcher,
    },
    capacity_client::ControllerCapacityDemandClient,
    edge::{GatewayHttpHandler, load_gateway_callers},
    edge_feed::{EdgeFeedClient, spawn_edge_feed},
    production::{Authentication, GatewayProcessConfig, ListenerPolicy, TlsFiles, serve},
    router_delivery::RouterInvocationClient,
};
use signal_hook::{consts::TERM_SIGNALS, iterator::Signals};
use std::{
    collections::BTreeMap, env, error::Error, fs, net::SocketAddr, num::NonZeroUsize, path::Path,
    sync::Arc, time::Duration,
};

fn main() {
    tracing_subscriber::fmt().with_target(false).json().init();
    if let Err(error) = run(env::args().skip(1).collect()) {
        tracing::error!(error = %error, "gateway terminated");
        std::process::exit(1);
    }
}

fn run(arguments: Vec<String>) -> Result<(), Box<dyn Error>> {
    let options = parse_options(&arguments)?;
    let (
        controller,
        router,
        listen,
        health,
        policy,
        stale_after,
        authentication,
        tls,
        durable,
        dispatcher_enabled,
        dispatcher_batch,
    ) = if let Some(config) = options.get("config") {
        if options.len() != 1 {
            return Err("--config cannot be combined with direct listener flags".into());
        }
        let config = GatewayProcessConfig::load(Path::new(config))?;
        (
            config.controller,
            config.router,
            config.listen,
            config.health_listen,
            config.listener,
            config.endpoint_stale_after,
            Authentication::mutual_tls(),
            Some(config.tls),
            Some((
                config.database_url_file,
                config.database_ca_file,
                config.caller_authorization_file,
                config.database_max_connections,
                config.database_timeout,
                config.database_reconnect_attempts,
                config.database_reconnect_backoff,
            )),
            config.async_dispatch_enabled,
            config.async_dispatch_max_batch,
        )
    } else {
        require_exact(
            &options,
            &[
                "listen",
                "controller",
                "router",
                "tls-ca",
                "tls-cert",
                "tls-key",
            ],
            &[
                "health-listen",
                "maximum-body-bytes",
                "maximum-concurrency",
                "request-timeout-ms",
                "endpoint-stale-after-seconds",
            ],
        )?;
        require_https(required(&options, "controller")?)?;
        require_https(required(&options, "router")?)?;
        let listen = required(&options, "listen")?.parse::<SocketAddr>()?;
        let health = options
            .get("health-listen")
            .map_or(Ok(SocketAddr::from(([127, 0, 0, 1], 7083))), |value| {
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
            required(&options, "router")?.to_owned(),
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
            None,
            false,
            NonZeroUsize::new(32).ok_or("invalid dispatcher batch")?,
        )
    };
    let feed_tls = tls.clone().ok_or("TLS identity is required")?;
    let function_delivery = Arc::new(RouterInvocationClient::new(
        &router,
        &feed_tls,
        policy.request_timeout,
    )?);
    let revision_catalog = Arc::new(CurrentRevisionCatalog::new(Duration::from_secs(30))?);
    let capacity_demand = Arc::new(ControllerCapacityDemandClient::new(
        &controller,
        &feed_tls,
        policy.request_timeout,
    )?);
    let mut durable_store = None;
    let handler = if let Some((
        database_url_file,
        database_ca_file,
        callers_file,
        max_connections,
        timeout,
        reconnect_attempts,
        reconnect_backoff,
    )) = durable
    {
        let database_url = read_credential(&database_url_file)?;
        let database_ca = fs::read(&database_ca_file)?;
        let tls = PostgresTlsConfig::new(
            database_ca,
            reconnect_attempts,
            u64::try_from(reconnect_backoff.as_millis())?,
        )?;
        let store = Arc::new(PostgresInvocationStore::connect_tls(
            &database_url,
            InvocationStoreBounds {
                max_connections,
                query_timeout_ms: u64::try_from(timeout.as_millis())?,
                transaction_retries: 3,
            },
            tls,
        )?);
        durable_store = Some(Arc::clone(&store));
        Arc::new(
            GatewayHttpHandler::with_async_store(
                stale_after,
                store,
                load_gateway_callers(&callers_file)?,
            )?
            .with_capacity_demand(capacity_demand)
            .with_revision_catalog(Arc::clone(&revision_catalog))
            .with_function_delivery(Arc::clone(&function_delivery)),
        )
    } else {
        Arc::new(
            GatewayHttpHandler::new(stale_after)
                .with_capacity_demand(capacity_demand)
                .with_revision_catalog(Arc::clone(&revision_catalog))
                .with_function_delivery(Arc::clone(&function_delivery)),
        )
    };
    let dispatcher = if dispatcher_enabled {
        let store = durable_store.ok_or("async dispatcher requires durable queue")?;
        let dispatcher = Arc::new(AsyncDispatcher::new(
            store,
            function_delivery,
            "gateway-dispatcher".into(),
            epoch_millis().max(1),
            30_000,
        )?);
        AsyncDispatcherService::enabled(dispatcher, Arc::clone(&revision_catalog), dispatcher_batch)
    } else {
        AsyncDispatcherService::disabled(Arc::clone(&revision_catalog), dispatcher_batch)
    };
    tracing::info!(enabled = dispatcher_enabled, "async dispatcher configured");
    let dispatcher = dispatcher_enabled
        .then(|| spawn_async_dispatcher(dispatcher, Duration::from_millis(100)))
        .transpose()?;
    let feed = spawn_edge_feed(
        EdgeFeedClient::new(&controller, &feed_tls, policy.request_timeout)?,
        handler.clone(),
        Duration::from_secs(1),
    );
    let server = serve(listen, health, policy, authentication, tls, handler)?;
    tracing::info!(listen = %server.listen, health_listen = %server.health_listen, "gateway started");
    let mut signals = Signals::new(TERM_SIGNALS)?;
    let _ = signals.forever().next();
    feed.shutdown();
    if let Some(dispatcher) = dispatcher {
        dispatcher.shutdown();
    }
    server.shutdown();
    tracing::info!("gateway stopped");
    Ok(())
}

fn epoch_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|duration| u64::try_from(duration.as_millis()).ok())
        .unwrap_or(u64::MAX)
}

fn read_credential(path: &Path) -> Result<String, Box<dyn Error>> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.file_type().is_file() || metadata.len() == 0 || metadata.len() > 16 * 1024 {
        return Err("invalid database credential file".into());
    }
    let value = fs::read_to_string(path)?;
    let value = value.trim_end_matches(['\r', '\n']);
    if value.is_empty() || value.bytes().any(|byte| byte.is_ascii_control()) {
        return Err("invalid database credential".into());
    }
    Ok(value.to_owned())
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
        Err("endpoint must use https".into())
    }
}

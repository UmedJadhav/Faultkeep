//! Production controller process entrypoint.

use faultkeep_control::daemon::{
    ControllerConfig, DaemonError, RunningController, database_url_with_password,
};
use std::error::Error;
use std::fmt;
use std::path::PathBuf;

fn main() {
    tracing_subscriber::fmt()
        .with_target(false)
        .compact()
        .init();
    if let Err(error) = run() {
        tracing::error!(error = %Redacted(error.as_ref()), "controller exited");
        std::process::exit(1);
    }
}

fn run() -> Result<(), Box<dyn Error>> {
    let launch = parse_launch(std::env::args_os().skip(1))?;
    block_shutdown_signals()?;
    let controller = match launch {
        Launch::Config(path) => RunningController::start(ControllerConfig::from_file(&path)?)?,
        Launch::Direct(options) => {
            let database_url = database_url_with_password(
                options.database.as_deref().ok_or(CliError)?,
                &PathBuf::from(options.database_password_file.as_deref().ok_or(CliError)?),
            )?;
            RunningController::start_with_database_url(options.into_config()?, database_url)?
        }
    };
    wait_for_shutdown_signal()?;
    controller.shutdown()?;
    Ok(())
}

fn parse_launch(arguments: impl Iterator<Item = std::ffi::OsString>) -> Result<Launch, CliError> {
    let arguments = arguments
        .map(|value| value.into_string().map_err(|_| CliError))
        .collect::<Result<Vec<_>, _>>()?;
    if arguments.first().is_some_and(|value| value == "--config") {
        if arguments.len() != 2 {
            return Err(CliError);
        }
        let path = PathBuf::from(&arguments[1]);
        if !path.is_absolute() {
            return Err(CliError);
        }
        return Ok(Launch::Config(path));
    }
    let mut options = DirectOptions::default();
    let mut index = 0;
    while index < arguments.len() {
        let flag = arguments.get(index).ok_or(CliError)?;
        if flag == "--dev-loopback" {
            if options.development_loopback {
                return Err(CliError);
            }
            options.development_loopback = true;
            index = index.checked_add(1).ok_or(CliError)?;
            continue;
        }
        let value = arguments
            .get(index.saturating_add(1))
            .ok_or(CliError)?
            .clone();
        let slot = match flag.as_str() {
            "--listen" => &mut options.listen,
            "--tls-ca" => &mut options.tls_ca,
            "--tls-cert" => &mut options.tls_cert,
            "--tls-key" => &mut options.tls_key,
            "--database" => &mut options.database,
            "--database-password-file" => &mut options.database_password_file,
            "--database-ca" => &mut options.database_ca,
            "--object-provider" => &mut options.object_provider,
            "--secret-provider" => &mut options.secret_provider,
            _ => return Err(CliError),
        };
        if slot.replace(value).is_some() {
            return Err(CliError);
        }
        index = index.checked_add(2).ok_or(CliError)?;
    }
    options.validate()?;
    Ok(Launch::Direct(options))
}

enum Launch {
    Config(PathBuf),
    Direct(DirectOptions),
}

#[derive(Default)]
struct DirectOptions {
    listen: Option<String>,
    tls_ca: Option<String>,
    tls_cert: Option<String>,
    tls_key: Option<String>,
    database: Option<String>,
    database_password_file: Option<String>,
    database_ca: Option<String>,
    object_provider: Option<String>,
    secret_provider: Option<String>,
    development_loopback: bool,
}

impl DirectOptions {
    fn validate(&self) -> Result<(), CliError> {
        let required = [
            &self.listen,
            &self.tls_ca,
            &self.tls_cert,
            &self.tls_key,
            &self.database,
            &self.database_password_file,
            &self.database_ca,
            &self.object_provider,
            &self.secret_provider,
        ];
        if required.into_iter().any(Option::is_none) {
            return Err(CliError);
        }
        let listen: std::net::SocketAddr = self
            .listen
            .as_deref()
            .ok_or(CliError)?
            .parse()
            .map_err(|_| CliError)?;
        if !self.development_loopback || !listen.ip().is_loopback() {
            return Err(CliError);
        }
        for endpoint in [&self.object_provider, &self.secret_provider] {
            let endpoint = endpoint.as_deref().ok_or(CliError)?;
            if endpoint.len() > 2_048 || !endpoint.starts_with("https://") {
                return Err(CliError);
            }
        }
        for path in [
            &self.tls_ca,
            &self.tls_cert,
            &self.tls_key,
            &self.database_password_file,
            &self.database_ca,
        ] {
            if !PathBuf::from(path.as_deref().ok_or(CliError)?).is_absolute() {
                return Err(CliError);
            }
        }
        Ok(())
    }

    fn into_config(self) -> Result<ControllerConfig, CliError> {
        let listen = self.listen.ok_or(CliError)?.parse().map_err(|_| CliError)?;
        Ok(ControllerConfig {
            schema_version: 1,
            listen,
            database_url_file: PathBuf::from(self.database_password_file.ok_or(CliError)?),
            database_ca_file: PathBuf::from(self.database_ca.ok_or(CliError)?),
            tls_certificate: PathBuf::from(self.tls_cert.ok_or(CliError)?),
            tls_private_key: PathBuf::from(self.tls_key.ok_or(CliError)?),
            tls_client_ca: Some(PathBuf::from(self.tls_ca.ok_or(CliError)?)),
            operator_authorization_file: None,
            oidc_authorization_file: None,
            control_authorization_file: None,
            edge_authorization_file: None,
            development_allow_unauthorized_loopback: self.development_loopback,
            audit_sink: faultkeep_control::daemon::AuditSink::Journal,
            object_provider: self.object_provider.ok_or(CliError)?,
            secret_provider: self.secret_provider.ok_or(CliError)?,
            artifact_signing_key_id: "platform-artifacts-v1".into(),
            controller_id: Some(format!("development-controller-{}", std::process::id())),
            controller_id_file: None,
            database_connections: 8,
            database_timeout_ms: 5_000,
            transaction_retries: 3,
            database_reconnect_attempts: 3,
            database_reconnect_backoff_ms: 250,
            leader_lease_ms: 15_000,
            leader_renew_ms: 5_000,
            request_workers: 8,
            connection_queue: 128,
            request_timeout_ms: 3_000,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;

    fn arguments<'a>(values: &'a [&'a str]) -> impl Iterator<Item = OsString> + 'a {
        values.iter().map(OsString::from)
    }

    #[test]
    fn config_and_direct_modes_are_exclusive_and_strict() {
        assert!(matches!(
            parse_launch(arguments(&["--config", "/etc/faultkeep/controller.toml"])),
            Ok(Launch::Config(_))
        ));
        assert!(
            parse_launch(arguments(&[
                "--config",
                "/etc/faultkeep/controller.toml",
                "--listen",
                "127.0.0.1:1"
            ]))
            .is_err()
        );
        assert!(matches!(
            parse_launch(arguments(&[
                "--listen",
                "127.0.0.1:7443",
                "--tls-ca",
                "/etc/faultkeep/ca.pem",
                "--tls-cert",
                "/etc/faultkeep/node.pem",
                "--tls-key",
                "/etc/faultkeep/node.key",
                "--database",
                "postgres://faultkeep@127.0.0.1/faultkeep",
                "--database-password-file",
                "/run/credentials/database.password",
                "--database-ca",
                "/run/credentials/database-ca.pem",
                "--object-provider",
                "https://127.0.0.1:7500",
                "--secret-provider",
                "https://127.0.0.1:7600",
                "--dev-loopback",
            ])),
            Ok(Launch::Direct(_))
        ));
    }

    #[test]
    fn direct_mode_rejects_duplicates_missing_values_and_plaintext_providers() {
        assert!(
            parse_launch(arguments(&[
                "--listen",
                "127.0.0.1:1",
                "--listen",
                "127.0.0.1:2"
            ]))
            .is_err()
        );
        assert!(parse_launch(arguments(&["--listen"])).is_err());
        let values = [
            "--listen",
            "127.0.0.1:7443",
            "--tls-ca",
            "/ca",
            "--tls-cert",
            "/cert",
            "--tls-key",
            "/key",
            "--database",
            "postgres://user@db/name",
            "--database-password-file",
            "/password",
            "--object-provider",
            "http://object",
            "--secret-provider",
            "https://secret",
        ];
        assert!(parse_launch(arguments(&values)).is_err());

        let remote = [
            "--listen",
            "192.0.2.10:7443",
            "--tls-ca",
            "/ca",
            "--tls-cert",
            "/cert",
            "--tls-key",
            "/key",
            "--database",
            "postgres://user@db/name",
            "--database-password-file",
            "/password",
            "--database-ca",
            "/database-ca",
            "--object-provider",
            "https://object",
            "--secret-provider",
            "https://secret",
            "--dev-loopback",
        ];
        assert!(parse_launch(arguments(&remote)).is_err());
    }
}

#[cfg(unix)]
fn block_shutdown_signals() -> Result<(), DaemonError> {
    shutdown_signals()
        .thread_block()
        .map_err(|error| DaemonError::Io(error.into()))
}

#[cfg(unix)]
fn wait_for_shutdown_signal() -> Result<(), DaemonError> {
    shutdown_signals()
        .wait()
        .map(|_| ())
        .map_err(|error| DaemonError::Io(error.into()))
}

#[cfg(unix)]
fn shutdown_signals() -> nix::sys::signal::SigSet {
    use nix::sys::signal::{SigSet, Signal};
    let mut signals = SigSet::empty();
    signals.add(Signal::SIGINT);
    signals.add(Signal::SIGTERM);
    signals
}

#[cfg(not(unix))]
fn block_shutdown_signals() -> Result<(), DaemonError> {
    Err(DaemonError::InvalidConfig("unsupported signal platform"))
}

#[cfg(not(unix))]
fn wait_for_shutdown_signal() -> Result<(), DaemonError> {
    Err(DaemonError::InvalidConfig("unsupported signal platform"))
}

struct Redacted<'a>(&'a dyn Error);
impl fmt::Display for Redacted<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0.to_string())
    }
}

#[derive(Debug)]
struct CliError;
impl fmt::Display for CliError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("usage: faultkeep-controller --config /absolute/path")
    }
}
impl Error for CliError {}

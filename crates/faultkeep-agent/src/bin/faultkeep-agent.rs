//! Production node-agent executable.

use faultkeep_agent::daemon::{AgentConfig, NodeIdentity, ShutdownToken, run_agent};
use std::{
    collections::BTreeSet,
    env,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    process::ExitCode,
};

fn main() -> ExitCode {
    match execute() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("faultkeep-agent: {error}");
            ExitCode::FAILURE
        }
    }
}

fn execute() -> Result<(), Box<dyn std::error::Error>> {
    let config = parse_config(env::args_os().skip(1))?;
    let shutdown = ShutdownToken::default();
    shutdown.install_signals()?;
    run_agent(config, shutdown)?;
    Ok(())
}

fn parse_config(
    arguments: impl IntoIterator<Item = std::ffi::OsString>,
) -> Result<AgentConfig, Box<dyn std::error::Error>> {
    let arguments = arguments.into_iter().collect::<Vec<_>>();
    let mut config_path = None;
    let mut controller = None;
    let mut node_id = None;
    let mut advertise_address = None;
    let mut tls_ca = None;
    let mut tls_certificate = None;
    let mut tls_private_key = None;
    let mut worker_listen = None;
    let mut gateway_spki_sha256 = BTreeSet::new();
    let mut index = 0;
    while index < arguments.len() {
        let flag = arguments[index].to_str().ok_or("argument is not UTF-8")?;
        let value = arguments.get(index + 1).ok_or("flag value is missing")?;
        let destination = match flag {
            "--config" => &mut config_path,
            "--controller" => &mut controller,
            "--node-id" => &mut node_id,
            "--advertise-address" => &mut advertise_address,
            "--tls-ca" => &mut tls_ca,
            "--tls-cert" => &mut tls_certificate,
            "--tls-key" => &mut tls_private_key,
            "--worker-listen" => &mut worker_listen,
            "--gateway-spki-sha256" => {
                let digest = value
                    .to_str()
                    .ok_or("gateway SPKI digest is not UTF-8")?
                    .to_owned();
                if !gateway_spki_sha256.insert(digest) {
                    return Err("gateway SPKI digest is duplicated".into());
                }
                index += 2;
                continue;
            }
            _ => return Err("unknown agent flag".into()),
        };
        if destination.replace(value.clone()).is_some() {
            return Err("agent flag is duplicated".into());
        }
        index += 2;
    }
    let identity = NodeIdentity {
        node_id: node_id
            .and_then(|value| value.into_string().ok())
            .ok_or("node identity is required")?,
        advertise_address: advertise_address
            .and_then(|value| {
                value
                    .to_str()
                    .and_then(|value| value.parse::<IpAddr>().ok())
            })
            .or_else(|| {
                worker_listen
                    .as_ref()
                    .and_then(|value| value.to_str())
                    .and_then(|value| value.parse::<SocketAddr>().ok())
                    .map(|address| address.ip())
            })
            .ok_or("advertise address is required")?,
        tls_ca: PathBuf::from(tls_ca.ok_or("TLS CA is required")?),
        tls_certificate: PathBuf::from(tls_certificate.ok_or("TLS certificate is required")?),
        tls_private_key: PathBuf::from(tls_private_key.ok_or("TLS private key is required")?),
    };
    let mut config = if let Some(path) = config_path {
        if controller.is_some() || worker_listen.is_some() || !gateway_spki_sha256.is_empty() {
            return Err("configuration values cannot be overridden by command-line flags".into());
        }
        AgentConfig::load(&PathBuf::from(path))?
    } else {
        let controller = controller
            .and_then(|value| value.into_string().ok())
            .ok_or("controller is required")?;
        let mut config = AgentConfig::direct(controller, identity.clone())?;
        config.worker_listen = match worker_listen {
            Some(value) => Some(
                value
                    .to_str()
                    .ok_or("worker address is not UTF-8")?
                    .parse::<SocketAddr>()?,
            ),
            None => None,
        };
        config.gateway_spki_sha256 = gateway_spki_sha256;
        config
    };
    config.node_identity = Some(identity);
    config.validate()?;
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::parse_config;
    use std::{
        collections::BTreeSet,
        ffi::OsString,
        fs,
        net::IpAddr,
        time::{SystemTime, UNIX_EPOCH},
    };

    const PACKAGED_CONFIG: &str = include_str!("../../../../packaging/config/agent.toml");

    #[test]
    fn configuration_values_cannot_be_overridden() {
        let arguments = [
            OsString::from("--controller"),
            OsString::from("https://controller.invalid"),
            OsString::from("--config"),
            OsString::from("/etc/faultkeep/agent.toml"),
            OsString::from("--node-id"),
            OsString::from("worker-1"),
            OsString::from("--advertise-address"),
            OsString::from("192.0.2.10"),
            OsString::from("--tls-ca"),
            OsString::from("/ca"),
            OsString::from("--tls-cert"),
            OsString::from("/cert"),
            OsString::from("--tls-key"),
            OsString::from("/key"),
        ];
        assert!(parse_config(arguments).is_err());
    }

    #[test]
    fn unknown_direct_flag_is_rejected() {
        let arguments = [OsString::from("--unexpected"), OsString::from("value")];
        assert!(parse_config(arguments).is_err());
    }

    #[test]
    fn authenticated_direct_mode_accepts_exact_required_flags() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("test clock must be valid")
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "faultkeep-agent-cli-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir(&root).expect("temporary directory must be created");
        let ca = root.join("ca.pem");
        let certificate = root.join("node.pem");
        let key = root.join("node.key");
        for path in [&ca, &certificate, &key] {
            fs::write(path, "credential").expect("credential fixture must be written");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&key, fs::Permissions::from_mode(0o440))
                .expect("private key permissions must be set");
        }
        let arguments = [
            OsString::from("--controller"),
            OsString::from("https://controller.invalid:7443"),
            OsString::from("--node-id"),
            OsString::from("worker-1"),
            OsString::from("--advertise-address"),
            OsString::from("192.0.2.10"),
            OsString::from("--tls-ca"),
            ca.into_os_string(),
            OsString::from("--tls-cert"),
            certificate.into_os_string(),
            OsString::from("--tls-key"),
            key.into_os_string(),
        ];
        let config = parse_config(arguments).expect("direct mode must validate");
        assert_eq!(
            config
                .node_identity
                .as_ref()
                .expect("direct identity must exist")
                .node_id,
            "worker-1"
        );
        assert_eq!(
            config
                .node_identity
                .as_ref()
                .expect("direct identity must exist")
                .advertise_address,
            "192.0.2.10".parse::<IpAddr>().expect("address")
        );
        fs::remove_dir_all(root).expect("temporary directory must be removed");
    }

    #[test]
    fn direct_mode_accepts_exact_worker_trust_policy() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("test clock must be valid")
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "faultkeep-agent-worker-cli-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir(&root).expect("temporary directory must be created");
        let ca = root.join("ca.pem");
        let certificate = root.join("node.pem");
        let key = root.join("node.key");
        for path in [&ca, &certificate, &key] {
            fs::write(path, "credential").expect("credential fixture must be written");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&key, fs::Permissions::from_mode(0o440))
                .expect("private key permissions must be set");
        }
        let digest = "a".repeat(64);
        let arguments = [
            OsString::from("--controller"),
            OsString::from("https://controller.invalid:7443"),
            OsString::from("--node-id"),
            OsString::from("worker-1"),
            OsString::from("--tls-ca"),
            ca.into_os_string(),
            OsString::from("--tls-cert"),
            certificate.into_os_string(),
            OsString::from("--tls-key"),
            key.into_os_string(),
            OsString::from("--worker-listen"),
            OsString::from("192.0.2.10:7444"),
            OsString::from("--gateway-spki-sha256"),
            OsString::from(&digest),
        ];
        let config = parse_config(arguments).expect("worker policy must validate");
        assert_eq!(
            config.worker_listen,
            Some("192.0.2.10:7444".parse().expect("address"))
        );
        assert_eq!(
            config
                .node_identity
                .as_ref()
                .expect("worker identity")
                .advertise_address,
            "192.0.2.10".parse::<IpAddr>().expect("address")
        );
        assert_eq!(config.gateway_spki_sha256, BTreeSet::from([digest]));
        fs::remove_dir_all(root).expect("temporary directory must be removed");
    }

    #[test]
    fn packaged_worker_policy_accepts_an_identity_overlay() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("test clock must be valid")
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "faultkeep-agent-config-cli-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir(&root).expect("temporary directory must be created");
        let config_path = root.join("agent.toml");
        let ca = root.join("ca.pem");
        let certificate = root.join("node.pem");
        let key = root.join("node.key");
        fs::write(&config_path, PACKAGED_CONFIG).expect("config fixture must be written");
        for path in [&ca, &certificate, &key] {
            fs::write(path, "credential").expect("credential fixture must be written");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&key, fs::Permissions::from_mode(0o440))
                .expect("private key permissions must be set");
        }
        let arguments = [
            OsString::from("--config"),
            config_path.into_os_string(),
            OsString::from("--node-id"),
            OsString::from("worker-1"),
            OsString::from("--advertise-address"),
            OsString::from("192.0.2.10"),
            OsString::from("--tls-ca"),
            ca.into_os_string(),
            OsString::from("--tls-cert"),
            certificate.into_os_string(),
            OsString::from("--tls-key"),
            key.into_os_string(),
        ];
        let config = parse_config(arguments).expect("packaged worker policy must validate");
        assert_eq!(
            config.worker_listen,
            Some("0.0.0.0:7444".parse().expect("address"))
        );
        assert_eq!(config.gateway_spki_sha256.len(), 1);
        assert_eq!(
            config
                .node_identity
                .as_ref()
                .expect("identity overlay")
                .node_id,
            "worker-1"
        );
        fs::remove_dir_all(root).expect("temporary directory must be removed");
    }
}

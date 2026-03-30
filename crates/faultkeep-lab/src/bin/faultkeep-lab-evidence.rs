//! Authenticated measured-evidence and bounded host-operation command.
use faultkeep_lab::evidence;
use std::{collections::BTreeMap, net::IpAddr, path::PathBuf};

fn main() {
    if let Err(error) = execute() {
        eprintln!("faultkeep-lab-evidence: {error}");
        std::process::exit(1);
    }
}
fn execute() -> Result<(), Box<dyn std::error::Error>> {
    let mut arguments = std::env::args().skip(1);
    let command = arguments.next().ok_or("missing command")?;
    let values = flags(arguments)?;
    match command.as_str() {
        "observe" => {
            exact(
                &values,
                &[
                    "--run-id",
                    "--case",
                    "--source",
                    "--key-id",
                    "--key",
                    "--probe-result",
                ],
            )?;
            let item = evidence::observe(
                required(&values, "--run-id")?,
                required(&values, "--case")?,
                required(&values, "--source")?,
                required(&values, "--key-id")?,
                &PathBuf::from(required(&values, "--key")?),
                &PathBuf::from(required(&values, "--probe-result")?),
            )?;
            println!("{}", serde_json::to_string(&item)?);
        }
        "merge" => {
            exact(
                &values,
                &[
                    "--run-id",
                    "--started",
                    "--finished",
                    "--topology",
                    "--inputs",
                    "--trust",
                    "--output",
                ],
            )?;
            evidence::merge(
                required(&values, "--run-id")?.to_owned(),
                required(&values, "--started")?.parse()?,
                required(&values, "--finished")?.parse()?,
                &PathBuf::from(required(&values, "--topology")?),
                &PathBuf::from(required(&values, "--inputs")?),
                &PathBuf::from(required(&values, "--trust")?),
                &PathBuf::from(required(&values, "--output")?),
            )?;
        }
        "database-backup" => {
            optional_exact(&values, &["--output"], "--database")?;
            evidence::database_backup(
                values.get("--database").map_or("faultkeep", String::as_str),
                &PathBuf::from(required(&values, "--output")?),
            )?;
        }
        "database-restore" => {
            optional_exact(&values, &["--input"], "--database")?;
            evidence::database_restore(
                values.get("--database").map_or("faultkeep", String::as_str),
                &PathBuf::from(required(&values, "--input")?),
            )?;
        }
        "inject-network-partition" => {
            exact(&values, &["--peer", "--duration"])?;
            evidence::inject_network_partition(
                required(&values, "--peer")?.parse::<IpAddr>()?,
                required(&values, "--duration")?.parse()?,
            )?;
        }
        "inject-expired-assignment" => {
            exact(&values, &[])?;
            let report = evidence::probe_expired_assignment()?;
            println!("{}", serde_json::to_string(&report)?);
        }
        _ => return Err("unknown command".into()),
    }
    Ok(())
}
fn flags(
    arguments: impl Iterator<Item = String>,
) -> Result<BTreeMap<String, String>, &'static str> {
    let values = arguments.collect::<Vec<_>>();
    if values.len() % 2 != 0 {
        return Err("flag value missing");
    }
    let mut output = BTreeMap::new();
    for pair in values.chunks_exact(2) {
        if !pair[0].starts_with("--") || output.insert(pair[0].clone(), pair[1].clone()).is_some() {
            return Err("invalid or duplicate flag");
        }
    }
    Ok(output)
}
fn required<'a>(values: &'a BTreeMap<String, String>, name: &str) -> Result<&'a str, &'static str> {
    values
        .get(name)
        .map(String::as_str)
        .ok_or("required flag missing")
}

fn exact(values: &BTreeMap<String, String>, names: &[&str]) -> Result<(), &'static str> {
    if values.len() == names.len() && names.iter().all(|name| values.contains_key(*name)) {
        Ok(())
    } else {
        Err("command flags are incomplete or unexpected")
    }
}

fn optional_exact(
    values: &BTreeMap<String, String>,
    required_names: &[&str],
    optional: &str,
) -> Result<(), &'static str> {
    if required_names.iter().all(|name| values.contains_key(*name))
        && values
            .keys()
            .all(|name| name == optional || required_names.iter().any(|required| name == required))
    {
        Ok(())
    } else {
        Err("command flags are incomplete or unexpected")
    }
}

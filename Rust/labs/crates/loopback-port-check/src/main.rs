//! Program: loopback-port-check
//! Purpose: List which TCP ports accept connections on this machine's loopback
//!          interface (a local hardening check).
//! Usage:   loopback-port-check [--ports SPEC] [--timeout-ms N] [--workers N] [--ipv6]
//! Scope:   Loopback only (127.0.0.1 or ::1). There is intentionally no target
//!          option. Services bound only to a LAN address are not visible here;
//!          compare with `ss -tlnp` (Linux) or `Get-NetTCPConnection -State Listen`.
//! Exit:    0 = completed, 2 = usage error.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::process::ExitCode;
use std::time::Duration;

use loopback_port_check::{DEFAULT_MAX_PORTS, PortState, check_ports, parse_ports};

const USAGE: &str =
    "usage: loopback-port-check [--ports SPEC] [--timeout-ms N] [--workers N] [--ipv6]";

/// Common services that are often left listening on developer and lab hosts.
const DEFAULT_PORTS: &str =
    "22,80,443,3000,3306,5000,5432,5601,6379,8000,8080,8443,9000,9200,11434,27017";

fn run() -> Result<(), String> {
    let mut spec = DEFAULT_PORTS.to_owned();
    let mut timeout = Duration::from_millis(300);
    let mut workers = 16usize;
    let mut address = IpAddr::V4(Ipv4Addr::LOCALHOST);

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let mut value = |name: &str| args.next().ok_or(format!("{name} needs a value"));
        match arg.as_str() {
            "--ports" => spec = value("--ports")?,
            "--timeout-ms" => {
                let millis: u64 = value("--timeout-ms")?
                    .parse()
                    .ok()
                    .filter(|ms| (1..=10_000).contains(ms))
                    .ok_or("--timeout-ms must be 1-10000")?;
                timeout = Duration::from_millis(millis);
            }
            "--workers" => {
                workers = value("--workers")?
                    .parse()
                    .ok()
                    .filter(|count| (1..=64).contains(count))
                    .ok_or("--workers must be 1-64")?;
            }
            "--ipv6" => address = IpAddr::V6(Ipv6Addr::LOCALHOST),
            "-h" | "--help" => return Err(USAGE.to_owned()),
            other => return Err(format!("unexpected argument: {other}\n{USAGE}")),
        }
    }

    let ports = parse_ports(&spec, DEFAULT_MAX_PORTS).map_err(|error| error.to_string())?;
    let results =
        check_ports(address, &ports, timeout, workers).map_err(|error| error.to_string())?;

    let noun = if ports.len() == 1 { "port" } else { "ports" };
    println!(
        "Loopback check of {address}, {} {noun}, timeout {timeout:?}",
        ports.len()
    );
    let mut open = 0usize;
    for (port, state) in &results {
        if *state == PortState::Open {
            open += 1;
            println!("  {port:>5}/tcp  open");
        } else if let PortState::Error(_) = state {
            println!("  {port:>5}/tcp  {state}");
        }
    }
    println!(
        "{open} open; {} not listening or no response.",
        results.len().saturating_sub(open)
    );
    if open > 0 {
        println!(
            "Next: identify the owning process and confirm each listener is expected and bound to the intended interface."
        );
    }
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("{message}");
            ExitCode::from(2)
        }
    }
}

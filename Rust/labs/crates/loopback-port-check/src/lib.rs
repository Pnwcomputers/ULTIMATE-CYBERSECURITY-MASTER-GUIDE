//! Loopback-only TCP connect checks.
//!
//! This lab teaches `std::net`, timeouts and scoped threads with a hard safety
//! boundary: [`check_ports`] refuses any address that is not loopback
//! (`127.0.0.0/8` or `::1`), so it cannot be pointed at someone else's host.
//! Use it to answer "what is listening on this machine?" during hardening.
//!
//! For authorized network assessments, use a maintained scanner such as Nmap
//! inside a written scope; this lab deliberately has no target argument.

use std::collections::BTreeSet;
use std::fmt;
use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::thread;
use std::time::Duration;

/// Upper bound on ports per run, to keep runs short and predictable.
pub const DEFAULT_MAX_PORTS: usize = 1024;

/// Errors in a `--ports` specification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PortSpecError {
    /// Empty specification or empty list item.
    Empty,
    /// A value that is not a number in 1..=65535.
    Invalid(String),
    /// A range whose start is greater than its end.
    Reversed(u16, u16),
    /// More ports than the configured maximum.
    TooMany(usize),
}

impl fmt::Display for PortSpecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("empty port list"),
            Self::Invalid(item) => write!(f, "invalid port {item:?}: use 1-65535"),
            Self::Reversed(start, end) => write!(f, "range {start}-{end} is reversed"),
            Self::TooMany(limit) => write!(f, "more than {limit} ports requested"),
        }
    }
}

impl std::error::Error for PortSpecError {}

fn parse_port(text: &str) -> Result<u16, PortSpecError> {
    match text.trim().parse::<u16>() {
        Ok(0) | Err(_) => Err(PortSpecError::Invalid(text.trim().to_owned())),
        Ok(port) => Ok(port),
    }
}

/// Parse `22,80,8000-8010` into a sorted, de-duplicated list.
pub fn parse_ports(spec: &str, max_ports: usize) -> Result<Vec<u16>, PortSpecError> {
    let mut ports = BTreeSet::new();
    if spec.trim().is_empty() {
        return Err(PortSpecError::Empty);
    }
    for item in spec.split(',') {
        let item = item.trim();
        if item.is_empty() {
            return Err(PortSpecError::Empty);
        }
        let (start, end) = match item.split_once('-') {
            Some((start, end)) => (parse_port(start)?, parse_port(end)?),
            None => {
                let port = parse_port(item)?;
                (port, port)
            }
        };
        if start > end {
            return Err(PortSpecError::Reversed(start, end));
        }
        // Reject an oversized range before inserting anything from it.
        let range_len = usize::from(end - start) + 1;
        if range_len > max_ports {
            return Err(PortSpecError::TooMany(max_ports));
        }
        ports.extend(start..=end);
        if ports.len() > max_ports {
            return Err(PortSpecError::TooMany(max_ports));
        }
    }
    Ok(ports.into_iter().collect())
}

/// What a connect attempt observed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortState {
    /// The TCP handshake completed: something is listening.
    Open,
    /// The connection was actively refused.
    Closed,
    /// No answer within the timeout. On Windows, connections to a closed
    /// loopback port can be retried internally and land here instead of
    /// `Closed`; treat both as "not listening".
    NoResponse,
    /// Any other socket error.
    Error(ErrorKind),
}

impl fmt::Display for PortState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Open => f.write_str("open"),
            Self::Closed => f.write_str("closed"),
            Self::NoResponse => f.write_str("no response"),
            Self::Error(kind) => write!(f, "error ({kind})"),
        }
    }
}

/// Refusal reasons for [`check_ports`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopeError {
    /// The address is not a loopback address.
    NotLoopback(IpAddr),
}

impl fmt::Display for ScopeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotLoopback(address) => write!(
                f,
                "{address} is not a loopback address; this lab only checks the local machine"
            ),
        }
    }
}

impl std::error::Error for ScopeError {}

fn probe(address: IpAddr, port: u16, timeout: Duration) -> PortState {
    match TcpStream::connect_timeout(&SocketAddr::new(address, port), timeout) {
        Ok(_stream) => PortState::Open,
        Err(error) => match error.kind() {
            ErrorKind::ConnectionRefused => PortState::Closed,
            ErrorKind::TimedOut | ErrorKind::WouldBlock => PortState::NoResponse,
            kind => PortState::Error(kind),
        },
    }
}

/// Probe each port on a loopback `address` with at most `workers` threads.
///
/// Returns results in port order, or an error before any packet is sent if
/// `address` is not loopback.
pub fn check_ports(
    address: IpAddr,
    ports: &[u16],
    timeout: Duration,
    workers: usize,
) -> Result<Vec<(u16, PortState)>, ScopeError> {
    if !address.is_loopback() {
        return Err(ScopeError::NotLoopback(address));
    }
    if ports.is_empty() {
        return Ok(Vec::new());
    }
    let workers = workers.clamp(1, 64);
    let chunk_size = ports.len().div_ceil(workers);
    let mut results: Vec<(u16, PortState)> = thread::scope(|scope| {
        let handles: Vec<_> = ports
            .chunks(chunk_size)
            .map(|chunk| {
                scope.spawn(move || {
                    chunk
                        .iter()
                        .map(|&port| (port, probe(address, port, timeout)))
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        // A panicking worker yields no results instead of aborting the others.
        handles
            .into_iter()
            .flat_map(|handle| handle.join().unwrap_or_default())
            .collect()
    });
    results.sort_by_key(|(port, _)| *port);
    Ok(results)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, TcpListener};

    #[test]
    fn parses_lists_and_ranges() {
        assert_eq!(parse_ports("80, 22,22", 10), Ok(vec![22, 80]));
        assert_eq!(
            parse_ports("8000-8003", 10),
            Ok(vec![8000, 8001, 8002, 8003])
        );
        assert_eq!(parse_ports("65535", 10), Ok(vec![65535]));
    }

    #[test]
    fn rejects_bad_specs() {
        assert_eq!(parse_ports("", 10), Err(PortSpecError::Empty));
        assert_eq!(parse_ports("22,,80", 10), Err(PortSpecError::Empty));
        assert_eq!(
            parse_ports("0", 10),
            Err(PortSpecError::Invalid("0".into()))
        );
        assert_eq!(
            parse_ports("65536", 10),
            Err(PortSpecError::Invalid("65536".into()))
        );
        assert_eq!(
            parse_ports("ssh", 10),
            Err(PortSpecError::Invalid("ssh".into()))
        );
        assert_eq!(
            parse_ports("90-80", 10),
            Err(PortSpecError::Reversed(90, 80))
        );
        assert_eq!(
            parse_ports("1-65535", 1024),
            Err(PortSpecError::TooMany(1024))
        );
    }

    #[test]
    fn refuses_non_loopback_addresses_before_connecting() {
        // RFC 5737 documentation address: the check fails before any socket
        // call, so the test sends no traffic.
        let outside: IpAddr = "192.0.2.1".parse().unwrap();
        assert_eq!(
            check_ports(outside, &[80], Duration::from_millis(10), 1),
            Err(ScopeError::NotLoopback(outside))
        );
        let unspecified = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
        assert!(check_ports(unspecified, &[80], Duration::from_millis(10), 1).is_err());
    }

    #[test]
    fn detects_a_local_listener_and_a_closed_port() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let open_port = listener.local_addr().unwrap().port();

        // Reserve a port, then release it so it is (almost certainly) closed.
        let closed_port = {
            let temp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            temp.local_addr().unwrap().port()
        };

        let results = check_ports(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            &[open_port, closed_port],
            Duration::from_millis(500),
            2,
        )
        .unwrap();
        let state = |port| results.iter().find(|(p, _)| *p == port).map(|(_, s)| *s);
        assert_eq!(state(open_port), Some(PortState::Open));
        assert!(matches!(
            state(closed_port),
            Some(PortState::Closed | PortState::NoResponse)
        ));
        drop(listener);
    }
}

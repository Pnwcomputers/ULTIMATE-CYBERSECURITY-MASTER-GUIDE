//! Offline SSH authentication-log triage.
//!
//! Parses OpenSSH-style `Failed password` and `Accepted ...` lines that begin
//! with an RFC 3339 UTC timestamp (`2026-11-30T10:00:01Z`). It then reports:
//!
//! * **Failure bursts**: at least `threshold` failed logins from one source
//!   address inside a sliding window of `window_secs` seconds.
//! * **Success after a burst**: a successful login from a source that was
//!   already flagged for a burst, a common sign of a guessed password.
//!
//! Everything in a log line is attacker-influenced (usernames especially), so
//! the parser never panics on bad input and the output helpers escape control
//! characters before printing them to a terminal or embedding them in JSON.

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::fmt;
use std::net::IpAddr;

/// Result of one authentication attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// `Failed password for ...`
    Failure,
    /// `Accepted <method> for ...`
    Success,
}

/// One parsed authentication event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthEvent {
    /// Seconds since the Unix epoch (UTC).
    pub timestamp: i64,
    /// Whether the attempt failed or succeeded.
    pub outcome: Outcome,
    /// Username exactly as logged (untrusted).
    pub user: String,
    /// Source address of the client.
    pub source: IpAddr,
    /// 1-based line number in the input, for evidence references.
    pub line_number: usize,
}

/// Why a line was not turned into an [`AuthEvent`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    /// A valid-looking line that is not a login attempt (ignored, not an error).
    NotAuthEvent,
    /// The first field is not a `YYYY-MM-DDTHH:MM:SSZ` timestamp.
    BadTimestamp,
    /// The `from` field is not an IPv4 or IPv6 address.
    BadAddress,
    /// A login line that is missing expected fields.
    Malformed,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::NotAuthEvent => "not an authentication event",
            Self::BadTimestamp => "invalid or unsupported timestamp",
            Self::BadAddress => "invalid source address",
            Self::Malformed => "malformed authentication line",
        };
        f.write_str(text)
    }
}

impl std::error::Error for ParseError {}

/// Parse one log line.
///
/// Expected shapes (the process field is free-form):
///
/// ```text
/// 2026-11-30T10:00:01Z sshd[2101]: Failed password for invalid user admin from 192.0.2.10 port 50122 ssh2
/// 2026-11-30T10:00:01Z sshd[2101]: Failed password for root from 192.0.2.10 port 50122 ssh2
/// 2026-11-30T10:00:01Z sshd[2101]: Accepted publickey for analyst from 198.51.100.7 port 50200 ssh2
/// ```
pub fn parse_line(line: &str, line_number: usize) -> Result<AuthEvent, ParseError> {
    let mut fields = line.split_whitespace();
    let timestamp_field = fields.next().ok_or(ParseError::NotAuthEvent)?;
    let _process = fields.next().ok_or(ParseError::NotAuthEvent)?;
    let rest: Vec<&str> = fields.collect();

    // Slice patterns make the accepted grammar explicit; anything else is ignored.
    let (outcome, after_for) = match rest.as_slice() {
        ["Failed", "password", "for", "invalid", "user", tail @ ..] => (Outcome::Failure, tail),
        ["Failed", "password", "for", tail @ ..] => (Outcome::Failure, tail),
        ["Accepted", _method, "for", tail @ ..] => (Outcome::Success, tail),
        _ => return Err(ParseError::NotAuthEvent),
    };
    let [user, "from", address, "port", _port, ..] = after_for else {
        return Err(ParseError::Malformed);
    };

    let timestamp = parse_rfc3339_utc(timestamp_field).ok_or(ParseError::BadTimestamp)?;
    let source = address
        .parse::<IpAddr>()
        .map_err(|_| ParseError::BadAddress)?;

    Ok(AuthEvent {
        timestamp,
        outcome,
        user: (*user).to_owned(),
        source,
        line_number,
    })
}

/// Parse a strict `YYYY-MM-DDTHH:MM:SSZ` UTC timestamp into Unix seconds.
///
/// Returns `None` for anything else, including out-of-range dates such as
/// `2026-02-30`. Leap seconds (`:60`) are rejected.
pub fn parse_rfc3339_utc(text: &str) -> Option<i64> {
    let bytes = text.as_bytes();
    if bytes.len() != 20 {
        return None;
    }
    for (index, byte) in bytes.iter().enumerate() {
        let expected_ok = match index {
            4 | 7 => *byte == b'-',
            10 => *byte == b'T',
            13 | 16 => *byte == b':',
            19 => *byte == b'Z',
            _ => byte.is_ascii_digit(),
        };
        if !expected_ok {
            return None;
        }
    }
    let number = |start: usize, end: usize| text.get(start..end)?.parse::<i64>().ok();
    let (year, month, day) = (number(0, 4)?, number(5, 7)?, number(8, 10)?);
    let (hour, minute, second) = (number(11, 13)?, number(14, 16)?, number(17, 19)?);

    if !(1..=12).contains(&month) || day < 1 || day > days_in_month(year, month) {
        return None;
    }
    if hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    Some(days_from_civil(year, month, day) * 86_400 + hour * 3_600 + minute * 60 + second)
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

/// Days since 1970-01-01 for a proleptic Gregorian date.
/// Algorithm: Howard Hinnant, "chrono-Compatible Low-Level Date Algorithms".
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = year - era * 400;
    let month_from_march = (month + 9) % 12;
    let day_of_year = (153 * month_from_march + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// Detection thresholds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Config {
    /// Sliding-window length in seconds.
    pub window_secs: i64,
    /// Failures inside one window that raise a burst finding.
    pub threshold: usize,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            window_secs: 60,
            threshold: 5,
        }
    }
}

/// A source address that crossed the failure threshold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Burst {
    /// Source address.
    pub source: IpAddr,
    /// All failed attempts from this source in the input.
    pub total_failures: usize,
    /// Highest number of failures seen inside one window.
    pub peak_in_window: usize,
    /// Timestamp of the first failure from this source.
    pub first_failure: i64,
    /// Timestamp of the last failure from this source.
    pub last_failure: i64,
    /// Distinct usernames tried (sorted).
    pub users: Vec<String>,
}

/// A successful login from a source that had already been flagged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuspiciousSuccess {
    /// Source address.
    pub source: IpAddr,
    /// Account that logged in.
    pub user: String,
    /// When it happened.
    pub timestamp: i64,
    /// Line number of the success, for evidence references.
    pub line_number: usize,
    /// Failures from this source before the success.
    pub prior_failures: usize,
}

/// Result of [`analyze`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Findings {
    /// Sources that crossed the threshold, highest peak first.
    pub bursts: Vec<Burst>,
    /// Successful logins after a burst, in time order.
    pub suspicious_successes: Vec<SuspiciousSuccess>,
}

impl Findings {
    /// True when nothing crossed a threshold.
    pub fn is_empty(&self) -> bool {
        self.bursts.is_empty() && self.suspicious_successes.is_empty()
    }
}

#[derive(Default)]
struct SourceState {
    window: VecDeque<i64>,
    total_failures: usize,
    peak_in_window: usize,
    first_failure: Option<i64>,
    last_failure: Option<i64>,
    users: BTreeSet<String>,
    flagged: bool,
}

/// Run the sliding-window detection over parsed events.
///
/// Events are sorted by timestamp first (stable, so equal timestamps keep their
/// line order); logs merged from several hosts are often out of order.
pub fn analyze(events: &[AuthEvent], config: Config) -> Findings {
    let mut ordered: Vec<&AuthEvent> = events.iter().collect();
    ordered.sort_by_key(|event| event.timestamp);

    let mut states: HashMap<IpAddr, SourceState> = HashMap::new();
    let mut suspicious_successes = Vec::new();

    for event in ordered {
        let state = states.entry(event.source).or_default();
        match event.outcome {
            Outcome::Failure => {
                state.window.push_back(event.timestamp);
                while let Some(&oldest) = state.window.front() {
                    if event.timestamp - oldest >= config.window_secs {
                        state.window.pop_front();
                    } else {
                        break;
                    }
                }
                state.total_failures += 1;
                state.peak_in_window = state.peak_in_window.max(state.window.len());
                state.first_failure.get_or_insert(event.timestamp);
                state.last_failure = Some(event.timestamp);
                state.users.insert(event.user.clone());
                if state.window.len() >= config.threshold {
                    state.flagged = true;
                }
            }
            Outcome::Success => {
                if state.flagged {
                    suspicious_successes.push(SuspiciousSuccess {
                        source: event.source,
                        user: event.user.clone(),
                        timestamp: event.timestamp,
                        line_number: event.line_number,
                        prior_failures: state.total_failures,
                    });
                }
            }
        }
    }

    let mut bursts: Vec<Burst> = states
        .into_iter()
        .filter(|(_, state)| state.flagged)
        .filter_map(|(source, state)| {
            Some(Burst {
                source,
                total_failures: state.total_failures,
                peak_in_window: state.peak_in_window,
                first_failure: state.first_failure?,
                last_failure: state.last_failure?,
                users: state.users.into_iter().collect(),
            })
        })
        .collect();
    // Deterministic order: highest peak first, then address.
    bursts.sort_by(|a, b| {
        b.peak_in_window
            .cmp(&a.peak_in_window)
            .then_with(|| a.source.cmp(&b.source))
    });

    Findings {
        bursts,
        suspicious_successes,
    }
}

/// Make untrusted text safe to print on a terminal: control characters
/// (including ANSI escape sequences) are shown as `\u{..}` instead of being
/// interpreted by the terminal.
pub fn sanitize_for_terminal(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        if ch.is_control() {
            out.push_str(&format!("\\u{{{:x}}}", u32::from(ch)));
        } else {
            out.push(ch);
        }
    }
    out
}

/// Escape a string for inclusion inside a JSON string literal (RFC 8259).
pub fn json_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if u32::from(c) < 0x20 || c == '\u{7f}' => {
                out.push_str(&format!("\\u{:04x}", u32::from(c)));
            }
            c => out.push(c),
        }
    }
    out
}

/// Render findings as one JSON object (no external crates; see serde_json for
/// real projects).
pub fn findings_to_json(findings: &Findings) -> String {
    let bursts: Vec<String> = findings
        .bursts
        .iter()
        .map(|burst| {
            let users: Vec<String> = burst
                .users
                .iter()
                .map(|user| format!("\"{}\"", json_escape(user)))
                .collect();
            format!(
                "{{\"source\":\"{}\",\"total_failures\":{},\"peak_in_window\":{},\"first_failure\":{},\"last_failure\":{},\"users\":[{}]}}",
                burst.source,
                burst.total_failures,
                burst.peak_in_window,
                burst.first_failure,
                burst.last_failure,
                users.join(",")
            )
        })
        .collect();
    let successes: Vec<String> = findings
        .suspicious_successes
        .iter()
        .map(|hit| {
            format!(
                "{{\"source\":\"{}\",\"user\":\"{}\",\"timestamp\":{},\"line\":{},\"prior_failures\":{}}}",
                hit.source,
                json_escape(&hit.user),
                hit.timestamp,
                hit.line_number,
                hit.prior_failures
            )
        })
        .collect();
    format!(
        "{{\"bursts\":[{}],\"suspicious_successes\":[{}]}}",
        bursts.join(","),
        successes.join(",")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn failure(ts: i64, source: &str, user: &str) -> AuthEvent {
        AuthEvent {
            timestamp: ts,
            outcome: Outcome::Failure,
            user: user.to_owned(),
            source: source.parse().unwrap(),
            line_number: 0,
        }
    }

    fn success(ts: i64, source: &str, user: &str) -> AuthEvent {
        AuthEvent {
            outcome: Outcome::Success,
            ..failure(ts, source, user)
        }
    }

    #[test]
    fn timestamps_match_known_unix_times() {
        assert_eq!(parse_rfc3339_utc("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_rfc3339_utc("2000-03-01T00:00:00Z"), Some(951_868_800));
        assert_eq!(
            parse_rfc3339_utc("2024-02-29T23:59:59Z"),
            Some(1_709_251_199)
        );
    }

    #[test]
    fn invalid_timestamps_are_rejected_without_panicking() {
        for bad in [
            "",
            "2026-02-30T00:00:00Z",
            "2026-13-01T00:00:00Z",
            "2026-01-01T24:00:00Z",
            "2026-01-01T00:00:60Z",
            "2026-01-01 00:00:00Z",
            "2026-+1-01T00:00:00Z",
            "2026-01-01T00:00:00+00:00",
            "２０２６-01-01T00:00:00Z",
        ] {
            assert_eq!(parse_rfc3339_utc(bad), None, "{bad}");
        }
    }

    #[test]
    fn parses_failure_success_and_invalid_user_lines() {
        let line = "2026-11-30T10:00:01Z sshd[1]: Failed password for invalid user admin from 192.0.2.10 port 5 ssh2";
        let event = parse_line(line, 7).unwrap();
        assert_eq!(event.outcome, Outcome::Failure);
        assert_eq!(event.user, "admin");
        assert_eq!(event.line_number, 7);

        let line = "2026-11-30T10:00:01Z sshd[1]: Accepted publickey for analyst from 2001:db8::7 port 5 ssh2";
        let event = parse_line(line, 8).unwrap();
        assert_eq!(event.outcome, Outcome::Success);
        assert_eq!(event.source, "2001:db8::7".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn classifies_bad_lines() {
        assert_eq!(
            parse_line(
                "2026-11-30T10:00:01Z sshd[1]: Connection closed by 192.0.2.1",
                1
            ),
            Err(ParseError::NotAuthEvent)
        );
        assert_eq!(
            parse_line(
                "yesterday sshd[1]: Failed password for root from 192.0.2.1 port 1 ssh2",
                1
            ),
            Err(ParseError::BadTimestamp)
        );
        assert_eq!(
            parse_line(
                "2026-11-30T10:00:01Z sshd[1]: Failed password for root from 999.0.2.1 port 1 ssh2",
                1
            ),
            Err(ParseError::BadAddress)
        );
        assert_eq!(
            parse_line("2026-11-30T10:00:01Z sshd[1]: Failed password for root", 1),
            Err(ParseError::Malformed)
        );
        assert_eq!(parse_line("", 1), Err(ParseError::NotAuthEvent));
    }

    #[test]
    fn burst_needs_threshold_inside_one_window() {
        let config = Config {
            window_secs: 60,
            threshold: 3,
        };
        // Three failures, but spread so no 60-second window holds all three.
        let slow = [
            failure(0, "192.0.2.1", "a"),
            failure(40, "192.0.2.1", "b"),
            failure(80, "192.0.2.1", "c"),
        ];
        assert!(analyze(&slow, config).is_empty());

        let fast = [
            failure(0, "192.0.2.1", "a"),
            failure(20, "192.0.2.1", "b"),
            failure(59, "192.0.2.1", "a"),
        ];
        let findings = analyze(&fast, config);
        assert_eq!(findings.bursts.len(), 1);
        assert_eq!(findings.bursts[0].peak_in_window, 3);
        assert_eq!(findings.bursts[0].users, vec!["a", "b"]);
    }

    #[test]
    fn success_after_burst_is_reported_even_if_input_is_unsorted() {
        let config = Config {
            window_secs: 60,
            threshold: 2,
        };
        let events = [
            success(30, "192.0.2.9", "root"),
            failure(10, "192.0.2.9", "root"),
            failure(0, "192.0.2.9", "root"),
            success(5, "198.51.100.1", "analyst"),
        ];
        let findings = analyze(&events, config);
        assert_eq!(findings.suspicious_successes.len(), 1);
        assert_eq!(findings.suspicious_successes[0].prior_failures, 2);
        assert_eq!(findings.suspicious_successes[0].user, "root");
    }

    #[test]
    fn hostile_usernames_are_escaped_for_terminal_and_json() {
        let hostile = "x\u{1b}[31m\"\\";
        assert_eq!(sanitize_for_terminal(hostile), "x\\u{1b}[31m\"\\");
        assert_eq!(json_escape(hostile), "x\\u001b[31m\\\"\\\\");
    }
}

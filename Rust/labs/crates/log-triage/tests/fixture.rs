//! End-to-end checks against the shared synthetic fixture. The addresses are
//! RFC 5737 / RFC 3849 documentation ranges, so no real host is referenced.

use std::path::PathBuf;
use std::process::Command;

use log_triage::{Config, ParseError, analyze, parse_line};

const FIXTURE: &str = include_str!("../../../fixtures/synthetic-ssh-auth.txt");

fn fixture_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/synthetic-ssh-auth.txt")
}

#[test]
fn library_finds_both_bursts_and_the_guessed_password() {
    let mut events = Vec::new();
    let (mut ignored, mut rejected) = (0, Vec::new());
    for (index, line) in FIXTURE.lines().enumerate() {
        match parse_line(line, index + 1) {
            Ok(event) => events.push(event),
            Err(ParseError::NotAuthEvent) => ignored += 1,
            Err(error) => rejected.push(error),
        }
    }
    assert_eq!(events.len(), 18);
    assert_eq!(ignored, 2);
    assert_eq!(
        rejected,
        vec![ParseError::BadAddress, ParseError::BadTimestamp]
    );

    let findings = analyze(&events, Config::default());
    let sources: Vec<String> = findings
        .bursts
        .iter()
        .map(|b| b.source.to_string())
        .collect();
    assert_eq!(sources, vec!["192.0.2.10", "2001:db8::25"]);
    assert_eq!(findings.bursts[0].peak_in_window, 6);

    assert_eq!(findings.suspicious_successes.len(), 1);
    let hit = &findings.suspicious_successes[0];
    assert_eq!(
        (hit.user.as_str(), hit.line_number, hit.prior_failures),
        ("deploy", 8, 6)
    );
}

#[test]
fn cli_reports_findings_with_exit_code_one() {
    let output = Command::new(env!("CARGO_BIN_EXE_log-triage"))
        .arg(fixture_path())
        .output()
        .expect("run log-triage");
    assert_eq!(output.status.code(), Some(1));
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(
        stdout.contains("BURST   192.0.2.10  peak 6 failures/60s"),
        "{stdout}"
    );
    assert!(
        stdout.contains("SUCCESS 192.0.2.10  user deploy logged in after 6 failures (line 8)"),
        "{stdout}"
    );
}

#[test]
fn cli_json_output_is_single_line_and_escaped() {
    let output = Command::new(env!("CARGO_BIN_EXE_log-triage"))
        .args(["--json", "--threshold", "6"])
        .arg(fixture_path())
        .output()
        .expect("run log-triage");
    assert_eq!(output.status.code(), Some(1));
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert_eq!(stdout.trim_end().lines().count(), 1);
    // With threshold 6 only 192.0.2.10 qualifies.
    assert!(
        stdout.starts_with("{\"bursts\":[{\"source\":\"192.0.2.10\""),
        "{stdout}"
    );
    assert!(!stdout.contains("2001:db8::25"), "{stdout}");
}

#[test]
fn cli_rejects_bad_arguments_with_exit_code_two() {
    let output = Command::new(env!("CARGO_BIN_EXE_log-triage"))
        .args(["--threshold", "0", "x"])
        .output()
        .expect("run log-triage");
    assert_eq!(output.status.code(), Some(2));
}

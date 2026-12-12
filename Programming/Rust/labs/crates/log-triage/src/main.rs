//! Program: log-triage
//! Purpose: Flag SSH password-guessing bursts and logins that follow them.
//! Usage:   log-triage [--window SECS] [--threshold N] [--json] <FILE | ->
//! Scope:   Offline analysis of synthetic logs or logs you are authorized to review.
//! Exit:    0 = no findings, 1 = findings reported, 2 = usage or I/O error.

use std::fs::File;
use std::io::{self, BufRead, BufReader};
use std::process::ExitCode;

use log_triage::{
    Config, ParseError, analyze, findings_to_json, parse_line, sanitize_for_terminal,
};

const USAGE: &str = "usage: log-triage [--window SECS] [--threshold N] [--json] <FILE | ->";

struct Options {
    config: Config,
    json: bool,
    input: String,
}

fn parse_args(args: impl IntoIterator<Item = String>) -> Result<Options, String> {
    let mut config = Config::default();
    let mut json = false;
    let mut input = None;
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--window" => {
                let value = args.next().ok_or("--window needs a value")?;
                config.window_secs = value
                    .parse()
                    .ok()
                    .filter(|secs: &i64| *secs > 0)
                    .ok_or("--window must be a positive number of seconds")?;
            }
            "--threshold" => {
                let value = args.next().ok_or("--threshold needs a value")?;
                config.threshold = value
                    .parse()
                    .ok()
                    .filter(|count: &usize| *count > 0)
                    .ok_or("--threshold must be a positive integer")?;
            }
            "--json" => json = true,
            "-h" | "--help" => return Err(USAGE.to_owned()),
            other if input.is_none() => input = Some(other.to_owned()),
            other => return Err(format!("unexpected argument: {other}")),
        }
    }
    let input = input.ok_or(USAGE)?;
    Ok(Options {
        config,
        json,
        input,
    })
}

fn open_input(path: &str) -> io::Result<Box<dyn BufRead>> {
    if path == "-" {
        Ok(Box::new(BufReader::new(io::stdin())))
    } else {
        Ok(Box::new(BufReader::new(File::open(path)?)))
    }
}

fn run() -> Result<bool, String> {
    let options = parse_args(std::env::args().skip(1))?;
    let mut reader = open_input(&options.input)
        .map_err(|error| format!("cannot open {}: {error}", options.input))?;

    let mut events = Vec::new();
    let (mut ignored, mut rejected) = (0usize, Vec::new());
    let mut raw = Vec::new();
    let mut line_number = 0usize;
    loop {
        raw.clear();
        // Read bytes, not String: real logs can contain invalid UTF-8, and one
        // bad byte must not abort the whole review.
        let read = reader
            .read_until(b'\n', &mut raw)
            .map_err(|error| format!("read error: {error}"))?;
        if read == 0 {
            break;
        }
        line_number += 1;
        let line = String::from_utf8_lossy(&raw);
        match parse_line(line.trim_end(), line_number) {
            Ok(event) => events.push(event),
            Err(ParseError::NotAuthEvent) => ignored += 1,
            Err(error) => rejected.push((line_number, error)),
        }
    }

    let findings = analyze(&events, options.config);
    if options.json {
        println!("{}", findings_to_json(&findings));
    } else {
        println!(
            "Parsed {} login events; ignored {ignored} other lines; rejected {} lines.",
            events.len(),
            rejected.len()
        );
        for (line, error) in &rejected {
            println!("  line {line}: {error}");
        }
        for burst in &findings.bursts {
            let users: Vec<String> = burst
                .users
                .iter()
                .map(|user| sanitize_for_terminal(user))
                .collect();
            println!(
                "BURST   {}  peak {} failures/{}s, {} total, users: {}",
                burst.source,
                burst.peak_in_window,
                options.config.window_secs,
                burst.total_failures,
                users.join(", ")
            );
        }
        for hit in &findings.suspicious_successes {
            println!(
                "SUCCESS {}  user {} logged in after {} failures (line {})",
                hit.source,
                sanitize_for_terminal(&hit.user),
                hit.prior_failures,
                hit.line_number
            );
        }
        if findings.is_empty() {
            println!(
                "No findings at threshold {} within {}s.",
                options.config.threshold, options.config.window_secs
            );
        }
    }
    Ok(!findings.is_empty())
}

fn main() -> ExitCode {
    match run() {
        Ok(false) => ExitCode::SUCCESS,
        Ok(true) => ExitCode::from(1),
        Err(message) => {
            eprintln!("{message}");
            ExitCode::from(2)
        }
    }
}

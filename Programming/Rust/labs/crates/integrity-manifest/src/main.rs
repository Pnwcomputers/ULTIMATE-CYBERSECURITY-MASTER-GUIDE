//! Program: integrity-manifest
//! Purpose: Record and re-check SHA-256 hashes of an evidence or lab folder.
//! Usage:   integrity-manifest create <DIR> [--output FILE]
//!          integrity-manifest verify <DIR> <MANIFEST>
//! Scope:   Read-only on <DIR>; `create --output` refuses to overwrite a file.
//!          Hashes show whether bytes changed; they do not prove who changed
//!          them or when. Keep the manifest with your chain-of-custody record.
//! Exit:    0 = created or verified clean, 1 = differences found, 2 = error.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::process::ExitCode;

use integrity_manifest::{build_manifest, parse_manifest, verify};

const USAGE: &str = "usage: integrity-manifest create <DIR> [--output FILE]\n       integrity-manifest verify <DIR> <MANIFEST>";

fn create(dir: &str, output: Option<&str>) -> Result<bool, String> {
    let manifest = build_manifest(Path::new(dir)).map_err(|e| format!("cannot read {dir}: {e}"))?;
    for skipped in &manifest.skipped {
        eprintln!(
            "skipped {}: {}",
            skipped.path.escape_debug(),
            skipped.reason
        );
    }
    let text = manifest.to_text();
    match output {
        Some(path) => {
            // create_new: never silently replace an earlier manifest.
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(path)
                .map_err(|e| format!("cannot create {path}: {e}"))?;
            file.write_all(text.as_bytes())
                .map_err(|e| format!("cannot write {path}: {e}"))?;
            let count = manifest.entries.len();
            let noun = if count == 1 { "entry" } else { "entries" };
            eprintln!("wrote {count} {noun} to {path}");
        }
        None => print!("{text}"),
    }
    Ok(false)
}

fn check(dir: &str, manifest_path: &str) -> Result<bool, String> {
    let text = fs::read_to_string(manifest_path)
        .map_err(|e| format!("cannot read {manifest_path}: {e}"))?;
    let expected = parse_manifest(&text).map_err(|e| format!("{manifest_path}: {e}"))?;
    let report = verify(Path::new(dir), &expected).map_err(|e| format!("verify failed: {e}"))?;
    for path in &report.changed {
        println!("CHANGED     {path}");
    }
    for path in &report.missing {
        println!("MISSING     {path}");
    }
    for path in &report.unexpected {
        println!("UNEXPECTED  {path}");
    }
    println!(
        "{} matched, {} changed, {} missing, {} unexpected",
        report.matched.len(),
        report.changed.len(),
        report.missing.len(),
        report.unexpected.len()
    );
    Ok(!report.is_clean())
}

fn run() -> Result<bool, String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["create", dir] => create(dir, None),
        ["create", dir, "--output", file] => create(dir, Some(file)),
        ["verify", dir, manifest] => check(dir, manifest),
        _ => Err(USAGE.to_owned()),
    }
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

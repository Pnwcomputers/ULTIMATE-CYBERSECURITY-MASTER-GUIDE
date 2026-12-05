//! Program: entropy-inspector
//! Purpose: Static triage of one file: type, header fields and entropy map.
//! Usage:   entropy-inspector [--block-size N] [--threshold BITS] [--max-bytes N] <FILE>
//! Scope:   Reads the file only; never executes, unpacks or uploads it. Handle
//!          suspected malware inside an isolated analysis VM.
//! Exit:    0 = report printed, 2 = usage or I/O error.

use std::fs::File;
use std::io::Read;
use std::process::ExitCode;

use entropy_inspector::{
    FileKind, block_entropy, entropy_strip, identify, parse_elf, parse_pe, shannon_entropy,
};

const USAGE: &str =
    "usage: entropy-inspector [--block-size N] [--threshold BITS] [--max-bytes N] <FILE>";

struct Options {
    block_size: usize,
    threshold: f64,
    max_bytes: u64,
    path: String,
}

fn parse_args(args: impl IntoIterator<Item = String>) -> Result<Options, String> {
    let mut options = Options {
        block_size: 4096,
        threshold: 7.2,
        max_bytes: 64 * 1024 * 1024,
        path: String::new(),
    };
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        let mut value = |name: &str| args.next().ok_or(format!("{name} needs a value"));
        match arg.as_str() {
            "--block-size" => {
                options.block_size = value("--block-size")?
                    .parse()
                    .ok()
                    .filter(|size: &usize| *size > 0)
                    .ok_or("--block-size must be a positive integer")?;
            }
            "--threshold" => {
                options.threshold = value("--threshold")?
                    .parse()
                    .ok()
                    .filter(|bits: &f64| (0.0..=8.0).contains(bits))
                    .ok_or("--threshold must be between 0 and 8")?;
            }
            "--max-bytes" => {
                options.max_bytes = value("--max-bytes")?
                    .parse()
                    .ok()
                    .filter(|bytes: &u64| *bytes > 0)
                    .ok_or("--max-bytes must be a positive integer")?;
            }
            "-h" | "--help" => return Err(USAGE.to_owned()),
            other if options.path.is_empty() => options.path = other.to_owned(),
            other => return Err(format!("unexpected argument: {other}")),
        }
    }
    if options.path.is_empty() {
        return Err(USAGE.to_owned());
    }
    Ok(options)
}

/// Read at most `limit` bytes; refuse larger files instead of exhausting memory.
fn read_limited(path: &str, limit: u64) -> Result<Vec<u8>, String> {
    let file = File::open(path).map_err(|error| format!("cannot open {path}: {error}"))?;
    let mut data = Vec::new();
    file.take(limit.saturating_add(1))
        .read_to_end(&mut data)
        .map_err(|error| format!("cannot read {path}: {error}"))?;
    if data.len() as u64 > limit {
        return Err(format!(
            "{path} is larger than {limit} bytes; raise --max-bytes if this is intended"
        ));
    }
    Ok(data)
}

fn run() -> Result<(), String> {
    let options = parse_args(std::env::args().skip(1))?;
    let data = read_limited(&options.path, options.max_bytes)?;
    let kind = identify(&data);

    println!("File:     {}", options.path);
    println!("Size:     {} bytes", data.len());
    println!("Type:     {kind}");
    match kind {
        FileKind::Pe => match parse_pe(&data) {
            Ok(pe) => println!(
                "PE:       machine {} (0x{:04x}), {} sections, e_lfanew 0x{:x}, TimeDateStamp {}",
                pe.machine_name(),
                pe.machine,
                pe.sections,
                pe.pe_offset,
                pe.timestamp
            ),
            Err(error) => println!("PE:       header rejected: {error}"),
        },
        FileKind::Elf => match parse_elf(&data) {
            Ok(elf) => println!(
                "ELF:      {}-bit {}, e_type {}, machine {} (0x{:x})",
                elf.bits,
                if elf.big_endian {
                    "big-endian"
                } else {
                    "little-endian"
                },
                elf.file_type,
                elf.machine_name(),
                elf.machine
            ),
            Err(error) => println!("ELF:      header rejected: {error}"),
        },
        _ => {}
    }

    let blocks = block_entropy(&data, options.block_size);
    let high = blocks
        .iter()
        .filter(|&&bits| bits >= options.threshold)
        .count();
    println!("Entropy:  {:.3} bits/byte overall", shannon_entropy(&data));
    println!(
        "Blocks:   {} x {} bytes, {high} at or above {:.1} bits/byte",
        blocks.len(),
        options.block_size,
        options.threshold
    );
    let strip = entropy_strip(&blocks);
    for (row, chunk) in strip.chars().collect::<Vec<_>>().chunks(64).enumerate() {
        let line: String = chunk.iter().collect();
        println!("  {:>6} |{line}|", row * 64);
    }
    if high > 0 && !matches!(kind, FileKind::Zip | FileKind::Png | FileKind::Gzip) {
        println!(
            "Note:     high-entropy regions in a non-compressed format can indicate packing or encryption; confirm with other evidence."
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

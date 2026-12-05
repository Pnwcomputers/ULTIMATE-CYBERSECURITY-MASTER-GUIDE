//! Static triage helpers for untrusted files: magic-byte identification,
//! bounds-checked PE/ELF header parsing and Shannon entropy.
//!
//! Every read goes through [`slice::get`] and checked arithmetic, so a
//! truncated or hostile file produces an error value instead of a panic or an
//! out-of-bounds read. That is the main lesson: in C, the same parser is one
//! missing length check away from a memory-safety bug.
//!
//! High entropy (close to 8 bits per byte) suggests compressed, encrypted or
//! packed data. It is a triage hint, not a verdict: ZIP, PNG and JPEG files are
//! legitimately high-entropy.

#![warn(clippy::indexing_slicing, clippy::arithmetic_side_effects)]

use std::fmt;

/// Broad file families recognised from leading magic bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKind {
    /// `MZ` DOS/PE executable.
    Pe,
    /// `\x7fELF`.
    Elf,
    /// 32- or 64-bit Mach-O, either byte order.
    MachO,
    /// `PK\x03\x04` (also DOCX, XLSX, JAR, APK).
    Zip,
    /// `%PDF-`.
    Pdf,
    /// PNG signature.
    Png,
    /// `\x1f\x8b`.
    Gzip,
    /// No known signature.
    Unknown,
}

impl fmt::Display for FileKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::Pe => "PE/MZ executable",
            Self::Elf => "ELF executable or object",
            Self::MachO => "Mach-O executable",
            Self::Zip => "ZIP container",
            Self::Pdf => "PDF document",
            Self::Png => "PNG image",
            Self::Gzip => "gzip stream",
            Self::Unknown => "unknown",
        };
        f.write_str(name)
    }
}

/// Identify a file family from its first bytes.
pub fn identify(data: &[u8]) -> FileKind {
    const MACHO: [[u8; 4]; 4] = [
        [0xfe, 0xed, 0xfa, 0xce],
        [0xce, 0xfa, 0xed, 0xfe],
        [0xfe, 0xed, 0xfa, 0xcf],
        [0xcf, 0xfa, 0xed, 0xfe],
    ];
    if data.starts_with(b"MZ") {
        FileKind::Pe
    } else if data.starts_with(b"\x7fELF") {
        FileKind::Elf
    } else if MACHO.iter().any(|magic| data.starts_with(magic)) {
        FileKind::MachO
    } else if data.starts_with(b"PK\x03\x04") {
        FileKind::Zip
    } else if data.starts_with(b"%PDF-") {
        FileKind::Pdf
    } else if data.starts_with(b"\x89PNG\r\n\x1a\n") {
        FileKind::Png
    } else if data.starts_with(b"\x1f\x8b") {
        FileKind::Gzip
    } else {
        FileKind::Unknown
    }
}

/// Shannon entropy in bits per byte (0.0 to 8.0).
pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &byte in data {
        if let Some(slot) = counts.get_mut(usize::from(byte)) {
            *slot = slot.saturating_add(1);
        }
    }
    let len = data.len() as f64;
    counts
        .iter()
        .filter(|&&count| count > 0)
        .map(|&count| {
            let p = count as f64 / len;
            -p * p.log2()
        })
        .sum()
}

/// Entropy of each `block_size` chunk (the final chunk may be shorter).
/// Returns an empty vector when `block_size` is zero.
pub fn block_entropy(data: &[u8], block_size: usize) -> Vec<f64> {
    if block_size == 0 {
        return Vec::new();
    }
    data.chunks(block_size).map(shannon_entropy).collect()
}

/// Render block entropies as a one-line strip, low to high: ` .:-=+*#%@`.
pub fn entropy_strip(blocks: &[f64]) -> String {
    const LEVELS: [char; 10] = [' ', '.', ':', '-', '=', '+', '*', '#', '%', '@'];
    blocks
        .iter()
        .map(|&bits| {
            let level = ((bits / 8.0) * 9.0).round().clamp(0.0, 9.0) as usize;
            LEVELS.get(level).copied().unwrap_or('?')
        })
        .collect()
}

/// Why a header could not be parsed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderError {
    /// The magic bytes do not match the requested format.
    WrongMagic,
    /// The file ends before a required field.
    Truncated,
    /// An offset field points outside the file or overflows.
    BadOffset,
    /// The PE offset is valid but there is no `PE\0\0` signature there.
    NoPeSignature,
    /// An ELF identification byte has an unsupported value.
    Unsupported,
}

impl fmt::Display for HeaderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::WrongMagic => "magic bytes do not match",
            Self::Truncated => "file is truncated inside the header",
            Self::BadOffset => "header offset points outside the file",
            Self::NoPeSignature => "no PE signature at e_lfanew",
            Self::Unsupported => "unsupported header value",
        };
        f.write_str(text)
    }
}

impl std::error::Error for HeaderError {}

fn read_array<const N: usize>(data: &[u8], offset: usize) -> Result<[u8; N], HeaderError> {
    let end = offset.checked_add(N).ok_or(HeaderError::BadOffset)?;
    let bytes = data.get(offset..end).ok_or(HeaderError::Truncated)?;
    bytes.try_into().map_err(|_| HeaderError::Truncated)
}

fn read_u16(data: &[u8], offset: usize, big_endian: bool) -> Result<u16, HeaderError> {
    let bytes = read_array::<2>(data, offset)?;
    Ok(if big_endian {
        u16::from_be_bytes(bytes)
    } else {
        u16::from_le_bytes(bytes)
    })
}

fn read_u32_le(data: &[u8], offset: usize) -> Result<u32, HeaderError> {
    read_array::<4>(data, offset).map(u32::from_le_bytes)
}

/// Fields from the PE/COFF file header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeSummary {
    /// `e_lfanew`: file offset of the `PE\0\0` signature.
    pub pe_offset: u32,
    /// COFF `Machine` field.
    pub machine: u16,
    /// COFF `NumberOfSections`.
    pub sections: u16,
    /// COFF `TimeDateStamp` (often forged or reproducible-build zeroed).
    pub timestamp: u32,
}

impl PeSummary {
    /// Human-readable machine name for common values.
    pub fn machine_name(&self) -> &'static str {
        match self.machine {
            0x014c => "x86 (i386)",
            0x8664 => "x86-64 (AMD64)",
            0xaa64 => "ARM64",
            0x01c4 => "ARMv7 Thumb-2",
            _ => "other",
        }
    }
}

/// Parse the DOS stub pointer and the COFF file header of a PE file.
pub fn parse_pe(data: &[u8]) -> Result<PeSummary, HeaderError> {
    if !data.starts_with(b"MZ") {
        return Err(HeaderError::WrongMagic);
    }
    let pe_offset = read_u32_le(data, 0x3c)?;
    let start = usize::try_from(pe_offset).map_err(|_| HeaderError::BadOffset)?;
    let coff = start.checked_add(4).ok_or(HeaderError::BadOffset)?;
    if coff > data.len() {
        return Err(HeaderError::BadOffset);
    }
    if data.get(start..coff) != Some(b"PE\0\0".as_slice()) {
        return Err(HeaderError::NoPeSignature);
    }
    let field = |delta: usize| coff.checked_add(delta).ok_or(HeaderError::BadOffset);
    Ok(PeSummary {
        pe_offset,
        machine: read_u16(data, coff, false)?,
        sections: read_u16(data, field(2)?, false)?,
        timestamp: read_u32_le(data, field(4)?)?,
    })
}

/// Fields from the ELF identification and header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ElfSummary {
    /// 32 or 64.
    pub bits: u8,
    /// True for big-endian files.
    pub big_endian: bool,
    /// `e_type` (2 = executable, 3 = shared object/PIE).
    pub file_type: u16,
    /// `e_machine`.
    pub machine: u16,
}

impl ElfSummary {
    /// Human-readable machine name for common values.
    pub fn machine_name(&self) -> &'static str {
        match self.machine {
            0x03 => "x86",
            0x28 => "ARM",
            0x3e => "x86-64",
            0xb7 => "AArch64",
            0xf3 => "RISC-V",
            _ => "other",
        }
    }
}

/// Parse the ELF identification bytes plus `e_type` and `e_machine`.
pub fn parse_elf(data: &[u8]) -> Result<ElfSummary, HeaderError> {
    if !data.starts_with(b"\x7fELF") {
        return Err(HeaderError::WrongMagic);
    }
    let [class, encoding] = read_array::<2>(data, 4)?;
    let bits = match class {
        1 => 32,
        2 => 64,
        _ => return Err(HeaderError::Unsupported),
    };
    let big_endian = match encoding {
        1 => false,
        2 => true,
        _ => return Err(HeaderError::Unsupported),
    };
    Ok(ElfSummary {
        bits,
        big_endian,
        file_type: read_u16(data, 16, big_endian)?,
        machine: read_u16(data, 18, big_endian)?,
    })
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]
mod tests {
    use super::*;

    fn minimal_pe() -> Vec<u8> {
        let mut data = vec![0u8; 0x100];
        data[..2].copy_from_slice(b"MZ");
        data[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        data[0x80..0x84].copy_from_slice(b"PE\0\0");
        data[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
        data[0x86..0x88].copy_from_slice(&3u16.to_le_bytes());
        data[0x88..0x8c].copy_from_slice(&0x6553_f100u32.to_le_bytes());
        data
    }

    #[test]
    fn entropy_reference_values() {
        assert_eq!(shannon_entropy(&[]), 0.0);
        assert_eq!(shannon_entropy(&[0u8; 4096]), 0.0);
        assert!((shannon_entropy(b"abababab") - 1.0).abs() < 1e-12);
        let all_bytes: Vec<u8> = (0..=255u8).collect();
        assert!((shannon_entropy(&all_bytes) - 8.0).abs() < 1e-12);
    }

    #[test]
    fn block_entropy_and_strip() {
        let mut data = vec![0u8; 512];
        data.extend((0..=255u8).cycle().take(512));
        let blocks = block_entropy(&data, 256);
        assert_eq!(blocks.len(), 4);
        assert_eq!(entropy_strip(&blocks), "  @@");
        assert!(block_entropy(&data, 0).is_empty());
    }

    #[test]
    fn identifies_common_magic() {
        assert_eq!(identify(b"MZ\x90\x00"), FileKind::Pe);
        assert_eq!(identify(b"\x7fELF\x02\x01"), FileKind::Elf);
        assert_eq!(identify(&[0xcf, 0xfa, 0xed, 0xfe, 7]), FileKind::MachO);
        assert_eq!(identify(b"PK\x03\x04rest"), FileKind::Zip);
        assert_eq!(identify(b"%PDF-1.7"), FileKind::Pdf);
        assert_eq!(identify(b"\x89PNG\r\n\x1a\n...."), FileKind::Png);
        assert_eq!(identify(b"\x1f\x8b\x08"), FileKind::Gzip);
        assert_eq!(identify(b"M"), FileKind::Unknown);
        assert_eq!(identify(b""), FileKind::Unknown);
    }

    #[test]
    fn parses_minimal_pe_header() {
        let summary = parse_pe(&minimal_pe()).unwrap();
        assert_eq!(summary.pe_offset, 0x80);
        assert_eq!(summary.machine_name(), "x86-64 (AMD64)");
        assert_eq!(summary.sections, 3);
        assert_eq!(summary.timestamp, 0x6553_f100);
    }

    #[test]
    fn hostile_pe_headers_fail_cleanly() {
        assert_eq!(parse_pe(b"MZ"), Err(HeaderError::Truncated));
        assert_eq!(parse_pe(b"ZM"), Err(HeaderError::WrongMagic));

        let mut far = minimal_pe();
        far[0x3c..0x40].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(parse_pe(&far), Err(HeaderError::BadOffset));

        let mut no_sig = minimal_pe();
        no_sig[0x80] = b'X';
        assert_eq!(parse_pe(&no_sig), Err(HeaderError::NoPeSignature));

        let truncated = &minimal_pe()[..0x86];
        assert_eq!(parse_pe(truncated), Err(HeaderError::Truncated));
    }

    #[test]
    fn parses_elf_in_both_byte_orders() {
        let mut le = vec![0u8; 64];
        le[..4].copy_from_slice(b"\x7fELF");
        le[4] = 2;
        le[5] = 1;
        le[16..18].copy_from_slice(&3u16.to_le_bytes());
        le[18..20].copy_from_slice(&0x3eu16.to_le_bytes());
        let summary = parse_elf(&le).unwrap();
        assert_eq!(
            (summary.bits, summary.big_endian, summary.file_type),
            (64, false, 3)
        );
        assert_eq!(summary.machine_name(), "x86-64");

        let mut be = le.clone();
        be[5] = 2;
        be[16..18].copy_from_slice(&2u16.to_be_bytes());
        be[18..20].copy_from_slice(&0xb7u16.to_be_bytes());
        let summary = parse_elf(&be).unwrap();
        assert!(summary.big_endian);
        assert_eq!(summary.machine_name(), "AArch64");

        assert_eq!(parse_elf(&le[..10]), Err(HeaderError::Truncated));
        let mut odd = le.clone();
        odd[4] = 9;
        assert_eq!(parse_elf(&odd), Err(HeaderError::Unsupported));
    }

    /// A tiny deterministic "fuzz" loop: thousands of random buffers that start
    /// with real magic must never panic. Use cargo-fuzz for the real thing.
    #[test]
    fn random_inputs_never_panic() {
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for round in 0..5_000 {
            let len = (next() % 300) as usize;
            let mut data: Vec<u8> = (0..len).map(|_| next() as u8).collect();
            let magic: &[u8] = if round % 2 == 0 { b"MZ" } else { b"\x7fELF" };
            if data.len() >= magic.len() {
                data[..magic.len()].copy_from_slice(magic);
            }
            let _ = parse_pe(&data);
            let _ = parse_elf(&data);
            let _ = identify(&data);
            let _ = entropy_strip(&block_entropy(&data, 16));
        }
    }
}

//! SHA-256 evidence manifests.
//!
//! [`build_manifest`] walks a directory without following symbolic links and
//! hashes every regular file. The output format is the one `sha256sum` uses
//! (`<64 hex digits><space><space><relative/path>`), so a manifest written here
//! can be checked with `sha256sum -c` and vice versa.
//!
//! [`verify`] treats the manifest itself as untrusted input: entries with
//! absolute paths, `..`, drive letters, backslashes or symlinked components are
//! rejected, so a tampered manifest cannot make the verifier read files outside
//! the evidence directory.

use std::collections::BTreeSet;
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

/// One manifest line: lowercase hex SHA-256 and a `/`-separated relative path.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Entry {
    /// Relative path inside the evidence directory, `/`-separated.
    pub path: String,
    /// 64 lowercase hex characters.
    pub sha256: String,
}

/// A file that was deliberately not hashed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Skipped {
    /// Path relative to the root, lossily converted for display.
    pub path: String,
    /// Why it was skipped.
    pub reason: &'static str,
}

/// Output of [`build_manifest`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Manifest {
    /// Hashed files, sorted by path.
    pub entries: Vec<Entry>,
    /// Symlinks, special files and unrepresentable names.
    pub skipped: Vec<Skipped>,
}

impl Manifest {
    /// Render in `sha256sum` format, one entry per line.
    pub fn to_text(&self) -> String {
        self.entries
            .iter()
            .map(|entry| format!("{}  {}\n", entry.sha256, entry.path))
            .collect()
    }
}

/// Hex-encoded SHA-256 of everything `reader` yields, read in 64 KiB chunks.
pub fn sha256_reader(mut reader: impl Read) -> io::Result<String> {
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(buffer.get(..read).unwrap_or_default());
    }
    Ok(hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}

/// Hash every regular file under `root`, without following symlinks.
pub fn build_manifest(root: &Path) -> io::Result<Manifest> {
    let mut manifest = Manifest::default();
    let mut pending = vec![PathBuf::new()];
    while let Some(relative_dir) = pending.pop() {
        let mut children: Vec<_> =
            fs::read_dir(root.join(&relative_dir))?.collect::<Result<_, _>>()?;
        children.sort_by_key(|child| child.file_name());
        for child in children {
            let relative = relative_dir.join(child.file_name());
            let display = relative.to_string_lossy().replace('\\', "/");
            // symlink_metadata does not follow links, unlike metadata().
            let file_type = fs::symlink_metadata(child.path())?.file_type();
            if file_type.is_symlink() {
                manifest.skipped.push(Skipped {
                    path: display,
                    reason: "symbolic link (not followed)",
                });
            } else if file_type.is_dir() {
                pending.push(relative);
            } else if !file_type.is_file() {
                manifest.skipped.push(Skipped {
                    path: display,
                    reason: "not a regular file",
                });
            } else {
                match manifest_path(&relative) {
                    Some(path) => {
                        let sha256 = sha256_reader(File::open(child.path())?)?;
                        manifest.entries.push(Entry { path, sha256 });
                    }
                    None => manifest.skipped.push(Skipped {
                        path: display,
                        reason: "name is not UTF-8 or contains a newline/backslash",
                    }),
                }
            }
        }
    }
    manifest.entries.sort();
    Ok(manifest)
}

/// Convert a relative path to a manifest path, or `None` if it cannot be
/// represented safely on one line.
fn manifest_path(relative: &Path) -> Option<String> {
    let parts: Option<Vec<&str>> = relative.iter().map(|part| part.to_str()).collect();
    let joined = parts?.join("/");
    let bad = joined.is_empty() || joined.contains(['\n', '\r', '\\']);
    (!bad).then_some(joined)
}

/// Problems found while parsing a manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManifestError {
    /// The line is not `<64 hex>  <path>`.
    Format { line: usize },
    /// The path could escape the evidence directory.
    UnsafePath { line: usize, path: String },
    /// The same path appears twice.
    Duplicate { line: usize, path: String },
}

impl fmt::Display for ManifestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Format { line } => write!(f, "line {line}: expected '<sha256>  <path>'"),
            Self::UnsafePath { line, path } => {
                write!(f, "line {line}: refusing unsafe path {path:?}")
            }
            Self::Duplicate { line, path } => write!(f, "line {line}: duplicate path {path:?}"),
        }
    }
}

impl std::error::Error for ManifestError {}

/// True if `path` is a plain relative path whose components cannot climb out
/// of the root on Linux, macOS or Windows.
pub fn is_safe_relative_path(path: &str) -> bool {
    !path.is_empty()
        && !path.starts_with('/')
        && !path.contains(['\\', '\0', ':'])
        && path
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..")
}

/// Parse `sha256sum`-style text. Accepts the binary-mode marker (`<hash> *path`).
pub fn parse_manifest(text: &str) -> Result<Vec<Entry>, ManifestError> {
    let mut seen = BTreeSet::new();
    let mut entries = Vec::new();
    for (index, raw) in text.lines().enumerate() {
        let line = index + 1;
        if raw.trim().is_empty() {
            continue;
        }
        let (hash, rest) = raw.split_once(' ').ok_or(ManifestError::Format { line })?;
        let path = rest
            .strip_prefix(' ')
            .or_else(|| rest.strip_prefix('*'))
            .ok_or(ManifestError::Format { line })?;
        let valid_hash = hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit());
        if !valid_hash {
            return Err(ManifestError::Format { line });
        }
        if !is_safe_relative_path(path) {
            return Err(ManifestError::UnsafePath {
                line,
                path: path.to_owned(),
            });
        }
        if !seen.insert(path.to_owned()) {
            return Err(ManifestError::Duplicate {
                line,
                path: path.to_owned(),
            });
        }
        entries.push(Entry {
            path: path.to_owned(),
            sha256: hash.to_ascii_lowercase(),
        });
    }
    Ok(entries)
}

/// Result of comparing a directory with a manifest.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VerifyReport {
    /// Paths whose hash matched.
    pub matched: Vec<String>,
    /// Paths whose content changed.
    pub changed: Vec<String>,
    /// Paths listed in the manifest but absent (or no longer a regular file).
    pub missing: Vec<String>,
    /// Regular files present now but not listed in the manifest.
    pub unexpected: Vec<String>,
}

impl VerifyReport {
    /// True when every listed file matched and nothing was added.
    pub fn is_clean(&self) -> bool {
        self.changed.is_empty() && self.missing.is_empty() && self.unexpected.is_empty()
    }
}

/// Resolve a manifest path under `root`, refusing symlinked components so a
/// planted link cannot redirect the read. (A race between this check and the
/// open remains possible on a live system; verify copies on read-only media.)
fn resolve_inside(root: &Path, path: &str) -> io::Result<Option<PathBuf>> {
    let mut current = root.to_path_buf();
    for part in path.split('/') {
        current.push(part);
        match fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_symlink() => return Ok(None),
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        }
    }
    Ok(Some(current))
}

/// Re-hash the listed files under `root` and report differences.
pub fn verify(root: &Path, expected: &[Entry]) -> io::Result<VerifyReport> {
    let mut report = VerifyReport::default();
    for entry in expected {
        let Some(full) = resolve_inside(root, &entry.path)? else {
            report.missing.push(entry.path.clone());
            continue;
        };
        if !fs::symlink_metadata(&full)?.file_type().is_file() {
            report.missing.push(entry.path.clone());
            continue;
        }
        if sha256_reader(File::open(&full)?)? == entry.sha256 {
            report.matched.push(entry.path.clone());
        } else {
            report.changed.push(entry.path.clone());
        }
    }
    let listed: BTreeSet<&str> = expected.iter().map(|e| e.path.as_str()).collect();
    for entry in build_manifest(root)?.entries {
        if !listed.contains(entry.path.as_str()) {
            report.unexpected.push(entry.path);
        }
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Temporary directory removed on drop (std only; real projects can use the
    /// `tempfile` crate).
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(name: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "integrity-manifest-{name}-{}-{:?}",
                std::process::id(),
                std::thread::current().id()
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn sha256_known_answers() {
        assert_eq!(
            sha256_reader(&b""[..]).unwrap(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_reader(&b"abc"[..]).unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn manifest_round_trip_and_tamper_detection() {
        let dir = TempDir::new("roundtrip");
        fs::create_dir_all(dir.0.join("logs/nested")).unwrap();
        fs::write(dir.0.join("case-notes.txt"), b"synthetic notes\n").unwrap();
        fs::write(dir.0.join("logs/auth.txt"), b"synthetic log\n").unwrap();
        fs::write(dir.0.join("logs/nested/empty.bin"), b"").unwrap();

        let manifest = build_manifest(&dir.0).unwrap();
        let paths: Vec<&str> = manifest.entries.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(
            paths,
            ["case-notes.txt", "logs/auth.txt", "logs/nested/empty.bin"]
        );

        let parsed = parse_manifest(&manifest.to_text()).unwrap();
        assert_eq!(parsed, manifest.entries);
        assert!(verify(&dir.0, &parsed).unwrap().is_clean());

        fs::write(dir.0.join("logs/auth.txt"), b"synthetic log, edited\n").unwrap();
        fs::remove_file(dir.0.join("case-notes.txt")).unwrap();
        fs::write(dir.0.join("dropped.txt"), b"new\n").unwrap();
        let report = verify(&dir.0, &parsed).unwrap();
        assert_eq!(report.changed, ["logs/auth.txt"]);
        assert_eq!(report.missing, ["case-notes.txt"]);
        assert_eq!(report.unexpected, ["dropped.txt"]);
        assert_eq!(report.matched, ["logs/nested/empty.bin"]);
    }

    #[test]
    fn hostile_manifest_paths_are_rejected() {
        let hash = "a".repeat(64);
        for path in [
            "../etc/passwd",
            "/etc/passwd",
            "a/../../b",
            "C:/Windows/win.ini",
            "a\\b",
            "./a",
            "a//b",
            "file.txt:ads",
        ] {
            let text = format!("{hash}  {path}\n");
            assert!(
                matches!(parse_manifest(&text), Err(ManifestError::UnsafePath { .. })),
                "{path}"
            );
        }
        assert!(matches!(
            parse_manifest("nothex  a.txt"),
            Err(ManifestError::Format { line: 1 })
        ));
        let dup = format!("{hash}  a.txt\n{hash}  a.txt\n");
        assert!(matches!(
            parse_manifest(&dup),
            Err(ManifestError::Duplicate { line: 2, .. })
        ));
        let binary_marker = format!("{}  ok.txt\n{hash} *bin.dat\n", "B".repeat(64));
        let entries = parse_manifest(&binary_marker).unwrap();
        assert_eq!(entries[0].sha256, "b".repeat(64));
        assert_eq!(entries[1].path, "bin.dat");
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_are_skipped_and_never_followed() {
        let dir = TempDir::new("symlink");
        fs::write(dir.0.join("real.txt"), b"x").unwrap();
        std::os::unix::fs::symlink("/etc/hostname", dir.0.join("link.txt")).unwrap();
        let manifest = build_manifest(&dir.0).unwrap();
        assert_eq!(manifest.entries.len(), 1);
        assert_eq!(manifest.skipped[0].path, "link.txt");

        let entry = Entry {
            path: "link.txt".into(),
            sha256: "0".repeat(64),
        };
        let report = verify(&dir.0, &[entry]).unwrap();
        assert_eq!(report.missing, ["link.txt"]);
    }
}

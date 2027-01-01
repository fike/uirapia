// SPDX-License-Identifier: Apache-2.0

//! Bounded regular-file readers, atomic no-symlink writers, streaming `SHA-256` verification, and
//! symlink-free workspace confinement helpers.

use std::ffi::OsString;
use std::fs;
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::SystemTime;

use sha2::{Digest, Sha256};

use crate::error::CoreError;
use crate::fingerprint::sha256_to_hex;
use crate::omnibor::{ArtifactDigests, StreamingArtifactHasher};

#[cfg(unix)]
const fn unix_o_nonblock_flag() -> i32 {
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "riscv64",
            target_arch = "s390x",
            target_arch = "loongarch64",
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "m68k"
        )
    ))]
    {
        0o4_000
    }
    #[cfg(all(target_os = "linux", any(target_arch = "mips", target_arch = "mips64")))]
    {
        0o200
    }
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "sparc", target_arch = "sparc64")
    ))]
    {
        0o40_000
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x4
    }
    #[cfg(not(any(
        all(
            target_os = "linux",
            any(
                target_arch = "x86_64",
                target_arch = "x86",
                target_arch = "riscv64",
                target_arch = "s390x",
                target_arch = "loongarch64",
                target_arch = "aarch64",
                target_arch = "arm",
                target_arch = "powerpc",
                target_arch = "powerpc64",
                target_arch = "m68k",
                target_arch = "mips",
                target_arch = "mips64",
                target_arch = "sparc",
                target_arch = "sparc64"
            )
        ),
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )))]
    {
        0
    }
}

#[cfg(unix)]
const fn unix_o_nofollow_flag() -> i32 {
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "riscv64",
            target_arch = "s390x",
            target_arch = "loongarch64",
            target_arch = "mips",
            target_arch = "mips64",
            target_arch = "sparc",
            target_arch = "sparc64"
        )
    ))]
    {
        0o400_000
    }
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "m68k"
        )
    ))]
    {
        0o100_000
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x100
    }
    #[cfg(not(any(
        all(
            target_os = "linux",
            any(
                target_arch = "x86_64",
                target_arch = "x86",
                target_arch = "riscv64",
                target_arch = "s390x",
                target_arch = "loongarch64",
                target_arch = "aarch64",
                target_arch = "arm",
                target_arch = "powerpc",
                target_arch = "powerpc64",
                target_arch = "m68k",
                target_arch = "mips",
                target_arch = "mips64",
                target_arch = "sparc",
                target_arch = "sparc64"
            )
        ),
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )))]
    {
        0
    }
}

fn open_regular_file_checked(
    path: &Path,
    max_bytes: Option<u64>,
    reject_symlink: bool,
) -> Result<(fs::File, fs::Metadata), CoreError> {
    let lstat = fs::symlink_metadata(path)
        .map_err(|err| CoreError::Io(format!("failed inspecting `{}`: {err}", path.display())))?;
    if reject_symlink && lstat.file_type().is_symlink() {
        return Err(CoreError::SymlinkRejected(format!(
            "refusing symlinked file `{}`",
            path.display()
        )));
    }
    let pre_meta = if reject_symlink {
        lstat
    } else {
        fs::metadata(path).map_err(|err| {
            CoreError::Io(format!("failed inspecting `{}`: {err}", path.display()))
        })?
    };
    if !pre_meta.file_type().is_file() {
        return Err(CoreError::PathPolicy(format!(
            "path `{}` is not a regular file",
            path.display()
        )));
    }
    if let Some(limit) = max_bytes
        && pre_meta.len() > limit
    {
        return Err(CoreError::PathPolicy(format!(
            "file `{}` exceeds {limit} byte limit",
            path.display()
        )));
    }

    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        let mut flags = unix_o_nonblock_flag();
        if reject_symlink {
            flags |= unix_o_nofollow_flag();
        }
        if flags != 0 {
            opts.custom_flags(flags);
        }
    }
    let file = opts
        .open(path)
        .map_err(|err| CoreError::Io(format!("failed opening `{}`: {err}", path.display())))?;
    let fd_meta = file.metadata().map_err(|err| {
        CoreError::Io(format!(
            "failed inspecting opened `{}`: {err}",
            path.display()
        ))
    })?;
    if !fd_meta.file_type().is_file() {
        return Err(CoreError::PathPolicy(format!(
            "path `{}` is not a regular file",
            path.display()
        )));
    }
    if let Some(limit) = max_bytes
        && fd_meta.len() > limit
    {
        return Err(CoreError::PathPolicy(format!(
            "file `{}` exceeds {limit} byte limit",
            path.display()
        )));
    }
    #[cfg(unix)]
    if reject_symlink {
        use std::os::unix::fs::MetadataExt as _;
        if (fd_meta.dev(), fd_meta.ino()) != (pre_meta.dev(), pre_meta.ino()) {
            return Err(CoreError::PathPolicy(format!(
                "refusing concurrent replacement of `{}`",
                path.display()
            )));
        }
    }
    Ok((file, fd_meta))
}

/// Opens a verified regular file for streaming reads with `O_NONBLOCK` (and `O_NOFOLLOW` plus
/// `(dev, ino)` verification on Unix when `reject_symlink` is `true`).
///
/// # Examples
///
/// ```
/// # use std::io::Read as _;
/// let dir = tempfile::tempdir().unwrap();
/// let file_path = dir.path().join("sample.txt");
/// std::fs::write(&file_path, b"hello").unwrap();
///
/// let mut file = uirapia_core::open_regular_file_for_read(&file_path, true).unwrap();
/// let mut out = String::new();
/// file.read_to_string(&mut out).unwrap();
/// assert_eq!(out, "hello");
/// ```
pub fn open_regular_file_for_read(
    path: &Path,
    reject_symlink: bool,
) -> Result<fs::File, CoreError> {
    let (file, _) = open_regular_file_checked(path, None, reject_symlink)?;
    Ok(file)
}

/// Reads up to `max_bytes` from a verified regular file without following symlinks (when
/// `reject_symlink` is `true`) or blocking on Unix FIFOs (`O_NONBLOCK`), verifying `is_file()`,
/// `(dev, ino)` identity, and exact `max_bytes + 1` read bounds.
///
/// # Examples
///
/// ```
/// let dir = tempfile::tempdir().unwrap();
/// let file_path = dir.path().join("data.txt");
/// std::fs::write(&file_path, b"abcd").unwrap();
///
/// assert_eq!(
///     uirapia_core::read_bounded_regular_file(&file_path, 4, true).unwrap(),
///     b"abcd"
/// );
/// assert!(uirapia_core::read_bounded_regular_file(&file_path, 3, true).is_err());
/// ```
pub fn read_bounded_regular_file(
    path: &Path,
    max_bytes: u64,
    reject_symlink: bool,
) -> Result<Vec<u8>, CoreError> {
    let (file, fd_meta) = open_regular_file_checked(path, Some(max_bytes), reject_symlink)?;
    let cap = usize::try_from(fd_meta.len()).unwrap_or(0).min(1024 * 1024);
    let mut buf = Vec::with_capacity(cap);
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|err| CoreError::Io(format!("failed reading `{}`: {err}", path.display())))?;
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > max_bytes {
        return Err(CoreError::PathPolicy(format!(
            "file `{}` exceeds {max_bytes} byte limit",
            path.display()
        )));
    }
    Ok(buf)
}

/// Atomically writes `bytes` to `path` via a unique sibling temporary file and `rename`, rejecting
/// both live and dangling symlinks as well as non-regular targets.
///
/// # Examples
///
/// ```
/// let dir = tempfile::tempdir().unwrap();
/// let target = dir.path().join("config.json");
/// uirapia_core::safe_write_file_atomic_no_symlink(&target, b"{\"ok\":true}\n").unwrap();
/// assert_eq!(std::fs::read(&target).unwrap(), b"{\"ok\":true}\n");
/// ```
pub fn safe_write_file_atomic_no_symlink(path: &Path, bytes: &[u8]) -> Result<(), CoreError> {
    safe_write_file_atomic_no_symlink_with_mode(path, bytes, None)
}

/// Atomically writes `bytes` to `path` with optional Unix file permissions applied at temp-file
/// creation time (`O_CREAT | O_EXCL`), rejecting live/dangling symlinks and non-regular targets.
///
/// # Examples
///
/// ```
/// let dir = tempfile::tempdir().unwrap();
/// let target = dir.path().join("state.toml");
/// uirapia_core::safe_write_file_atomic_no_symlink_with_mode(
///     &target,
///     b"key = \"value\"\n",
///     Some(0o600),
/// ).unwrap();
/// assert_eq!(std::fs::read(&target).unwrap(), b"key = \"value\"\n");
/// ```
pub fn safe_write_file_atomic_no_symlink_with_mode(
    path: &Path,
    bytes: &[u8],
    unix_mode: Option<u32>,
) -> Result<(), CoreError> {
    safe_write_file_atomic_no_symlink_with_writer(path, unix_mode, |file| file.write_all(bytes))
}

/// Atomically writes streamed output from `write_fn` to `path` via a unique sibling temporary file
/// (`O_CREAT | O_EXCL` with optional Unix permissions) and `rename`, rejecting live/dangling
/// symlinks and non-regular targets and deleting the temporary file if `write_fn` or `rename`
/// fails.
///
/// # Examples
///
/// ```
/// # use std::io::Write as _;
/// let dir = tempfile::tempdir().unwrap();
/// let target = dir.path().join("streamed.json");
/// uirapia_core::safe_write_file_atomic_no_symlink_with_writer(&target, None, |file| {
///     file.write_all(b"{\"ok\":true}\n")
/// }).unwrap();
/// assert_eq!(std::fs::read(&target).unwrap(), b"{\"ok\":true}\n");
/// ```
pub fn safe_write_file_atomic_no_symlink_with_writer<F>(
    path: &Path,
    unix_mode: Option<u32>,
    write_fn: F,
) -> Result<(), CoreError>
where
    F: FnOnce(&mut fs::File) -> std::io::Result<()>,
{
    static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

    let Some(file_name) = path.file_name().filter(|n| !n.is_empty()) else {
        return Err(CoreError::InvalidInput(format!(
            "target path `{}` has no file name",
            path.display()
        )));
    };
    let _ = file_name;
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };

    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CoreError::SymlinkRejected(format!(
                    "refusing symlinked target `{}`",
                    path.display()
                )));
            }
            if !meta.file_type().is_file() {
                return Err(CoreError::PathPolicy(format!(
                    "target `{}` is not a regular file",
                    path.display()
                )));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(CoreError::Io(format!(
                "failed inspecting target `{}`: {err}",
                path.display()
            )));
        }
    }

    let pid = std::process::id();
    let subsec = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());

    let mut opened: Option<(fs::File, PathBuf)> = None;
    let mut last_err: Option<std::io::Error> = None;
    for _ in 0..16 {
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp_path = parent.join(format!(".uirapia-tmp-{pid}-{seq}-{subsec}"));
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        if let Some(mode) = unix_mode {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(mode);
        }
        #[cfg(not(unix))]
        let _ = unix_mode;
        match opts.open(&tmp_path) {
            Ok(file) => {
                opened = Some((file, tmp_path));
                break;
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                last_err = Some(err);
            }
            Err(err) => {
                return Err(CoreError::Io(format!(
                    "failed creating temporary file in `{}`: {err}",
                    parent.display()
                )));
            }
        }
    }

    let Some((mut file, tmp_path)) = opened else {
        return Err(CoreError::Io(format!(
            "failed creating unique temporary file in `{}`: {}",
            parent.display(),
            last_err.map_or_else(|| "AlreadyExists".to_string(), |e| e.to_string())
        )));
    };

    let write_res = (|| -> std::io::Result<()> {
        write_fn(&mut file)?;
        file.flush()?;
        file.sync_all()?;
        Ok(())
    })();
    drop(file);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(CoreError::Io(format!(
            "failed writing temporary file `{}`: {err}",
            tmp_path.display()
        )));
    }

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(CoreError::Io(format!(
            "failed replacing target `{}`: {err}",
            path.display()
        )));
    }
    Ok(())
}

/// Streams `path` in `16 KiB` chunks into `SHA-256` after verifying it is a non-symlinked regular
/// file (`O_NOFOLLOW` + `O_NONBLOCK` on Unix) and returns its lowercase 64-char hex digest.
pub fn sha256_file_hex(path: &Path) -> Result<String, CoreError> {
    let mut file = open_regular_file_for_read(path, true).map_err(|err| {
        let msg = format!(
            "failed opening {} for SHA-256 verification: {err}",
            path.display()
        );
        match err {
            CoreError::SymlinkRejected(_) => CoreError::SymlinkRejected(msg),
            CoreError::PathPolicy(_) => CoreError::PathPolicy(msg),
            _ => CoreError::Io(msg),
        }
    })?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 16_384];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|err| CoreError::Io(format!("failed reading {}: {err}", path.display())))?;
        if n == 0 {
            break;
        }
        if let Some(chunk) = buf.get(..n) {
            hasher.update(chunk);
        }
    }
    Ok(sha256_to_hex(hasher.finalize()))
}

/// Streams `path` in `16 KiB` chunks into both raw `SHA-256` and `OmniBOR` `gitoid:blob:sha256`
/// hashers after verifying it is a regular file (and non-symlinked with `O_NOFOLLOW` +
/// `O_NONBLOCK` + `(dev, ino)` verification on Unix when `reject_symlink` is `true`).
///
/// Fails closed with [`CoreError::PathPolicy`] if the file exceeds `max_bytes` or changes length
/// while being read.
///
/// # Examples
///
/// ```
/// let dir = tempfile::tempdir().unwrap();
/// let path = dir.path().join("artifact.bin");
/// std::fs::write(&path, b"hello").unwrap();
///
/// let digests = uirapia_core::compute_file_artifact_digests(&path, Some(16), true).unwrap();
/// assert_eq!(digests, uirapia_core::compute_artifact_digests_bytes(b"hello"));
/// ```
pub fn compute_file_artifact_digests(
    path: &Path,
    max_bytes: Option<u64>,
    reject_symlink: bool,
) -> Result<ArtifactDigests, CoreError> {
    let (file, fd_meta) = open_regular_file_checked(path, max_bytes, reject_symlink)?;
    let expected_len = fd_meta.len();
    let mut hasher = StreamingArtifactHasher::new(expected_len);
    let mut reader: Box<dyn Read> = match max_bytes {
        Some(limit) => Box::new(file.take(limit.saturating_add(1))),
        None => Box::new(file),
    };
    let mut buf = [0u8; 16_384];
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|err| CoreError::Io(format!("failed reading `{}`: {err}", path.display())))?;
        if n == 0 {
            break;
        }
        if let Some(chunk) = buf.get(..n) {
            hasher.update(chunk);
        }
        if let Some(limit) = max_bytes
            && hasher.bytes_hashed() > limit
        {
            return Err(CoreError::PathPolicy(format!(
                "file `{}` exceeds {limit} byte limit",
                path.display()
            )));
        }
    }
    hasher.finish().map_err(|err| {
        CoreError::PathPolicy(format!(
            "refusing concurrently modified `{}`: {err}",
            path.display()
        ))
    })
}

fn resolve_confined_rel(root: &Path, target: &Path) -> Option<(PathBuf, PathBuf)> {
    if let Ok(rel) = target.strip_prefix(root) {
        return Some((root.to_path_buf(), rel.to_path_buf()));
    }
    if root == Path::new(".") && target.is_relative() {
        return Some((PathBuf::from("."), target.to_path_buf()));
    }
    let canon_root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    if let Ok(rel) = target.strip_prefix(&canon_root) {
        return Some((canon_root, rel.to_path_buf()));
    }
    let ancestors: Vec<&Path> = target.ancestors().collect();
    for anc in ancestors.into_iter().rev() {
        if anc.as_os_str().is_empty() {
            continue;
        }
        if fs::canonicalize(anc).ok().as_ref() == Some(&canon_root)
            && let Ok(rel) = target.strip_prefix(anc)
        {
            return Some((anc.to_path_buf(), rel.to_path_buf()));
        }
    }
    None
}

fn ensure_or_create_dir_no_symlink(cur: &Path) -> Result<(), CoreError> {
    match fs::symlink_metadata(cur) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CoreError::SymlinkRejected(format!(
                    "refusing symlinked directory `{}`",
                    cur.display()
                )));
            }
            if !meta.file_type().is_dir() {
                return Err(CoreError::PathPolicy(format!(
                    "path `{}` is not a directory",
                    cur.display()
                )));
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => match fs::create_dir(cur) {
            Ok(()) => Ok(()),
            Err(create_err) if create_err.kind() == std::io::ErrorKind::AlreadyExists => {
                let meta = fs::symlink_metadata(cur).map_err(|e| {
                    CoreError::Io(format!(
                        "failed inspecting directory `{}`: {e}",
                        cur.display()
                    ))
                })?;
                if meta.file_type().is_symlink() {
                    return Err(CoreError::SymlinkRejected(format!(
                        "refusing symlinked directory `{}`",
                        cur.display()
                    )));
                }
                if !meta.file_type().is_dir() {
                    return Err(CoreError::PathPolicy(format!(
                        "path `{}` is not a directory",
                        cur.display()
                    )));
                }
                Ok(())
            }
            Err(create_err) => Err(CoreError::Io(format!(
                "failed creating directory `{}`: {create_err}",
                cur.display()
            ))),
        },
        Err(err) => Err(CoreError::Io(format!(
            "failed inspecting directory `{}`: {err}",
            cur.display()
        ))),
    }
}

/// Verifies that no symlinked or escaping path component exists between `root` and `target`.
///
/// Anchors `target` on the shortest ancestor that canonicalizes to `root` (so OS ancestor
/// symlinks above `root`, such as `/tmp -> /private/tmp`, remain supported), rejects `..` escapes
/// above the anchored root, and allows a missing final leaf component only when
/// `allow_missing_leaf` is `true`.
///
/// # Examples
///
/// ```
/// let dir = tempfile::tempdir().unwrap();
/// let nested = dir.path().join("sub");
/// std::fs::create_dir_all(&nested).unwrap();
/// let target = nested.join("new.json");
///
/// assert!(uirapia_core::ensure_no_symlink_between(dir.path(), &target, true).is_ok());
/// assert!(uirapia_core::ensure_no_symlink_between(dir.path(), &target, false).is_err());
/// ```
pub fn ensure_no_symlink_between(
    root: &Path,
    target: &Path,
    allow_missing_leaf: bool,
) -> Result<(), CoreError> {
    let Some((base_dir, rel)) = resolve_confined_rel(root, target) else {
        return Err(CoreError::PathPolicy(format!(
            "path `{}` is outside workspace root `{}`",
            target.display(),
            root.display()
        )));
    };
    let comps: Vec<Component<'_>> = rel.components().collect();
    let mut cur = base_dir;
    let mut depth = 0usize;
    for (idx, comp) in comps.iter().enumerate() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if depth > 0 {
                    cur.pop();
                    depth -= 1;
                } else {
                    return Err(CoreError::PathPolicy(format!(
                        "path `{}` escapes workspace root `{}`",
                        target.display(),
                        root.display()
                    )));
                }
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(CoreError::PathPolicy(format!(
                    "path `{}` escapes workspace root `{}`",
                    target.display(),
                    root.display()
                )));
            }
            Component::Normal(seg) => {
                cur.push(seg);
                depth += 1;
                let is_last = comps
                    .get(idx + 1..)
                    .is_none_or(|rest| rest.iter().all(|c| matches!(c, Component::CurDir)));
                match fs::symlink_metadata(&cur) {
                    Ok(meta) if meta.file_type().is_symlink() => {
                        return Err(CoreError::SymlinkRejected(format!(
                            "refusing symlinked path component `{}`",
                            cur.display()
                        )));
                    }
                    Ok(_) => {}
                    Err(err)
                        if err.kind() == std::io::ErrorKind::NotFound
                            && allow_missing_leaf
                            && is_last =>
                    {
                        return Ok(());
                    }
                    Err(err) => {
                        return Err(CoreError::Io(format!(
                            "failed inspecting path component `{}`: {err}",
                            cur.display()
                        )));
                    }
                }
            }
        }
    }
    Ok(())
}

/// Returns `true` if any component between `root` and `target` is missing, escapes `root`, or is
/// a symlink.
///
/// # Examples
///
/// ```
/// let dir = tempfile::tempdir().unwrap();
/// let sub = dir.path().join("sub");
/// std::fs::create_dir_all(&sub).unwrap();
/// let file = sub.join("ok.txt");
/// std::fs::write(&file, b"ok").unwrap();
///
/// assert!(!uirapia_core::has_symlink_between(dir.path(), &file));
/// assert!(uirapia_core::has_symlink_between(dir.path(), &sub.join("missing.txt")));
/// ```
#[must_use]
pub fn has_symlink_between(root: &Path, target: &Path) -> bool {
    ensure_no_symlink_between(root, target, false).is_err()
}

fn create_dir_all_confined_no_symlink(root_dir: &Path, dir: &Path) -> Result<(), CoreError> {
    let Some((base_dir, rel)) = resolve_confined_rel(root_dir, dir) else {
        return Err(CoreError::PathPolicy(format!(
            "directory `{}` escapes workspace root `{}`",
            dir.display(),
            root_dir.display()
        )));
    };
    let mut cur = base_dir;
    let mut depth = 0usize;
    for comp in rel.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if depth > 0 {
                    cur.pop();
                    depth -= 1;
                } else {
                    return Err(CoreError::PathPolicy(format!(
                        "directory `{}` escapes workspace root `{}`",
                        dir.display(),
                        root_dir.display()
                    )));
                }
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(CoreError::PathPolicy(format!(
                    "directory `{}` escapes workspace root `{}`",
                    dir.display(),
                    root_dir.display()
                )));
            }
            Component::Normal(seg) => {
                cur.push(seg);
                depth += 1;
                ensure_or_create_dir_no_symlink(&cur)?;
            }
        }
    }
    Ok(())
}

fn create_dir_all_unconfined_no_symlink(dir: &Path) -> Result<(), CoreError> {
    if dir.as_os_str().is_empty() {
        return Err(CoreError::InvalidInput(
            "directory path cannot be empty".to_string(),
        ));
    }
    let mut cursor = dir;
    let mut missing_tail: Vec<OsString> = Vec::new();
    let mut cur = loop {
        match fs::symlink_metadata(cursor) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(CoreError::SymlinkRejected(format!(
                        "refusing symlinked directory `{}`",
                        cursor.display()
                    )));
                }
                if !meta.file_type().is_dir() {
                    return Err(CoreError::PathPolicy(format!(
                        "path `{}` is not a directory",
                        cursor.display()
                    )));
                }
                break cursor.to_path_buf();
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                let Some(name) = cursor.file_name() else {
                    return Err(CoreError::Io(format!(
                        "failed inspecting directory `{}`: {err}",
                        cursor.display()
                    )));
                };
                missing_tail.push(name.to_os_string());
                match cursor.parent() {
                    Some(parent) if !parent.as_os_str().is_empty() => cursor = parent,
                    _ => {
                        let dot = Path::new(".");
                        let dot_meta = fs::symlink_metadata(dot).map_err(|e| {
                            CoreError::Io(format!(
                                "failed inspecting directory `{}`: {e}",
                                dot.display()
                            ))
                        })?;
                        if dot_meta.file_type().is_symlink() {
                            return Err(CoreError::SymlinkRejected(format!(
                                "refusing symlinked directory `{}`",
                                dot.display()
                            )));
                        }
                        if !dot_meta.file_type().is_dir() {
                            return Err(CoreError::PathPolicy(format!(
                                "path `{}` is not a directory",
                                dot.display()
                            )));
                        }
                        break dot.to_path_buf();
                    }
                }
            }
            Err(err) => {
                return Err(CoreError::Io(format!(
                    "failed inspecting directory `{}`: {err}",
                    cursor.display()
                )));
            }
        }
    };
    for seg in missing_tail.into_iter().rev() {
        cur.push(seg);
        ensure_or_create_dir_no_symlink(&cur)?;
    }
    Ok(())
}

/// Safely creates directory `dir` (and any missing intermediate directories) one level at a time
/// without following symlinks.
///
/// When `root` is `Some(root)`, confines traversal and creation strictly under `root` (supporting
/// OS parent symlinks above `root` via canonical-root matching). When `root` is `None`, validates
/// the deepest existing ancestor via `symlink_metadata` (rejecting symlinks and non-directories)
/// before creating each missing tail segment.
///
/// # Examples
///
/// ```
/// let dir = tempfile::tempdir().unwrap();
/// let nested = dir.path().join(".agents/skills/demo");
/// uirapia_core::create_dir_all_no_symlink(Some(dir.path()), &nested).unwrap();
/// assert!(nested.is_dir());
/// ```
pub fn create_dir_all_no_symlink(root: Option<&Path>, dir: &Path) -> Result<(), CoreError> {
    match root {
        Some(root_dir) => create_dir_all_confined_no_symlink(root_dir, dir),
        None => create_dir_all_unconfined_no_symlink(dir),
    }
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    use super::*;

    #[test]
    fn sha256_file_hex_computes_expected_digest() {
        let tmp_dir = std::env::temp_dir();
        let probe = tmp_dir.join(format!("uirapia-sha-test-{}.bin", std::process::id()));
        assert!(fs::write(&probe, b"abc").is_ok());
        let digest = sha256_file_hex(&probe);
        let _ = fs::remove_file(&probe);
        assert_eq!(
            digest.as_ref().map(String::as_str),
            Ok("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );
    }

    #[test]
    fn read_bounded_regular_file_enforces_exact_bounds_symlinks_dirs_and_fifos() {
        let Ok(tmp) = tempfile::tempdir() else {
            return;
        };
        let root = tmp.path();
        let file = root.join("exact.bin");
        assert!(fs::write(&file, b"12345").is_ok());

        assert_eq!(
            read_bounded_regular_file(&file, 5, true).ok(),
            Some(b"12345".to_vec())
        );
        assert!(matches!(
            read_bounded_regular_file(&file, 4, true),
            Err(CoreError::PathPolicy(_))
        ));
        assert!(matches!(
            read_bounded_regular_file(root, 1024, true),
            Err(CoreError::PathPolicy(_))
        ));

        let zero_file = root.join("empty.bin");
        assert!(fs::write(&zero_file, b"").is_ok());
        assert_eq!(
            read_bounded_regular_file(&zero_file, 0, true).ok(),
            Some(Vec::new())
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let live_link = root.join("live.bin");
            assert!(symlink(&file, &live_link).is_ok());
            assert!(matches!(
                read_bounded_regular_file(&live_link, 1024, true),
                Err(CoreError::SymlinkRejected(_))
            ));
            assert_eq!(
                read_bounded_regular_file(&live_link, 1024, false).ok(),
                Some(b"12345".to_vec())
            );

            let dangling = root.join("dangling.bin");
            assert!(symlink(root.join("missing.bin"), &dangling).is_ok());
            assert!(read_bounded_regular_file(&dangling, 1024, true).is_err());
            assert!(read_bounded_regular_file(&dangling, 1024, false).is_err());

            let fifo = root.join("pipe.fifo");
            if let Ok(out) = Command::new("mkfifo").arg(&fifo).output()
                && out.status.success()
            {
                assert!(read_bounded_regular_file(&fifo, 1024, true).is_err());
                assert!(read_bounded_regular_file(&fifo, 1024, false).is_err());
            }
        }
    }

    #[test]
    fn safe_write_file_atomic_no_symlink_rejects_symlinks_and_leaves_no_temp_files() {
        let Ok(tmp) = tempfile::tempdir() else {
            return;
        };
        let root = tmp.path();
        let target = root.join("out.json");
        assert!(safe_write_file_atomic_no_symlink(&target, b"first").is_ok());
        assert_eq!(fs::read(&target).ok(), Some(b"first".to_vec()));

        assert!(safe_write_file_atomic_no_symlink(&target, b"second").is_ok());
        assert_eq!(fs::read(&target).ok(), Some(b"second".to_vec()));

        assert!(safe_write_file_atomic_no_symlink(root, b"bad").is_err());

        #[cfg(unix)]
        {
            use std::os::unix::fs::{PermissionsExt as _, symlink};
            let secret_mode_target = root.join("mode.toml");
            assert!(
                safe_write_file_atomic_no_symlink_with_mode(
                    &secret_mode_target,
                    b"key = 1\n",
                    Some(0o600),
                )
                .is_ok()
            );
            if let Ok(meta) = fs::metadata(&secret_mode_target) {
                assert_eq!(meta.permissions().mode() & 0o077, 0);
            }

            let outside = root.join("outside.txt");
            assert!(fs::write(&outside, b"keep-me").is_ok());
            let live_link = root.join("live-link.txt");
            assert!(symlink(&outside, &live_link).is_ok());
            assert!(matches!(
                safe_write_file_atomic_no_symlink(&live_link, b"pwned"),
                Err(CoreError::SymlinkRejected(_))
            ));
            assert_eq!(fs::read(&outside).ok(), Some(b"keep-me".to_vec()));

            let dangling_target = root.join("dangling-target.txt");
            let dangling_link = root.join("dangling-link.txt");
            assert!(symlink(&dangling_target, &dangling_link).is_ok());
            assert!(safe_write_file_atomic_no_symlink(&dangling_link, b"pwned").is_err());
            assert!(!dangling_target.exists());
        }

        if let Ok(entries) = fs::read_dir(root) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                assert!(
                    !name.starts_with(".uirapia-tmp-"),
                    "leftover temp file `{name}`"
                );
            }
        }
    }

    #[test]
    fn has_symlink_between_and_create_dir_all_handle_parent_aliases_and_interior_symlinks() {
        let Ok(tmp) = tempfile::tempdir() else {
            return;
        };
        let real_parent = fs::canonicalize(tmp.path()).unwrap_or_else(|_| tmp.path().to_path_buf());
        let ws_root = real_parent.join("ws");
        assert!(fs::create_dir_all(ws_root.join("sub")).is_ok());
        let real_file = ws_root.join("sub/ok.py");
        assert!(fs::write(&real_file, "x = 1\n").is_ok());
        assert!(!has_symlink_between(&ws_root, &real_file));

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let alias_parent = real_parent.join("alias_parent");
            assert!(symlink(&real_parent, &alias_parent).is_ok());
            let aliased_file = alias_parent.join("ws/sub/ok.py");
            assert!(!has_symlink_between(&ws_root, &aliased_file));
            assert!(
                ensure_no_symlink_between(&ws_root, &alias_parent.join("ws/sub/new.json"), true)
                    .is_ok()
            );

            let loop_link = ws_root.join("loop_back");
            assert!(symlink(&ws_root, &loop_link).is_ok());
            assert!(has_symlink_between(&ws_root, &loop_link.join("sub/ok.py")));
            assert!(has_symlink_between(
                &ws_root,
                &alias_parent.join("ws/loop_back/sub/ok.py")
            ));

            let linked_dir = ws_root.join("linked_dir");
            assert!(symlink(ws_root.join("sub"), &linked_dir).is_ok());
            assert!(create_dir_all_no_symlink(Some(&ws_root), &linked_dir.join("child")).is_err());
            assert!(create_dir_all_no_symlink(None, &linked_dir).is_err());
            assert!(create_dir_all_no_symlink(None, &linked_dir.join("child")).is_err());
            assert!(
                create_dir_all_no_symlink(
                    Some(&ws_root),
                    &alias_parent.join("ws/.agents/skills/demo")
                )
                .is_ok()
            );
            assert!(ws_root.join(".agents/skills/demo").is_dir());
        }
    }

    #[test]
    fn ensure_no_symlink_between_enforces_depth_bounds_and_relative_root_confinement() {
        let Ok(tmp) = tempfile::tempdir() else {
            return;
        };
        let real_parent = fs::canonicalize(tmp.path()).unwrap_or_else(|_| tmp.path().to_path_buf());
        let ws_root = real_parent.join("ws");
        assert!(fs::create_dir_all(ws_root.join("sub/nested")).is_ok());
        assert!(fs::write(ws_root.join("sub/ok.py"), "x = 1\n").is_ok());
        assert!(fs::write(real_parent.join("outside.py"), "x = 2\n").is_ok());

        assert!(
            ensure_no_symlink_between(&ws_root, &ws_root.join("sub/../sub/ok.py"), false).is_ok()
        );
        assert!(
            ensure_no_symlink_between(&ws_root, &ws_root.join("sub/nested/../../sub/ok.py"), false)
                .is_ok()
        );

        assert!(
            ensure_no_symlink_between(&ws_root, &ws_root.join("../outside.py"), false).is_err()
        );
        assert!(
            ensure_no_symlink_between(&ws_root, &ws_root.join("sub/../../outside.py"), false)
                .is_err()
        );
        assert!(
            ensure_no_symlink_between(
                &ws_root,
                &ws_root.join("sub/nested/../../../outside.py"),
                false
            )
            .is_err()
        );

        assert!(ensure_no_symlink_between(Path::new("."), Path::new("Cargo.toml"), false).is_ok());
        assert!(
            ensure_no_symlink_between(Path::new("."), Path::new("../outside.py"), false).is_err()
        );
        assert!(ensure_no_symlink_between(&ws_root, Path::new("Cargo.toml"), false).is_err());

        let missing_parent_err =
            safe_write_file_atomic_no_symlink(&ws_root.join("missing_dir/out.json"), b"x");
        assert!(
            missing_parent_err
                .as_ref()
                .is_err_and(|err| err.to_string().contains("failed creating temporary file")),
            "unexpected missing-parent result: {missing_parent_err:?}"
        );
        let non_dir_parent_err =
            safe_write_file_atomic_no_symlink(&ws_root.join("sub/ok.py/child.json"), b"x");
        assert!(
            non_dir_parent_err
                .as_ref()
                .is_err_and(|err| err.to_string().contains("failed inspecting target")),
            "unexpected non-dir-parent result: {non_dir_parent_err:?}"
        );
    }

    #[test]
    fn compute_file_artifact_digests_enforces_exact_bounds_and_rejects_symlinks() {
        let Ok(tmp) = tempfile::tempdir() else {
            return;
        };
        let path = tmp.path().join("model.bin");
        let payload = b"tiny-weights";
        assert!(fs::write(&path, payload).is_ok());

        let exact = compute_file_artifact_digests(&path, Some(payload.len() as u64), true);
        assert_eq!(
            exact.ok(),
            Some(crate::compute_artifact_digests_bytes(payload))
        );

        let unlimited = compute_file_artifact_digests(&path, None, true);
        assert_eq!(
            unlimited.ok(),
            Some(crate::compute_artifact_digests_bytes(payload))
        );

        let too_small =
            compute_file_artifact_digests(&path, Some((payload.len() - 1) as u64), true);
        assert!(matches!(too_small, Err(CoreError::PathPolicy(_))));

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let link = tmp.path().join("model-link.bin");
            assert!(symlink(&path, &link).is_ok());
            assert!(matches!(
                compute_file_artifact_digests(&link, Some(64), true),
                Err(CoreError::SymlinkRejected(_))
            ));
        }
    }

    #[test]
    fn safe_write_file_atomic_no_symlink_with_writer_cleans_up_temp_on_error() {
        let Ok(tmp) = tempfile::tempdir() else {
            return;
        };
        let target = tmp.path().join("report.json");
        assert!(
            safe_write_file_atomic_no_symlink_with_writer(&target, None, |file| {
                file.write_all(b"{\"ok\":true}\n")
            })
            .is_ok()
        );
        assert_eq!(
            fs::read_to_string(&target).ok().as_deref(),
            Some("{\"ok\":true}\n")
        );

        let err = safe_write_file_atomic_no_symlink_with_writer(&target, None, |file| {
            file.write_all(b"partial")?;
            Err(std::io::Error::other("simulated failure"))
        });
        assert!(err.is_err());
        assert_eq!(
            fs::read_to_string(&target).ok().as_deref(),
            Some("{\"ok\":true}\n")
        );
        let entries: Vec<String> = fs::read_dir(tmp.path())
            .into_iter()
            .flatten()
            .filter_map(Result::ok)
            .filter_map(|e| e.file_name().into_string().ok())
            .collect();
        assert_eq!(entries, vec!["report.json".to_string()]);

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let link = tmp.path().join("link.json");
            assert!(symlink(&target, &link).is_ok());
            assert!(matches!(
                safe_write_file_atomic_no_symlink_with_writer(&link, None, |file| {
                    file.write_all(b"nope")
                }),
                Err(CoreError::SymlinkRejected(_))
            ));
        }
    }

    #[test]
    fn open_and_read_regular_file_cover_missing_unreadable_and_open_errors() {
        let Ok(tmp) = tempfile::tempdir() else {
            return;
        };
        let root = tmp.path();
        let missing = root.join("missing.bin");
        assert!(matches!(
            open_regular_file_for_read(&missing, true),
            Err(CoreError::Io(_))
        ));
        assert!(matches!(
            open_regular_file_for_read(&missing, false),
            Err(CoreError::Io(_))
        ));
        assert!(matches!(
            read_bounded_regular_file(&missing, 64, true),
            Err(CoreError::Io(_))
        ));
        assert!(matches!(
            read_bounded_regular_file(&missing, 64, false),
            Err(CoreError::Io(_))
        ));
        assert!(matches!(
            open_regular_file_for_read(root, true),
            Err(CoreError::PathPolicy(_))
        ));

        let regular = root.join("regular.bin");
        assert!(fs::write(&regular, b"hello").is_ok());
        let mut opened = open_regular_file_for_read(&regular, true).ok();
        let mut buf = String::new();
        assert!(
            opened
                .as_mut()
                .is_some_and(|f| f.read_to_string(&mut buf).is_ok())
        );
        assert_eq!(buf, "hello");

        #[cfg(unix)]
        {
            use std::os::unix::fs::{PermissionsExt as _, symlink};
            let link = root.join("link.bin");
            assert!(symlink(&regular, &link).is_ok());
            assert!(matches!(
                open_regular_file_for_read(&link, true),
                Err(CoreError::SymlinkRejected(_))
            ));
            assert!(open_regular_file_for_read(&link, false).is_ok());

            let unreadable = root.join("unreadable.bin");
            assert!(fs::write(&unreadable, b"secret").is_ok());
            assert!(fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o000)).is_ok());
            if fs::File::open(&unreadable).is_err() {
                assert!(matches!(
                    open_regular_file_for_read(&unreadable, true),
                    Err(CoreError::Io(_))
                ));
                assert!(matches!(
                    read_bounded_regular_file(&unreadable, 64, false),
                    Err(CoreError::Io(_))
                ));
            }
            let _ = fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o600));
        }
    }

    #[test]
    fn safe_write_atomic_covers_invalid_paths_and_rename_failure_cleanup() {
        assert!(matches!(
            safe_write_file_atomic_no_symlink(Path::new(""), b"x"),
            Err(CoreError::InvalidInput(_))
        ));
        assert!(matches!(
            safe_write_file_atomic_no_symlink(Path::new("/"), b"x"),
            Err(CoreError::InvalidInput(_))
        ));
        assert!(matches!(
            safe_write_file_atomic_no_symlink(Path::new(".."), b"x"),
            Err(CoreError::InvalidInput(_))
        ));

        let Ok(tmp) = tempfile::tempdir() else {
            return;
        };
        let target = tmp.path().join("race-dir");
        let err = safe_write_file_atomic_no_symlink_with_writer(&target, None, |file| {
            file.write_all(b"partial")?;
            fs::create_dir(&target)?;
            Ok(())
        });
        assert!(
            err.as_ref().is_err_and(
                |e| matches!(e, CoreError::Io(msg) if msg.contains("failed replacing target"))
            ),
            "unexpected rename-failure error: {err:?}"
        );
        assert!(target.is_dir());
        if let Ok(entries) = fs::read_dir(tmp.path()) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                assert!(
                    !name.starts_with(".uirapia-tmp-"),
                    "leftover temp file `{name}`"
                );
            }
        }
    }

    #[test]
    fn sha256_file_hex_covers_empty_multichunk_and_error_variants() {
        let Ok(tmp) = tempfile::tempdir() else {
            return;
        };
        let empty = tmp.path().join("empty.bin");
        assert!(fs::write(&empty, b"").is_ok());
        assert_eq!(
            sha256_file_hex(&empty).ok().as_deref(),
            Some("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        );

        let big = tmp.path().join("big.bin");
        let payload: Vec<u8> = (0u32..20_480)
            .map(|i| u8::try_from(i % 251).unwrap_or(0))
            .collect();
        assert!(fs::write(&big, &payload).is_ok());
        let expected_hex = sha256_to_hex(Sha256::digest(&payload));
        assert_eq!(sha256_file_hex(&big).ok(), Some(expected_hex));

        assert!(matches!(
            sha256_file_hex(&tmp.path().join("missing.bin")),
            Err(CoreError::Io(_))
        ));
        assert!(matches!(
            sha256_file_hex(tmp.path()),
            Err(CoreError::PathPolicy(_))
        ));

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let link = tmp.path().join("big-link.bin");
            assert!(symlink(&big, &link).is_ok());
            assert!(matches!(
                sha256_file_hex(&link),
                Err(CoreError::SymlinkRejected(_))
            ));
        }
    }

    #[test]
    fn compute_file_artifact_digests_covers_multichunk_errors_and_allow_symlink() {
        let Ok(tmp) = tempfile::tempdir() else {
            return;
        };
        let big = tmp.path().join("artifact.bin");
        let payload: Vec<u8> = (0u32..20_480)
            .map(|i| u8::try_from(i % 241).unwrap_or(0))
            .collect();
        assert!(fs::write(&big, &payload).is_ok());
        let expected = crate::compute_artifact_digests_bytes(&payload);

        assert_eq!(
            compute_file_artifact_digests(&big, Some(payload.len() as u64), true).ok(),
            Some(expected.clone())
        );
        assert_eq!(
            compute_file_artifact_digests(&big, None, true).ok(),
            Some(expected.clone())
        );
        assert!(matches!(
            compute_file_artifact_digests(&tmp.path().join("missing.bin"), None, true),
            Err(CoreError::Io(_))
        ));
        assert!(matches!(
            compute_file_artifact_digests(tmp.path(), None, true),
            Err(CoreError::PathPolicy(_))
        ));

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let link = tmp.path().join("artifact-link.bin");
            assert!(symlink(&big, &link).is_ok());
            assert_eq!(
                compute_file_artifact_digests(&link, Some(payload.len() as u64), false).ok(),
                Some(expected)
            );
            assert!(matches!(
                compute_file_artifact_digests(&link, Some(payload.len() as u64), true),
                Err(CoreError::SymlinkRejected(_))
            ));
        }
    }

    #[test]
    fn ensure_no_symlink_between_covers_curdir_trailing_dot_and_missing_interior() {
        let Ok(tmp) = tempfile::tempdir() else {
            return;
        };
        let Ok(outside) = tempfile::tempdir() else {
            return;
        };
        let ws_root = fs::canonicalize(tmp.path()).unwrap_or_else(|_| tmp.path().to_path_buf());
        assert!(fs::create_dir_all(ws_root.join("sub")).is_ok());
        let ok_file = ws_root.join("sub/ok.py");
        assert!(fs::write(&ok_file, "x = 1\n").is_ok());

        assert!(ensure_no_symlink_between(&ws_root, &ws_root.join("./sub/./ok.py"), false).is_ok());
        assert!(!has_symlink_between(&ws_root, &ok_file));
        assert!(has_symlink_between(&ws_root, &ws_root.join("sub/missing")));
        assert!(ensure_no_symlink_between(&ws_root, &ws_root.join("sub/missing/."), true).is_ok());
        assert!(matches!(
            ensure_no_symlink_between(&ws_root, &ws_root.join("sub/missing/."), false),
            Err(CoreError::Io(_))
        ));
        assert!(matches!(
            ensure_no_symlink_between(&ws_root, &ws_root.join("missing_dir/leaf.txt"), true),
            Err(CoreError::Io(_))
        ));
        assert!(matches!(
            ensure_no_symlink_between(&ws_root, &ws_root.join("missing_dir/leaf.txt"), false),
            Err(CoreError::Io(_))
        ));
        let outside_file = outside.path().join("outside.txt");
        assert!(fs::write(&outside_file, b"no").is_ok());
        assert!(matches!(
            ensure_no_symlink_between(&ws_root, &outside_file, true),
            Err(CoreError::PathPolicy(_))
        ));
    }

    #[test]
    fn create_dir_all_confined_covers_curdir_parent_bounds_and_errors() {
        let Ok(tmp) = tempfile::tempdir() else {
            return;
        };
        let Ok(outside) = tempfile::tempdir() else {
            return;
        };
        let ws_root = fs::canonicalize(tmp.path()).unwrap_or_else(|_| tmp.path().to_path_buf());
        assert!(create_dir_all_no_symlink(Some(&ws_root), &ws_root).is_ok());
        assert!(
            create_dir_all_no_symlink(Some(&ws_root), &ws_root.join("./sub/../sub2/./leaf"))
                .is_ok()
        );
        assert!(ws_root.join("sub2/leaf").is_dir());
        assert!(matches!(
            create_dir_all_no_symlink(Some(&ws_root), &ws_root.join("../escape")),
            Err(CoreError::PathPolicy(_))
        ));
        assert!(matches!(
            create_dir_all_no_symlink(Some(&ws_root), &ws_root.join("sub/../../escape")),
            Err(CoreError::PathPolicy(_))
        ));
        assert!(matches!(
            create_dir_all_no_symlink(Some(&ws_root), &outside.path().join("dir")),
            Err(CoreError::PathPolicy(_))
        ));

        let regular = ws_root.join("plain.txt");
        assert!(fs::write(&regular, b"x").is_ok());
        assert!(matches!(
            create_dir_all_no_symlink(Some(&ws_root), &regular),
            Err(CoreError::PathPolicy(_))
        ));
        assert!(matches!(
            create_dir_all_no_symlink(Some(&ws_root), &regular.join("child")),
            Err(CoreError::PathPolicy(_))
        ));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let ro = ws_root.join("ro");
            assert!(fs::create_dir(&ro).is_ok());
            assert!(fs::set_permissions(&ro, fs::Permissions::from_mode(0o555)).is_ok());
            let probe = ro.join("probe");
            if fs::create_dir(&probe).is_err() {
                assert!(matches!(
                    create_dir_all_no_symlink(Some(&ws_root), &ro.join("child")),
                    Err(CoreError::Io(_))
                ));
            } else {
                let _ = fs::remove_dir(&probe);
            }
            let _ = fs::set_permissions(&ro, fs::Permissions::from_mode(0o755));
        }
    }

    #[test]
    fn create_dir_all_unconfined_covers_empty_nested_existing_and_errors() {
        assert!(matches!(
            create_dir_all_no_symlink(None, Path::new("")),
            Err(CoreError::InvalidInput(_))
        ));
        assert!(create_dir_all_no_symlink(None, Path::new(".")).is_ok());

        let Ok(tmp) = tempfile::tempdir() else {
            return;
        };
        assert!(create_dir_all_no_symlink(None, tmp.path()).is_ok());
        let deep = tmp.path().join("unconfined/a/b/c");
        assert!(create_dir_all_no_symlink(None, &deep).is_ok());
        assert!(deep.is_dir());

        let regular = tmp.path().join("plain.txt");
        assert!(fs::write(&regular, b"x").is_ok());
        assert!(matches!(
            create_dir_all_no_symlink(None, &regular),
            Err(CoreError::PathPolicy(_))
        ));
        assert!(matches!(
            create_dir_all_no_symlink(None, &regular.join("child")),
            Err(CoreError::Io(_))
        ));

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let link = tmp.path().join("dir-link");
            assert!(symlink(tmp.path().join("unconfined"), &link).is_ok());
            assert!(matches!(
                create_dir_all_no_symlink(None, &link),
                Err(CoreError::SymlinkRejected(_))
            ));
        }
    }

    #[test]
    fn ensure_or_create_dir_and_unix_open_flags_cover_error_and_bitmask_guards() {
        let Ok(tmp) = tempfile::tempdir() else {
            return;
        };
        let regular = tmp.path().join("plain.txt");
        assert!(fs::write(&regular, b"x").is_ok());
        // ENOTDIR from symlink_metadata must NOT be treated as NotFound.
        assert!(matches!(
            ensure_or_create_dir_no_symlink(&regular.join("child")),
            Err(CoreError::Io(msg)) if msg.contains("failed inspecting directory")
        ));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let ro = tmp.path().join("ro");
            assert!(fs::create_dir(&ro).is_ok());
            assert!(fs::set_permissions(&ro, fs::Permissions::from_mode(0o555)).is_ok());
            let probe = ro.join("probe");
            if fs::create_dir(&probe).is_err() {
                // PermissionDenied from create_dir must NOT be treated as AlreadyExists.
                assert!(matches!(
                    ensure_or_create_dir_no_symlink(&ro.join("child")),
                    Err(CoreError::Io(msg)) if msg.contains("failed creating directory")
                ));
            } else {
                let _ = fs::remove_dir(&probe);
            }
            let _ = fs::set_permissions(&ro, fs::Permissions::from_mode(0o755));
        }

        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        {
            use std::os::unix::io::AsRawFd as _;
            assert_eq!(unix_o_nonblock_flag(), 0o4_000);
            assert_eq!(unix_o_nofollow_flag(), 0o400_000);
            if let Ok(file) = open_regular_file_for_read(&regular, true)
                && let Ok(fdinfo) =
                    fs::read_to_string(format!("/proc/self/fdinfo/{}", file.as_raw_fd()))
                && let Some(flags_hex_or_oct) = fdinfo
                    .lines()
                    .find_map(|line| line.strip_prefix("flags:"))
                    .map(str::trim)
                && let Ok(flags) = i32::from_str_radix(flags_hex_or_oct, 8)
            {
                assert_ne!(
                    flags & unix_o_nonblock_flag(),
                    0,
                    "expected O_NONBLOCK in fdinfo flags {flags_hex_or_oct}"
                );
            }
        }
    }
}

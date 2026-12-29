// SPDX-License-Identifier: Apache-2.0

//! Unified output destination handling (`stdout` vs. `-o/--output <FILE|->`) using safe,
//! atomic, no-symlink file creation and automatic parent directory creation.

use std::io::{self, Write};
use std::path::{Path, PathBuf};

use uirapia_core::{
    CoreError, create_dir_all_no_symlink, safe_write_file_atomic_no_symlink_with_writer,
};

use crate::CliError;

/// Destination for rendered command output (`stdout` or a file path).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum OutputDest {
    Stdout,
    File(PathBuf),
}

impl OutputDest {
    /// Parses an optional `-o`/`--output` argument (`None` or `"-"` selects `stdout`).
    pub(crate) fn from_option(raw: Option<&str>) -> Result<Self, CliError> {
        match raw {
            None | Some("-") => Ok(Self::Stdout),
            Some("") => Err(CliError::Usage(
                "`--output` path cannot be empty".to_string(),
            )),
            Some(path) => Ok(Self::File(PathBuf::from(path))),
        }
    }

    /// Returns `true` when output streams to `stdout`.
    pub(crate) const fn is_stdout(&self) -> bool {
        matches!(self, Self::Stdout)
    }
}

fn map_fs_error(err: &CoreError, context: &str) -> CliError {
    if err.is_config_or_input() {
        CliError::Usage(format!("{context}: {err}"))
    } else {
        CliError::Engine(format!("{context}: {err}"))
    }
}

/// Streams output from `write_fn` directly to `dest`, wrapping the sink in a buffered writer,
/// creating missing parent directories, and performing an atomic no-symlink write for files.
pub(crate) fn write_streamed_output<F>(dest: &OutputDest, write_fn: F) -> Result<(), CliError>
where
    F: FnOnce(&mut dyn Write) -> Result<(), CliError>,
{
    match dest {
        OutputDest::Stdout => {
            let stdout = io::stdout().lock();
            let mut writer = io::BufWriter::with_capacity(64 * 1024, stdout);
            write_fn(&mut writer)?;
            writer
                .flush()
                .map_err(|e| CliError::Engine(format!("stdout error: {e}")))
        }
        OutputDest::File(path) => {
            if let Some(parent) = path.parent()
                && !parent.as_os_str().is_empty()
            {
                create_dir_all_no_symlink(None, parent).map_err(|e| {
                    map_fs_error(&e, &format!("failed creating `{}`", parent.display()))
                })?;
            }
            let mut callback_err: Option<CliError> = None;
            let res = safe_write_file_atomic_no_symlink_with_writer(path, None, |file| {
                let mut writer = io::BufWriter::with_capacity(64 * 1024, file);
                if let Err(err) = write_fn(&mut writer) {
                    callback_err = Some(err);
                    return Err(io::Error::other("stream writer failed"));
                }
                writer.flush()
            });
            if let Some(err) = callback_err {
                return Err(err);
            }
            res.map_err(|e| map_fs_error(&e, &format!("failed writing `{}`", path.display())))
        }
    }
}

/// Writes `content` to `dest`, creating missing parent directories and performing an atomic
/// no-symlink write when targeting a file.
pub(crate) fn write_rendered_output(
    dest: &OutputDest,
    content: &str,
    write_empty_file: bool,
) -> Result<(), CliError> {
    match dest {
        OutputDest::Stdout => {
            if !content.is_empty() {
                let mut stdout = io::stdout().lock();
                write!(stdout, "{content}")
                    .and_then(|()| {
                        if content.ends_with('\n') {
                            Ok(())
                        } else {
                            writeln!(stdout)
                        }
                    })
                    .map_err(|e| CliError::Engine(format!("stdout error: {e}")))?;
            }
            Ok(())
        }
        OutputDest::File(path) => write_file_atomic(path, content, write_empty_file),
    }
}

fn write_file_atomic(path: &Path, content: &str, write_empty_file: bool) -> Result<(), CliError> {
    if content.is_empty() && !write_empty_file {
        return Ok(());
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        create_dir_all_no_symlink(None, parent)
            .map_err(|e| map_fs_error(&e, &format!("failed creating `{}`", parent.display())))?;
    }
    safe_write_file_atomic_no_symlink_with_writer(path, None, |file| {
        if !content.is_empty() {
            file.write_all(content.as_bytes())?;
            if !content.ends_with('\n') {
                file.write_all(b"\n")?;
            }
        }
        Ok(())
    })
    .map_err(|e| map_fs_error(&e, &format!("failed writing `{}`", path.display())))
}

#[cfg(test)]
mod tests {
    use std::fs;

    use tempfile::TempDir;

    use super::*;

    #[test]
    fn output_dest_parses_stdout_file_and_rejects_empty() {
        assert_eq!(OutputDest::from_option(None).ok(), Some(OutputDest::Stdout));
        assert_eq!(
            OutputDest::from_option(Some("-")).ok(),
            Some(OutputDest::Stdout)
        );
        assert!(OutputDest::from_option(Some("-")).is_ok_and(|d| d.is_stdout()));
        assert_eq!(
            OutputDest::from_option(Some("reports/out.sarif")).ok(),
            Some(OutputDest::File(PathBuf::from("reports/out.sarif")))
        );
        assert!(OutputDest::from_option(Some("out.json")).is_ok_and(|d| !d.is_stdout()));
        assert!(OutputDest::from_option(Some("")).is_err());
    }

    #[test]
    fn write_rendered_output_creates_parent_dirs_and_rejects_symlinks() {
        let Ok(tmp) = TempDir::new() else {
            return;
        };
        let nested = tmp.path().join("a/b/report.json");
        let dest = OutputDest::File(nested.clone());
        assert!(write_rendered_output(&dest, "{}", true).is_ok());
        assert_eq!(fs::read_to_string(&nested).ok().as_deref(), Some("{}\n"));

        let empty_skip = tmp.path().join("skip.txt");
        assert!(write_rendered_output(&OutputDest::File(empty_skip.clone()), "", false).is_ok());
        assert!(!empty_skip.exists());

        let empty_write = tmp.path().join("empty.txt");
        assert!(write_rendered_output(&OutputDest::File(empty_write.clone()), "", true).is_ok());
        assert_eq!(fs::read_to_string(&empty_write).ok().as_deref(), Some(""));

        let file_as_parent = tmp.path().join("not-dir");
        assert!(fs::write(&file_as_parent, b"x").is_ok());
        let bad_dest = OutputDest::File(file_as_parent.join("out.json"));
        assert!(matches!(
            write_rendered_output(&bad_dest, "{}", true),
            Err(CliError::Usage(_))
        ));

        #[cfg(unix)]
        {
            let target = tmp.path().join("real.json");
            let link = tmp.path().join("link.json");
            assert!(fs::write(&target, b"orig").is_ok());
            assert!(std::os::unix::fs::symlink(&target, &link).is_ok());
            assert!(matches!(
                write_rendered_output(&OutputDest::File(link), "new", true),
                Err(CliError::Usage(_))
            ));
            assert_eq!(fs::read_to_string(&target).ok().as_deref(), Some("orig"));
        }
    }

    #[test]
    fn write_streamed_output_creates_dirs_propagates_errors_and_rejects_symlinks() {
        let Ok(tmp) = TempDir::new() else {
            return;
        };
        let nested = tmp.path().join("x/y/stream.json");
        assert!(
            write_streamed_output(&OutputDest::File(nested.clone()), |out| {
                out.write_all(b"{\"stream\":true}\n")
                    .map_err(|e| CliError::Engine(e.to_string()))
            })
            .is_ok()
        );
        assert_eq!(
            fs::read_to_string(&nested).ok().as_deref(),
            Some("{\"stream\":true}\n")
        );

        let err = write_streamed_output(&OutputDest::File(nested.clone()), |out| {
            out.write_all(b"partial")
                .map_err(|e| CliError::Engine(e.to_string()))?;
            Err(CliError::Usage("bad payload".to_string()))
        });
        assert!(matches!(err, Err(CliError::Usage(msg)) if msg == "bad payload"));
        assert_eq!(
            fs::read_to_string(&nested).ok().as_deref(),
            Some("{\"stream\":true}\n")
        );
        let dir_entries: Vec<String> = fs::read_dir(tmp.path().join("x/y"))
            .into_iter()
            .flatten()
            .filter_map(Result::ok)
            .filter_map(|e| e.file_name().into_string().ok())
            .collect();
        assert_eq!(dir_entries, vec!["stream.json".to_string()]);

        #[cfg(unix)]
        {
            let link = tmp.path().join("stream-link.json");
            assert!(std::os::unix::fs::symlink(&nested, &link).is_ok());
            assert!(matches!(
                write_streamed_output(&OutputDest::File(link), |out| {
                    out.write_all(b"nope")
                        .map_err(|e| CliError::Engine(e.to_string()))
                }),
                Err(CliError::Usage(_))
            ));
        }
    }
}

//! Safe filesystem guards preventing path traversal, symlink escapes, and silent overwrites.

use std::fs::{self, File, OpenOptions};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::error::{EvidenceError, EvidenceResult};

static STAGING_SEQ: AtomicU64 = AtomicU64::new(1);

/// Rejects empty paths, NUL bytes, and parent traversal (`..`) components.
pub(crate) fn validate_no_traversal(path: &Path) -> EvidenceResult<()> {
    let raw = path.to_string_lossy();
    if raw.trim().is_empty() || raw.contains('\0') {
        return Err(EvidenceError::PathSecurityViolation {
            reason: "path cannot be empty or contain NUL bytes",
        });
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(EvidenceError::PathSecurityViolation {
            reason: "path traversal (`..`) is prohibited",
        });
    }
    Ok(())
}

/// Ensures `path` exists as a real (non-symlink) directory, setting restrictive Unix perms.
pub(crate) fn ensure_secure_dir(path: &Path) -> EvidenceResult<()> {
    validate_no_traversal(path)?;
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(EvidenceError::PathSecurityViolation {
                reason: "vault directory cannot be a symbolic link",
            });
        }
        if !meta.is_dir() {
            return Err(EvidenceError::PathSecurityViolation {
                reason: "expected directory path is occupied by a non-directory entry",
            });
        }
        return Ok(());
    }

    fs::create_dir_all(path).map_err(|_| EvidenceError::IoFailure {
        operation: "create_dir_all",
        reason: "unable to create secure vault directory",
    })?;

    set_dir_permissions(path)?;
    Ok(())
}

/// Checks every path segment between `root` and `target` to reject symlinks and root escapes.
pub(crate) fn verify_within_root_no_symlinks(root: &Path, target: &Path) -> EvidenceResult<()> {
    validate_no_traversal(root)?;
    validate_no_traversal(target)?;

    let root_meta = fs::symlink_metadata(root).map_err(|_| EvidenceError::IoFailure {
        operation: "symlink_metadata_root",
        reason: "unable to inspect vault root directory",
    })?;
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        return Err(EvidenceError::PathSecurityViolation {
            reason: "vault root must be a real non-symlink directory",
        });
    }

    let rel = target
        .strip_prefix(root)
        .map_err(|_| EvidenceError::PathSecurityViolation {
            reason: "target path lies outside the configured evidence vault root",
        })?;

    let mut current = root.to_path_buf();
    for component in rel.components() {
        match component {
            Component::Normal(part) => {
                current.push(part);
                if let Ok(meta) = fs::symlink_metadata(&current) {
                    if meta.file_type().is_symlink() {
                        return Err(EvidenceError::PathSecurityViolation {
                            reason: "symbolic link detected inside evidence vault path",
                        });
                    }
                }
            }
            Component::CurDir => {}
            _ => {
                return Err(EvidenceError::PathSecurityViolation {
                    reason: "disallowed path component inside evidence vault",
                })
            }
        }
    }

    let canon_root = fs::canonicalize(root).map_err(|_| EvidenceError::IoFailure {
        operation: "canonicalize_root",
        reason: "failed canonicalizing evidence root",
    })?;
    if let Some(parent) = target.parent() {
        if parent.exists() {
            let canon_parent = fs::canonicalize(parent).map_err(|_| EvidenceError::IoFailure {
                operation: "canonicalize_parent",
                reason: "failed canonicalizing evidence parent directory",
            })?;
            if !canon_parent.starts_with(&canon_root) {
                return Err(EvidenceError::PathSecurityViolation {
                    reason: "resolved parent directory escaped evidence vault root",
                });
            }
        }
    }

    Ok(())
}

/// Opens an existing regular evidence file safely after rejecting symlinks and root escapes.
pub(crate) fn open_regular_file_within_root(root: &Path, target: &Path) -> EvidenceResult<File> {
    verify_within_root_no_symlinks(root, target)?;

    let meta = fs::symlink_metadata(target).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            EvidenceError::NotFound {
                entity: "EvidenceObject",
            }
        } else {
            EvidenceError::IoFailure {
                operation: "inspect_evidence_file",
                reason: "failed inspecting stored evidence file",
            }
        }
    })?;

    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(EvidenceError::PathSecurityViolation {
            reason: "stored evidence target must be a regular non-symlink file",
        });
    }

    let canon_root = fs::canonicalize(root).map_err(|_| EvidenceError::IoFailure {
        operation: "canonicalize_root",
        reason: "failed canonicalizing vault root",
    })?;
    let canon_target = fs::canonicalize(target).map_err(|_| EvidenceError::IoFailure {
        operation: "canonicalize_target",
        reason: "failed canonicalizing evidence object",
    })?;
    if !canon_target.starts_with(&canon_root) {
        return Err(EvidenceError::PathSecurityViolation {
            reason: "resolved evidence object escaped vault root",
        });
    }

    File::open(&canon_target).map_err(|_| EvidenceError::IoFailure {
        operation: "open_evidence_file",
        reason: "unable to open stored evidence object for reading",
    })
}

/// Validates an investigator-selected export destination (rejects traversal, symlinks, existing files).
pub(crate) fn validate_export_destination(dest: &Path) -> EvidenceResult<()> {
    validate_no_traversal(dest)?;

    let parent = dest.parent().ok_or(EvidenceError::PathSecurityViolation {
        reason: "export destination must have a valid parent directory",
    })?;
    let parent_meta = fs::symlink_metadata(parent).map_err(|_| EvidenceError::InvalidInput {
        field: "destination",
        reason: "export destination parent directory does not exist",
    })?;
    if parent_meta.file_type().is_symlink() || !parent_meta.is_dir() {
        return Err(EvidenceError::PathSecurityViolation {
            reason: "export destination parent must be a real non-symlink directory",
        });
    }

    match fs::symlink_metadata(dest) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(EvidenceError::PathSecurityViolation {
                    reason: "export destination cannot be a symbolic link",
                });
            }
            Err(EvidenceError::AlreadyExists {
                entity: "ExportDestination",
            })
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(EvidenceError::IoFailure {
            operation: "inspect_export_destination",
            reason: "failed checking export destination",
        }),
    }
}

/// RAII staging file that removes partial temporary data automatically if dropped uncommitted.
pub(crate) struct StagingFile {
    path: PathBuf,
    file: Option<File>,
}

impl StagingFile {
    pub(crate) fn create_exclusive(tmp_dir: &Path, label: &str) -> EvidenceResult<Self> {
        ensure_secure_dir(tmp_dir)?;
        let seq = STAGING_SEQ.fetch_add(1, Ordering::Relaxed);
        let name = format!(".staging_{label}_{}_{}.part", std::process::id(), seq);
        let path = tmp_dir.join(name);

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }

        let file = opts.open(&path).map_err(|_| EvidenceError::IoFailure {
            operation: "create_staging_file",
            reason: "unable to create exclusive staging file",
        })?;

        Ok(Self {
            path,
            file: Some(file),
        })
    }

    pub(crate) fn file_mut(&mut self) -> EvidenceResult<&mut File> {
        self.file.as_mut().ok_or(EvidenceError::IoFailure {
            operation: "staging_file_mut",
            reason: "staging file handle already consumed",
        })
    }

    /// Flushes, syncs, seals permissions, and atomically links into `dest` without overwriting.
    pub(crate) fn commit_exclusive(
        mut self,
        dest: &Path,
        readonly_mode: u32,
    ) -> EvidenceResult<()> {
        if let Some(mut f) = self.file.take() {
            use std::io::Write;
            f.flush().map_err(|_| EvidenceError::IoFailure {
                operation: "flush_staging",
                reason: "failed flushing staged evidence bytes",
            })?;
            f.sync_all().map_err(|_| EvidenceError::IoFailure {
                operation: "sync_staging",
                reason: "failed syncing staged evidence to disk",
            })?;
        }

        set_file_permissions(&self.path, readonly_mode)?;

        if let Err(err) = fs::hard_link(&self.path, dest) {
            return match err.kind() {
                std::io::ErrorKind::AlreadyExists => Err(EvidenceError::AlreadyExists {
                    entity: "EvidenceObject",
                }),
                _ => Err(EvidenceError::IoFailure {
                    operation: "commit_evidence_object",
                    reason: "atomic exclusive link into vault failed",
                }),
            };
        }

        let _ = fs::remove_file(&self.path);
        Ok(())
    }
}

impl Drop for StagingFile {
    fn drop(&mut self) {
        self.file.take();
        if self.path.exists() {
            let _ = fs::remove_file(&self.path);
        }
    }
}

pub(crate) fn set_dir_permissions(path: &Path) -> EvidenceResult<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = fs::Permissions::from_mode(0o750);
        fs::set_permissions(path, perms).map_err(|_| EvidenceError::IoFailure {
            operation: "set_dir_permissions",
            reason: "failed applying restrictive directory permissions",
        })?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

pub(crate) fn set_file_permissions(path: &Path, mode: u32) -> EvidenceResult<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = fs::Permissions::from_mode(mode);
        fs::set_permissions(path, perms).map_err(|_| EvidenceError::IoFailure {
            operation: "set_file_permissions",
            reason: "failed applying restrictive file permissions",
        })?;
    }
    #[cfg(not(unix))]
    {
        let mut perms = fs::metadata(path)
            .map_err(|_| EvidenceError::IoFailure {
                operation: "metadata_permissions",
                reason: "failed reading file metadata",
            })?
            .permissions();
        if mode & 0o200 == 0 {
            perms.set_readonly(true);
            fs::set_permissions(path, perms).map_err(|_| EvidenceError::IoFailure {
                operation: "set_readonly",
                reason: "failed setting read-only file attribute",
            })?;
        }
    }
    Ok(())
}

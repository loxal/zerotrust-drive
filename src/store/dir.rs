// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

//! A directory that stays the same one while zdrive works in it. Every access
//! goes through its open descriptor and never follows a symbolic link.

use std::ffi::{CString, OsStr, OsString};
use std::fs::{self, File};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Instant;

use crate::fault::{self, DurabilityEvent};

/// How a finished file reaches the disk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Sync {
    /// Nothing written later becomes durable before this. The caller syncs a
    /// directory afterwards, which makes both durable.
    Ordered,
    Durable,
}

pub(crate) fn sync_file(file: &File, how: Sync) -> io::Result<()> {
    let started = Instant::now();
    #[cfg(target_os = "macos")]
    if how == Sync::Ordered {
        // SAFETY: the descriptor is open for the whole call.
        if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_BARRIERFSYNC) } != -1 {
            crate::telemetry::duration("store.fsync", started.elapsed());
            return Ok(());
        }
        let error = io::Error::last_os_error();
        // An unsupported request has not tried to write anything, so a full
        // sync still reports every write error.
        if !matches!(
            error.raw_os_error(),
            Some(libc::ENOTSUP | libc::EINVAL | libc::ENOTTY)
        ) {
            return Err(error);
        }
    }
    let _ = how;
    file.sync_all()?;
    crate::telemetry::duration("store.fsync", started.elapsed());
    Ok(())
}

/// What identifies one version of a directory's contents.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Modified(i64, i64);

#[derive(Debug)]
pub(crate) struct Dir {
    file: File,
    path: PathBuf,
}

impl Dir {
    /// Opens `path`, which may itself be reached through symbolic links.
    pub(crate) fn open(path: &Path) -> io::Result<Self> {
        let file = File::open(path)?;
        if !file.metadata()?.is_dir() {
            return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
        }
        Ok(Self {
            file,
            path: path.to_owned(),
        })
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    fn openat(&self, name: &OsStr, flags: libc::c_int) -> io::Result<File> {
        let name = c_name(name)?;
        loop {
            // SAFETY: `name` is a valid C string, the directory descriptor is
            // open, and the new descriptor belongs to nobody else.
            let fd = unsafe {
                libc::openat(
                    self.file.as_raw_fd(),
                    name.as_ptr(),
                    flags | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    0o600 as libc::c_uint,
                )
            };
            if fd >= 0 {
                // SAFETY: see above.
                return Ok(unsafe { File::from_raw_fd(fd) });
            }
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
    }

    pub(crate) fn subdir(&self, name: &str) -> io::Result<Self> {
        Ok(Self {
            file: self.openat(name.as_ref(), libc::O_RDONLY | libc::O_DIRECTORY)?,
            path: self.path.join(name),
        })
    }

    /// `None` if there is nothing of that name.
    pub(crate) fn existing_subdir(&self, name: &str) -> io::Result<Option<Self>> {
        match self.subdir(name) {
            Ok(dir) => Ok(Some(dir)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Creates a directory that must not exist. The caller syncs `self`.
    pub(crate) fn create_subdir(&self, name: &str) -> io::Result<Self> {
        let c = c_name(name.as_ref())?;
        // SAFETY: `c` is a valid C string and the descriptor is open.
        check(unsafe { libc::mkdirat(self.file.as_raw_fd(), c.as_ptr(), 0o700) })?;
        self.subdir(name)
    }

    pub(crate) fn open_file(&self, name: &str) -> io::Result<File> {
        // Without O_NONBLOCK a named pipe would block here for ever.
        let file = self.openat(name.as_ref(), libc::O_RDONLY | libc::O_NONBLOCK)?;
        if !file.metadata()?.is_file() {
            return Err(super::io_invalid(format!(
                "{} is not a regular file",
                self.path.join(name).display()
            )));
        }
        Ok(file)
    }

    /// Creates a file that must not exist.
    pub(crate) fn create_file(&self, name: &str) -> io::Result<File> {
        self.openat(name.as_ref(), libc::O_RDWR | libc::O_CREAT | libc::O_EXCL)
    }

    /// The size of a regular file.
    pub(crate) fn file_len(&self, name: &str) -> io::Result<u64> {
        let c = c_name(name.as_ref())?;
        let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: all pointers are valid for the call.
        check(unsafe {
            libc::fstatat(
                self.file.as_raw_fd(),
                c.as_ptr(),
                stat.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        })?;
        // SAFETY: a successful call has filled the structure.
        let stat = unsafe { stat.assume_init() };
        if stat.st_mode & libc::S_IFMT != libc::S_IFREG {
            return Err(super::io_invalid(format!(
                "{} is not a regular file",
                self.path.join(name).display()
            )));
        }
        Ok(stat.st_size as u64)
    }

    pub(crate) fn rename(&self, from: &str, to: &Self, name: &str) -> io::Result<()> {
        let (from, name) = (c_name(from.as_ref())?, c_name(name.as_ref())?);
        // SAFETY: both names are valid C strings and both descriptors are open.
        check(unsafe {
            libc::renameat(
                self.file.as_raw_fd(),
                from.as_ptr(),
                to.file.as_raw_fd(),
                name.as_ptr(),
            )
        })
    }

    pub(crate) fn remove_file(&self, name: &str) -> io::Result<()> {
        self.unlinkat(name, 0)
    }

    pub(crate) fn remove_subdir(&self, name: &str) -> io::Result<()> {
        self.unlinkat(name, libc::AT_REMOVEDIR)
    }

    fn unlinkat(&self, name: &str, flags: libc::c_int) -> io::Result<()> {
        let name = c_name(name.as_ref())?;
        // SAFETY: `name` is a valid C string and the descriptor is open.
        check(unsafe { libc::unlinkat(self.file.as_raw_fd(), name.as_ptr(), flags) })
    }

    /// All names, without an order.
    pub(crate) fn names(&self) -> io::Result<Vec<OsString>> {
        let names = fs::read_dir(&self.path)?
            .map(|entry| Ok(entry?.file_name()))
            .collect::<io::Result<_>>()?;
        // The list came through the path. It counts only if that still leads
        // to this directory.
        self.check_in_place()?;
        Ok(names)
    }

    /// Fails if the path now leads to another directory.
    pub(crate) fn check_in_place(&self) -> io::Result<()> {
        let (here, there) = (self.file.metadata()?, fs::metadata(&self.path));
        if there.is_ok_and(|there| (there.dev(), there.ino()) == (here.dev(), here.ino())) {
            return Ok(());
        }
        Err(io::Error::other(format!(
            "{} was moved or replaced while zdrive was using it",
            self.path.display()
        )))
    }

    pub(crate) fn modified(&self) -> io::Result<Modified> {
        let metadata = self.file.metadata()?;
        Ok(Modified(metadata.mtime(), metadata.mtime_nsec()))
    }

    pub(crate) fn sync(&self) -> io::Result<()> {
        sync_file(&self.file, Sync::Durable)?;
        let name = self.path.file_name().unwrap_or_default();
        fault::checkpoint(DurabilityEvent::DirectorySync, &name.to_string_lossy())
    }
}

fn c_name(name: &OsStr) -> io::Result<CString> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.contains(&b'/') || bytes == b"." || bytes == b".." {
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    }
    CString::new(bytes).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))
}

fn check(result: libc::c_int) -> io::Result<()> {
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

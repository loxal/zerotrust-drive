// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

//! What a mount needs on macOS: fuser mounts through macFUSE's FSKit module,
//! which needs macOS 27 and macFUSE 5.5.0 and no kernel extension. Older
//! versions are refused before a mount with the fix. Whether the module is
//! enabled is known only to macOS: nothing lists it, so only a mount can tell.

use std::io;
use std::path::Path;

use crate::refusal::{Class, Failure};

pub(crate) type Version = (u32, u32, u32);

pub(crate) const BUNDLE: &str = "/Library/Filesystems/macfuse.fs";
const MIN_MACOS: Version = (27, 0, 0);
const MIN_MACFUSE: Version = (5, 5, 0);
const REQUIREMENT: &str = "zdrive mounts need macOS 27 or later and macFUSE 5.5.0 or later";
const INSTALL: &str = "run `brew install --cask macfuse`";
/// Where macFUSE's FSKit module is enabled.
pub(crate) const ENABLE: &str = "enable macFUSE in System Settings > General > Login Items & Extensions > File System Extensions";

/// The installed macFUSE at a bundle path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Installed {
    Missing,
    /// Installed, but its `Info.plist` names no version.
    Unknown,
    Version(Version),
}

/// The macFUSE installed at `bundle`.
pub(crate) fn installed(bundle: &Path) -> Installed {
    if !bundle.is_dir() {
        return Installed::Missing;
    }
    std::fs::read_to_string(bundle.join("Contents/Info.plist"))
        .ok()
        .and_then(|plist| bundle_version(&plist))
        .map_or(Installed::Unknown, Installed::Version)
}

/// Why this Mac cannot mount a drive, and the fix. A version that cannot be
/// read is left to fuser, which checks both again when it mounts.
pub(crate) fn problem(macos: Option<Version>, macfuse: Installed) -> Option<String> {
    if let Some(version) = macos.filter(|version| *version < MIN_MACOS) {
        return Some(format!(
            "macOS {} is too old: {REQUIREMENT}; update macOS, then {INSTALL} and {ENABLE}",
            show(version)
        ));
    }
    let found = match macfuse {
        Installed::Missing => "macFUSE is not installed".to_string(),
        Installed::Version(version) if version < MIN_MACFUSE => {
            format!("macFUSE {} is too old", show(version))
        }
        Installed::Unknown | Installed::Version(_) => return None,
    };
    Some(format!("{found}: {REQUIREMENT}; {INSTALL}, then {ENABLE}"))
}

/// Refuses a mount this Mac cannot serve. Linux needs no check: the mount
/// names what is missing.
pub(crate) fn require() -> Result<(), Failure> {
    if !cfg!(target_os = "macos") {
        return Ok(());
    }
    match problem(macos_version(), installed(Path::new(BUNDLE))) {
        Some(problem) => Err(Failure::refused(Class::Backend, problem)),
        None => Ok(()),
    }
}

/// `error` of a mount, naming on macOS where the module is enabled: that it is
/// not is the usual cause, and macOS seldom says so.
pub(crate) fn explain(error: io::Error, macos: bool) -> io::Error {
    let message = error.to_string();
    if !macos || message.contains("System Settings") {
        return error;
    }
    io::Error::new(error.kind(), format!("{message}; {ENABLE}"))
}

pub(crate) fn show((major, minor, patch): Version) -> String {
    format!("{major}.{minor}.{patch}")
}

/// The `CFBundleShortVersionString` of macFUSE's `Info.plist`.
fn bundle_version(plist: &str) -> Option<Version> {
    let after_key = plist
        .split("<key>CFBundleShortVersionString</key>")
        .nth(1)?;
    let value = after_key
        .trim_start()
        .strip_prefix("<string>")?
        .split("</string>")
        .next()?;
    parse_version(value)
}

/// `5.4.0`, `27.0` or `5.5.0-beta1` as a comparable triple.
fn parse_version(text: &str) -> Option<Version> {
    let mut parts = text
        .trim()
        .split(['.', '-', ' '])
        .map(|part| part.parse::<u32>());
    let major = parts.next()?.ok()?;
    let minor = parts.next().unwrap_or(Ok(0)).ok()?;
    let patch = parts.next().map_or(Some(0), Result::ok).unwrap_or(0);
    Some((major, minor, patch))
}

#[cfg(target_os = "macos")]
pub(crate) fn macos_version() -> Option<Version> {
    let mut version = [0u8; 32];
    let mut len = version.len();
    // SAFETY: the name is NUL-terminated and the kernel writes at most `len`
    // bytes to `version`.
    let result = unsafe {
        libc::sysctlbyname(
            c"kern.osproductversion".as_ptr(),
            version.as_mut_ptr().cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if result != 0 {
        return None;
    }
    let version = std::ffi::CStr::from_bytes_until_nul(&version).ok()?;
    parse_version(version.to_str().ok()?)
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn macos_version() -> Option<Version> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_compare_as_triples() {
        let info =
            "<dict>\n\t<key>CFBundleShortVersionString</key>\n\t<string>5.4.0</string>\n</dict>";
        assert_eq!(bundle_version(info), Some((5, 4, 0)));
        assert!(bundle_version(info).unwrap() < MIN_MACFUSE);
        assert_eq!(parse_version("5.5"), Some((5, 5, 0)));
        assert_eq!(parse_version("5.5.0-beta1"), Some((5, 5, 0)));
        assert_eq!(parse_version("5.10.2"), Some((5, 10, 2)));
        assert!(parse_version("5.10.2").unwrap() > MIN_MACFUSE);
        assert_eq!(parse_version("five"), None);
        assert_eq!(bundle_version("<dict></dict>"), None);
    }

    #[test]
    fn a_mac_that_cannot_mount_is_told_the_versions_and_the_fix() {
        let current = Installed::Version((5, 5, 0));
        let refused = [
            (Some((26, 4, 0)), current, "macOS 26.4.0 is too old"),
            (
                Some((26, 4, 0)),
                Installed::Missing,
                "macOS 26.4.0 is too old",
            ),
            (
                Some((27, 3, 1)),
                Installed::Missing,
                "macFUSE is not installed",
            ),
            (
                Some((27, 0, 0)),
                Installed::Version((5, 4, 9)),
                "macFUSE 5.4.9 is too old",
            ),
            (None, Installed::Missing, "macFUSE is not installed"),
        ];
        for (macos, macfuse, found) in refused {
            let message = problem(macos, macfuse).unwrap();
            assert!(message.starts_with(found), "{message}");
            for part in [
                "macOS 27 or later",
                "macFUSE 5.5.0 or later",
                "`brew install --cask macfuse`",
                "System Settings > General > Login Items & Extensions > File System Extensions",
            ] {
                assert!(message.contains(part), "{part:?} is not in {message:?}");
            }
        }
        for (macos, macfuse) in [
            (Some((27, 0, 0)), current),
            (Some((28, 1, 0)), Installed::Version((6, 0, 0))),
            (Some((27, 0, 0)), Installed::Unknown),
            (None, current),
        ] {
            assert_eq!(problem(macos, macfuse), None);
        }
    }

    #[test]
    fn a_failed_mount_names_the_setting_once() {
        let failed = || io::Error::other("MFMount() failed");
        let explained = explain(failed(), true).to_string();
        assert_eq!(explained, format!("MFMount() failed; {ENABLE}"));
        let again = explain(io::Error::other(explained.clone()), true);
        assert_eq!(again.to_string(), explained);
        assert_eq!(explain(failed(), false).to_string(), "MFMount() failed");
    }
}

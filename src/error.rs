//! Distinct internal error kinds; user-facing text never includes plaintext or secrets.

use std::fmt;
use std::io;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    /// Input is not a decodable JPEG or has unsupported dimensions.
    MalformedImage,
    /// No VeilCrypt bootstrap could be recovered from the image.
    BootstrapMissing,
    /// Bootstrap or frame was found but could not be corrected / CRC mismatch.
    UncorrectableSignal,
    /// Unknown format or algorithm identifiers.
    UnsupportedVersion,
    /// Invalid parameters, lengths, or capacity exceeded.
    InvalidParameters,
    /// Capacity of the image at this profile is insufficient.
    Capacity,
    /// Key file malformed, wrong type, or wrong key for this payload.
    BadKey,
    /// AEAD authentication failed (wrong passphrase, wrong key, or damaged data).
    Authentication,
    /// Filesystem errors (including refusing to overwrite).
    Io,
    /// Unexpected internal condition; a bug, not a user input problem.
    Internal,
}

impl fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            ErrorKind::MalformedImage => "malformed image",
            ErrorKind::BootstrapMissing => "bootstrap missing",
            ErrorKind::UncorrectableSignal => "uncorrectable signal",
            ErrorKind::UnsupportedVersion => "unsupported version",
            ErrorKind::InvalidParameters => "invalid parameters",
            ErrorKind::Capacity => "insufficient capacity",
            ErrorKind::BadKey => "key error",
            ErrorKind::Authentication => "authentication failed",
            ErrorKind::Io => "io error",
            ErrorKind::Internal => "internal error",
        };
        f.write_str(s)
    }
}

#[derive(Debug, Clone)]
pub struct Error {
    pub kind: ErrorKind,
    pub detail: String,
}

impl Error {
    pub fn new(kind: ErrorKind, detail: impl Into<String>) -> Self {
        Error { kind, detail: detail.into() }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.kind, self.detail)
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::new(ErrorKind::Io, e.to_string())
    }
}

pub type Result<T> = std::result::Result<T, Error>;

/// Process exit codes (stable contract for scripts).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum ExitCode {
    Ok = 0,
    Usage = 1,
    RecoveryFailure = 2,
    Credentials = 3,
    Capacity = 4,
    Io = 5,
    Internal = 6,
}

impl ExitCode {
    pub fn for_kind(k: ErrorKind) -> ExitCode {
        match k {
            ErrorKind::MalformedImage | ErrorKind::BootstrapMissing | ErrorKind::UncorrectableSignal => {
                ExitCode::RecoveryFailure
            }
            ErrorKind::UnsupportedVersion => ExitCode::RecoveryFailure,
            ErrorKind::BadKey | ErrorKind::Authentication => ExitCode::Credentials,
            ErrorKind::Capacity => ExitCode::Capacity,
            ErrorKind::InvalidParameters => ExitCode::Usage,
            ErrorKind::Io => ExitCode::Io,
            ErrorKind::Internal => ExitCode::Internal,
        }
    }
}

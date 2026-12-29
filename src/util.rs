//! Safe file handling: no silent overwrites, restrictive private-key permissions,
//! and passphrase input from a file descriptor (never argv/env).

use crate::error::{Error, ErrorKind, Result};
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::path::Path;
use zeroize::Zeroizing;

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

pub fn read_file(path: &Path) -> Result<Vec<u8>> {
    fs::read(path).map_err(|e| Error::new(ErrorKind::Io, format!("{}: {e}", path.display())))
}

/// Create `path`; fail if it exists unless `force`. Private files get mode 0600.
pub fn write_new(path: &Path, data: &[u8], private: bool, force: bool) -> Result<()> {
    if force && path.exists() {
        fs::write(path, data).map_err(|e| Error::new(ErrorKind::Io, format!("{}: {e}", path.display())))?;
        #[cfg(unix)]
        if private {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))
                .map_err(|e| Error::new(ErrorKind::Io, format!("{}: {e}", path.display())))?;
        }
        return Ok(());
    }
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        if private {
            opts.mode(0o600);
        } else {
            opts.mode(0o644);
        }
    }
    let mut f: File = opts
        .open(path)
        .map_err(|e| Error::new(ErrorKind::Io, if e.kind() == std::io::ErrorKind::AlreadyExists { format!("{}: already exists (use --force to overwrite)", path.display()) } else { format!("{}: {e}", path.display()) }))?;
    use std::io::Write;
    f.write_all(data).and_then(|_| f.sync_all()).map_err(|e| Error::new(ErrorKind::Io, format!("{}: {e}", path.display())))?;
    Ok(())
}

/// Read one line (without the trailing newline) from an inherited file descriptor.
pub fn read_passphrase_fd(fd: i32) -> Result<Zeroizing<Vec<u8>>> {
    use std::os::unix::io::{FromRawFd, IntoRawFd};
    // Safety: the caller owns the descriptor; we only read and do not close it.
    let mut f = unsafe { File::from_raw_fd(fd) };
    let mut buf = Zeroizing::new(Vec::new());
    let mut byte = [0u8; 1];
    loop {
        match f.read(&mut byte) {
            Ok(0) => break,
            Ok(_) => {
                if byte[0] == b'\n' {
                    break;
                }
                buf.push(byte[0]);
                if buf.len() > 4096 {
                    return Err(Error::new(ErrorKind::InvalidParameters, "passphrase input too long"));
                }
            }
            Err(e) => return Err(Error::new(ErrorKind::Io, format!("passphrase fd {fd}: {e}"))),
        }
    }
    let _ = f.into_raw_fd(); // do not close the inherited descriptor
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    if buf.is_empty() {
        return Err(Error::new(ErrorKind::InvalidParameters, "empty passphrase"));
    }
    Ok(buf)
}

/// Passphrase entry: no-echo prompt when stdin is a terminal (with confirmation
/// when `confirm`), otherwise one line read from stdin / the inherited fd.
/// Passing the passphrase as an argument or environment variable is never needed.
pub fn prompt_passphrase(confirm: bool) -> Result<Zeroizing<Vec<u8>>> {
    use std::io::IsTerminal;
    if !std::io::stdin().is_terminal() {
        return read_passphrase_fd(0);
    }
    let p = Zeroizing::new(
        rpassword::prompt_password("Passphrase: ").map_err(|e| Error::new(ErrorKind::Io, format!("prompt: {e}")))?.into_bytes(),
    );
    if confirm {
        let p2 = Zeroizing::new(
            rpassword::prompt_password("Confirm passphrase: ").map_err(|e| Error::new(ErrorKind::Io, format!("prompt: {e}")))?.into_bytes(),
        );
        if p.as_slice() != p2.as_slice() {
            return Err(Error::new(ErrorKind::InvalidParameters, "passphrases do not match"));
        }
    }
    Ok(p)
}

pub fn read_message(path: Option<&Path>) -> Result<Vec<u8>> {
    match path {
        Some(p) => read_file(p),
        None => {
            let mut buf = Vec::new();
            std::io::stdin().read_to_end(&mut buf).map_err(|e| Error::new(ErrorKind::Io, format!("stdin: {e}")))?;
            Ok(buf)
        }
    }
}

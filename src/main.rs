//! Cryptwell CLI: keygen | embed | extract | inspect
//!
//! Exit codes: 0 ok, 1 usage/parameters, 2 recovery failure, 3 credentials,
//! 4 capacity, 5 I/O, 6 internal.

use clap::{Parser, Subcommand, ValueEnum};
use cryptwell::error::{Error, ErrorKind, ExitCode};
use cryptwell::frame::Profile;
use cryptwell::keys::{self, KeyKind};
use cryptwell::util;
use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode as ProcessExit;

#[derive(Parser)]
#[command(name = "cryptwell", version, about = "Carry an encrypted note inside a JPEG image", long_about = None)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Copy, Clone, PartialEq, Eq, ValueEnum)]
enum ProfileArg {
    /// Base QIM step 64, 2x chip repetition: higher capacity.
    Balanced,
    /// Base QIM step 96, 4x chip repetition: lower capacity, more resilient.
    Robust,
}

impl From<ProfileArg> for Profile {
    fn from(p: ProfileArg) -> Profile {
        match p {
            ProfileArg::Balanced => Profile::BALANCED,
            ProfileArg::Robust => Profile::ROBUST,
        }
    }
}

#[derive(Subcommand)]
enum Cmd {
    /// Create an ML-KEM-768 key pair: <out> (private, mode 0600) and <out>.pub
    Keygen {
        /// Private key file to create
        #[arg(long)]
        out: PathBuf,
        /// Overwrite existing files
        #[arg(long)]
        force: bool,
    },
    /// Encrypt a UTF-8 note into a JPEG for the sender and the receiver
    Embed {
        /// Source image (JPEG, PNG or WebP)
        #[arg(long)]
        input: PathBuf,
        /// Output JPEG (must not exist unless --force)
        #[arg(long)]
        output: PathBuf,
        /// Sender's public key file
        #[arg(long)]
        sender_pub: PathBuf,
        /// Receiver's public key file
        #[arg(long)]
        receiver_pub: PathBuf,
        /// Read the message from this file (UTF-8) instead of stdin
        #[arg(long)]
        message_file: Option<PathBuf>,
        /// Read the passphrase (one line) from this inherited file descriptor instead of prompting (without it, stdin is used when it is not a terminal)
        #[arg(long)]
        passphrase_fd: Option<i32>,
        #[arg(long, value_enum, default_value_t = ProfileArg::Balanced)]
        profile: ProfileArg,
        #[arg(long)]
        force: bool,
    },
    /// Recover the note using either recipient's private key and the passphrase
    Extract {
        /// Carrier JPEG
        #[arg(long)]
        input: PathBuf,
        /// Private key file (sender's or receiver's)
        #[arg(long)]
        key: PathBuf,
        /// Write the note here instead of stdout (file must not exist unless --force)
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        passphrase_fd: Option<i32>,
        #[arg(long)]
        force: bool,
    },
    /// Report dimensions and capacity; never decrypts or prints plaintext
    Inspect {
        #[arg(long)]
        input: PathBuf,
    },
}

fn load_key(path: &PathBuf, want: KeyKind) -> Result<Vec<u8>, Error> {
    let data = util::read_file(path)?;
    let (kind, key) = keys::parse(&data)?;
    if kind != want {
        return Err(Error::new(ErrorKind::BadKey, format!("{} is not a {} key file", path.display(), if want == KeyKind::Private { "private" } else { "public" })));
    }
    Ok(key)
}

fn run(cli: Cli) -> Result<(), Error> {
    match cli.cmd {
        Cmd::Keygen { out, force } => {
            let kp = keys::generate()?;
            let pub_path = {
                let mut p = out.clone().into_os_string();
                p.push(".pub");
                PathBuf::from(p)
            };
            if !force && (out.exists() || pub_path.exists()) {
                return Err(Error::new(ErrorKind::Io, "key file already exists (use --force to overwrite)"));
            }
            util::write_new(&out, &keys::serialize(KeyKind::Private, &kp.private), true, force)?;
            util::write_new(&pub_path, &keys::serialize(KeyKind::Public, &kp.public), false, force)?;
            println!("private key: {}", out.display());
            println!("public key:  {}", pub_path.display());
            println!("fingerprint: {}", keys::fingerprint(&kp.public));
            eprintln!("Keep the private key file private; share only the .pub file.");
        }
        Cmd::Embed { input, output, sender_pub, receiver_pub, message_file, passphrase_fd, profile, force } => {
            let sender = load_key(&sender_pub, KeyKind::Public)?;
            let receiver = load_key(&receiver_pub, KeyKind::Public)?;
            let message = util::read_message(message_file.as_deref())?;
            if message.is_empty() {
                return Err(Error::new(ErrorKind::InvalidParameters, "message is empty"));
            }
            let passphrase = match passphrase_fd {
                Some(fd) => util::read_passphrase_fd(fd)?,
                None => util::prompt_passphrase(true)?,
            };
            let source = util::read_file(&input)?;
            let profile: Profile = profile.into();
            let jpeg = cryptwell::embed(&source, &message, &passphrase, &sender, &receiver, profile)?;
            if output.exists() && !force {
                return Err(Error::new(ErrorKind::Io, format!("{}: already exists (use --force to overwrite)", output.display())));
            }
            util::write_new(&output, &jpeg, false, force)?;
            eprintln!("embedded {} message bytes into {} (profile: {}, verified by read-back)", message.len(), output.display(), profile.name);
            eprintln!("Recovery is measured for JPEG recompression, resizing, cropping, rotation and common filters; see docs/MEASUREMENTS.md.");
        }
        Cmd::Extract { input, key, out, passphrase_fd, force } => {
            let private = load_key(&key, KeyKind::Private)?;
            let passphrase = match passphrase_fd {
                Some(fd) => util::read_passphrase_fd(fd)?,
                None => util::prompt_passphrase(false)?,
            };
            let jpeg = util::read_file(&input)?;
            let message = cryptwell::extract(&jpeg, &passphrase, &private)?;
            match out {
                Some(path) => {
                    if path.exists() && !force {
                        return Err(Error::new(ErrorKind::Io, format!("{}: already exists (use --force to overwrite)", path.display())));
                    }
                    util::write_new(&path, &message, false, force)?;
                    eprintln!("wrote {} bytes to {}", message.len(), path.display());
                }
                None => {
                    let mut stdout = std::io::stdout().lock();
                    stdout.write_all(&message).and_then(|_| stdout.flush()).map_err(|e| Error::new(ErrorKind::Io, e.to_string()))?;
                }
            }
        }
        Cmd::Inspect { input } => {
            let jpeg = util::read_file(&input)?;
            let r = cryptwell::inspect(&jpeg)?;
            println!("image: {}x{} ({} full 8x8 luma blocks)", r.width, r.height, r.blocks);
            println!("payload positions: {}", r.payload_positions);
            println!("capacity (balanced): up to {} compressed message bytes", r.capacity_balanced);
            println!("capacity (robust):   up to {} compressed message bytes", r.capacity_robust);
            match r.bootstrap {
                Some(b) => println!("cryptwell bootstrap: present (format 2, profile {}, grid {}x{} blocks, frame {} bytes)", Profile::from_id(b.profile)?.name, b.blocks_w, b.blocks_h, b.frame_len),
                None => println!("cryptwell bootstrap: not detected"),
            }
        }
    }
    Ok(())
}

fn main() -> ProcessExit {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ProcessExit::SUCCESS,
        Err(e) => {
            let code = ExitCode::for_kind(e.kind);
            eprintln!("cryptwell: {e}");
            ProcessExit::from(code as u8)
        }
    }
}

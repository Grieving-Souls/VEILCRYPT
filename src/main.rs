// VeilCrypt CLI: keygen | embed | extract | inspect
//
// Exit codes: 0 ok, 1 usage/parameters, 2 recovery failure, 3 credentials,
// 4 capacity, 5 I/O, 6 internal.

use clap::{Parser, Subcommand, ValueEnum};
use veilcrypt::error::{Error, ErrorKind, ExitCode};
use veilcrypt::frame::Profile;
use veilcrypt::OutputFormat;
use veilcrypt::keys::{self, KeyKind};
use veilcrypt::util;
use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode as ProcessExit;

#[derive(Parser)]
#[command(name = "cry", version, about = "Carry an encrypted note inside a JPEG or PNG image with no visible change", long_about = None)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Copy, Clone, PartialEq, Eq, ValueEnum)]
enum ProfileArg {
    /// Perceptually gated: chips only where the image's own texture masks them; flat images may be refused.
    Invisible,
    /// Every position carries a chip (visible in flat areas): for documents, screenshots and flat images.
    Strong,
    /// Higher redundancy for lossy messaging-app transcodes; recovery is not guaranteed.
    Whatsapp,
}

impl From<ProfileArg> for Profile {
    fn from(p: ProfileArg) -> Profile {
        match p {
            ProfileArg::Invisible => Profile::INVISIBLE,
            ProfileArg::Strong => Profile::STRONG,
            ProfileArg::Whatsapp => Profile::WHATSAPP,
        }
    }
}

#[derive(Copy, Clone, PartialEq, Eq, ValueEnum)]
enum FormatArg {
    /// Lossy JPEG at quality 97: small files.
    Jpg,
    /// Lossless PNG: no encoding loss at all.
    Png,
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
    /// Encrypt a UTF-8 note into an image for the sender and the receiver
    Embed {
        /// Source image (JPEG, PNG or WebP)
        #[arg(long)]
        input: PathBuf,
        /// Output image (must not exist unless --force)
        #[arg(long)]
        output: PathBuf,
        /// Sender's private key file (the sender's copy of the key is derived from it)
        #[arg(long)]
        sender_key: PathBuf,
        /// Receiver's public key file
        #[arg(long)]
        receiver_pub: PathBuf,
        /// Read the message from this file (UTF-8) instead of stdin
        #[arg(long)]
        message_file: Option<PathBuf>,
        /// Read the passphrase (one line) from this inherited file descriptor instead of prompting (without it, stdin is used when it is not a terminal)
        #[arg(long)]
        passphrase_fd: Option<i32>,
        #[arg(long, value_enum, default_value_t = ProfileArg::Invisible)]
        profile: ProfileArg,
        /// Output container (default: lossless PNG; use jpg for a smaller carrier)
        #[arg(long, value_enum)]
        format: Option<FormatArg>,
        #[arg(long)]
        force: bool,
    },
    /// Recover the note using either recipient's private key and the passphrase
    Extract {
        /// Carrier image (JPEG or PNG)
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
    let data = zeroize::Zeroizing::new(util::read_file(path)?);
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
        Cmd::Embed { input, output, sender_key, receiver_pub, message_file, passphrase_fd, profile, format, force } => {
            let sender = zeroize::Zeroizing::new(load_key(&sender_key, KeyKind::Private)?);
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
            let format = match format {
                Some(f) => match f {
                    FormatArg::Jpg => OutputFormat::Jpeg,
                    FormatArg::Png => OutputFormat::Png,
                },
                // Default to PNG so embedding does not introduce another lossy JPEG
                // generation. Use --format jpg only when a smaller carrier is needed.
                None => OutputFormat::Png,
            };
            let image = veilcrypt::embed(&source, &message, &passphrase, &sender, &receiver, profile, format)?;
            if output.exists() && !force {
                return Err(Error::new(ErrorKind::Io, format!("{}: already exists (use --force to overwrite)", output.display())));
            }
            util::write_new(&output, &image, false, force)?;
            eprintln!("embedded {} message bytes into {} (profile: {}, {:?}, verified by read-back)", message.len(), output.display(), profile.name, format);
            eprintln!("Recovery is measured for JPEG recompression, resizing, cropping, rotation and common filters; see docs/MEASUREMENTS.md.");
        }
        Cmd::Extract { input, key, out, passphrase_fd, force } => {
            let private = zeroize::Zeroizing::new(load_key(&key, KeyKind::Private)?);
            let passphrase = match passphrase_fd {
                Some(fd) => util::read_passphrase_fd(fd)?,
                None => util::prompt_passphrase(false)?,
            };
            let image = util::read_file(&input)?;
            let message = veilcrypt::extract(&image, &passphrase, &private)?;
            match out {
                Some(path) => {
                    if path.exists() && !force {
                        return Err(Error::new(ErrorKind::Io, format!("{}: already exists (use --force to overwrite)", path.display())));
                    }
                    util::write_new(&path, &message, true, force)?;
                    eprintln!("wrote {} bytes to {}", message.len(), path.display());
                }
                None => {
                    let mut stdout = std::io::stdout().lock();
                    stdout.write_all(&message).and_then(|_| stdout.flush()).map_err(|e| Error::new(ErrorKind::Io, e.to_string()))?;
                }
            }
        }
        Cmd::Inspect { input } => {
            let image = util::read_file(&input)?;
            let r = veilcrypt::inspect(&image)?;
            println!("image: {}x{} ({} full 8x8 luma blocks)", r.width, r.height, r.blocks);
            println!("payload positions: {} ({:.0}% pass the perceptual gate)", r.payload_positions, 100.0 * r.usable_fraction);
            println!("capacity (invisible): up to {} compressed message bytes", r.capacity_invisible);
            println!("capacity (strong):    up to {} compressed message bytes", r.capacity_strong);
            println!("capacity (whatsapp):  up to {} compressed message bytes", r.capacity_whatsapp);
            println!("WhatsApp mode is experimental; sending as a document avoids WhatsApp photo recompression.");
            match r.bootstrap {
                Some(b) => println!("veilcrypt bootstrap: present (format 3, profile {}, grid {}x{} blocks, frame {} bytes)", Profile::from_id(b.profile)?.name, b.blocks_w, b.blocks_h, b.frame_len),
                None => println!("veilcrypt bootstrap: not detected"),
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
            eprintln!("veilcrypt: {e}");
            ProcessExit::from(code as u8)
        }
    }
}

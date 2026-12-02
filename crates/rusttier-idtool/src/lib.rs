use std::error::Error;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use rusttier::Identity;
use tempfile::NamedTempFile;

mod world;

#[derive(Parser)]
#[command(version, about)]
struct Options {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Generate a private identity and its optional public file.
    Generate {
        secret: Option<PathBuf>,
        #[arg(requires = "secret")]
        public: Option<PathBuf>,
        #[arg(requires = "public")]
        prefix: Option<String>,
    },
    /// Validate an identity's public key and node address.
    Validate { identity: OsString },
    /// Export the public portion of an identity.
    #[command(name = "getpublic")]
    GetPublic { identity: OsString },
    /// Sign a file with a private identity and print the hexadecimal signature.
    Sign { identity: OsString, file: PathBuf },
    /// Verify a file and signature using a public or private identity.
    Verify {
        identity: OsString,
        file: PathBuf,
        signature: OsString,
    },
    /// Print a Moon template and its new signing key.
    #[command(name = "initmoon")]
    InitMoon { identity: OsString },
    /// Sign a Moon or Planet template and write its world file.
    #[command(name = "genmoon")]
    GenMoon { json: PathBuf },
}

/// Run the identity tool with an argument list that starts with the program name.
pub fn run_from(args: impl IntoIterator<Item = OsString>) -> ExitCode {
    match run(Options::parse_from(args).command, &mut io::stdout().lock()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("rusttier-idtool: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run(command: Command, out: &mut impl Write) -> Result<(), Box<dyn Error>> {
    match command {
        Command::Generate {
            secret,
            public,
            prefix,
        } => {
            if let Some(path) = &secret {
                check_destination(path)?;
            }
            if let Some(path) = &public {
                if secret.as_ref() == Some(path) {
                    return Err("public and private identity files need different paths".into());
                }
                check_destination(path)?;
            }
            let identity = Identity::generate(prefix.as_deref())?;
            let private = identity.secret_string()?;
            if let Some(secret_path) = secret {
                let staged_private = stage(&secret_path, private.as_bytes())?;
                let staged_public = public
                    .as_ref()
                    .map(|path| {
                        let public = identity.public_string()?;
                        Ok::<_, Box<dyn Error>>(stage(path, public.as_bytes())?)
                    })
                    .transpose()?;
                publish(staged_private, &secret_path)?;
                if let Some((public_path, staged)) = public.as_ref().zip(staged_public) {
                    publish(staged, public_path)?;
                }
                writeln!(out, "{} written", secret_path.display())?;
                if let Some(public_path) = public {
                    writeln!(out, "{} written", public_path.display())?;
                }
            } else {
                out.write_all(private.as_bytes())?;
            }
        }
        Command::Validate { identity } => {
            let identity = load_identity(&identity)?;
            if !identity.validate()? {
                return Err("identity failed validation".into());
            }
            writeln!(out, "{} is a valid identity", identity.address())?;
        }
        Command::GetPublic { identity } => {
            out.write_all(load_identity(&identity)?.public_string()?.as_bytes())?;
        }
        Command::Sign { identity, file } => {
            let identity = load_identity(&identity)?;
            if !identity.has_private_key() {
                return Err("signing requires a private identity".into());
            }
            let signature = identity.sign(&fs::read(file)?)?;
            out.write_all(hex::encode(signature).as_bytes())?;
        }
        Command::Verify {
            identity,
            file,
            signature,
        } => {
            let identity = load_identity(&identity)?;
            let signature = load_signature(&signature)?;
            if !identity.verify(&fs::read(&file)?, &signature)? {
                return Err("signature check failed".into());
            }
            writeln!(out, "{} signature valid", file.display())?;
        }
        Command::InitMoon { identity } => world::init_moon(&load_identity(&identity)?, out)?,
        Command::GenMoon { json } => world::generate(&json, out)?,
    }
    Ok(())
}

fn load_identity(input: &OsStr) -> Result<Identity, Box<dyn Error>> {
    if let Some(text) = input
        .to_str()
        .filter(|text| text.len() > 32 && text.as_bytes()[10] == b':')
    {
        return Ok(text.parse()?);
    }
    let text = fs::read_to_string(Path::new(input))?;
    Ok(text.parse()?)
}

fn load_signature(input: &OsStr) -> Result<Vec<u8>, Box<dyn Error>> {
    let text = match fs::read_to_string(Path::new(input)) {
        Ok(text) => text,
        Err(error) if error.kind() == io::ErrorKind::NotFound => input
            .to_str()
            .ok_or("invalid signature encoding")?
            .to_owned(),
        Err(error) => return Err(error.into()),
    };
    Ok(hex::decode(text.trim())?)
}

fn check_destination(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("{} already exists", path.display()),
        )),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

fn parent(path: &Path) -> &Path {
    path.parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

fn stage(path: &Path, data: &[u8]) -> io::Result<NamedTempFile> {
    let mut file = NamedTempFile::new_in(parent(path))?;
    file.write_all(data)?;
    file.as_file().sync_all()?;
    Ok(file)
}

fn publish(file: NamedTempFile, path: &Path) -> io::Result<()> {
    file.persist_noclobber(path)?;
    fs::File::open(parent(path))?.sync_all()
}

//! Runs the ZeroTier-compatible commands for node identities, signatures, and signed worlds.

#![warn(missing_docs)]

use std::error::Error;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use rusttier::Identity;

mod files;
mod world;

use files::{check_destination, publish_new, same_destination, stage, stage_secret};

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
    /// Export a Moon signing template for the original ZeroTier genmoon command.
    ExportZerotierMoon {
        json: PathBuf,
        /// Write the signing template to a file with the same publication rules as genmoon.
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
}

/// Run the identity tool with an argument list that starts with the program name.
///
/// Commands write their results to stdout and report failures on stderr. The
/// parser exits the process for requests such as `--help` and for malformed
/// arguments.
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
                if let Some(secret) = &secret
                    && same_destination(secret, path)?
                {
                    return Err("public and private identity files need different paths".into());
                }
                check_destination(path)?;
            }
            let identity = Identity::generate(prefix.as_deref())?;
            let private = identity.secret_string()?;
            if let Some(secret_path) = secret {
                let staged_private = stage_secret(&secret_path, private.as_bytes())?;
                let staged_public = public
                    .as_ref()
                    .map(|path| {
                        let public = identity.public_string()?;
                        Ok::<_, Box<dyn Error>>(stage(path, public.as_bytes())?)
                    })
                    .transpose()?;
                // Finish writing both temporary files before publishing either destination.
                publish_new(staged_private, &secret_path)?;
                if let Some((public_path, staged)) = public.as_ref().zip(staged_public) {
                    publish_new(staged, public_path).map_err(|error| {
                        format!(
                            "private identity was saved at {}. Could not publish {}: {error}",
                            secret_path.display(),
                            public_path.display()
                        )
                    })?;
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
            let message = fs::read(&file)?;
            if !verify_signature(&identity, &message, &signature)? {
                return Err("signature check failed".into());
            }
            writeln!(out, "{} signature valid", file.display())?;
        }
        Command::InitMoon { identity } => world::init_moon(&load_identity(&identity)?, out)?,
        Command::GenMoon { json } => world::generate(&json, out)?,
        Command::ExportZerotierMoon { json, output } => {
            world::export_zerotier(&json, output.as_deref(), out)?;
        }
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

fn verify_signature(
    identity: &Identity,
    message: &[u8],
    input: &OsStr,
) -> Result<bool, Box<dyn Error>> {
    if let Some(signature) = input
        .to_str()
        .and_then(|value| hex::decode(value.trim()).ok())
        && identity.verify(message, &signature)?
    {
        return Ok(true);
    }
    let signature = match fs::read_to_string(Path::new(input)) {
        Ok(text) => hex::decode(text.trim()).ok(),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(error.into()),
    };
    match signature {
        Some(signature) => Ok(identity.verify(message, &signature)?),
        None => Ok(false),
    }
}

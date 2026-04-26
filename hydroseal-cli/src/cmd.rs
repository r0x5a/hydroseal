use std::path::PathBuf;

use clap::{Parser, Subcommand};
use hydroseal::HashAlgo;

#[derive(Debug, Clone, Parser)]
#[command(name = "hydroseal", about = "APK patching and resigning tool")]
pub struct Cli {
	#[command(subcommand)]
	pub command: Commands,
}

#[derive(Debug, Clone, Subcommand)]
pub enum Commands {
	/// Sign a base APK with a provided certificate and private key and keep the META-INF entries uncompressed
	Sign {
		/// Path to the unsigned base APK file
		input: PathBuf,

		/// Output path for the signed APK
		#[arg(long)]
		out: PathBuf,

		/// Private key path (PEM or DER) used to sign the APK
		#[arg(long = "private-key")]
		private_key: PathBuf,

		/// Certificate path (PEM or DER) corresponding to the private key, used for signing
		#[arg(long = "cert")]
		cert: PathBuf,
	},

	/// Analyze a base APK and emit an offset manifest
	Analyze {
		/// Path to the aligned base APK file
		input: PathBuf,

		/// Manifest file path
		#[arg(short, long, default_value = "manifest.json")]
		manifest: PathBuf,

		/// Internal ZIP path to a dummy payload target (repeatable)
		#[arg(long = "target", value_name = "INTERNAL_ZIP_PATH", required = true)]
		target: Vec<String>,

		/// Hashing algorithm to use in the manifest (default: SHA-512)
		#[arg(long, value_parser = parse_hash_algo, default_value = "sha512")]
		algo: HashAlgo,
	},

	/// Generate a patched and re-signed APK
	Seal {
		/// Path to the base APK
		#[arg(long)]
		base: PathBuf,

		/// Path to the generated manifest.json
		#[arg(long)]
		manifest: PathBuf,

		/// Output path for the final patched APK
		#[arg(long)]
		out: PathBuf,

		/// Private key path (PEM or DER) used to sign the recalculated digest
		#[arg(long = "private-key")]
		private_key: PathBuf,

		/// Certificate path (PEM or DER) corresponding to the private key, used for signing
		#[arg(long = "cert")]
		cert: PathBuf,

		/// Inject a local payload. Format: <internal_zip_path>=<local_file_path>
		/// Can be specified multiple times.
		#[arg(long = "inject", value_name = "INTERNAL_PATH=LOCAL_PATH", value_parser = parse_injection_pair)]
		inject: Vec<(String, String)>,
	},
}

fn parse_hash_algo(s: &str) -> Result<HashAlgo, String> {
	match s.to_lowercase().as_str() {
		"sha256" => Ok(HashAlgo::Sha256),
		"sha512" => Ok(HashAlgo::Sha512),
		_ => Err(format!("Unsupported hash algorithm: {s}")),
	}
}

fn parse_injection_pair(s: &str) -> Result<(String, String), String> {
	let pos = s.find('=').ok_or_else(|| format!("Invalid format: no '=' found in `{s}`"))?;
	Ok((s[..pos].to_string(), s[pos + 1..].to_string()))
}

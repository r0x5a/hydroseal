use clap::Parser;

use crate::cmd::{Cli, Commands};

mod analyze;
mod cmd;
mod seal;
mod common;

fn main() -> anyhow::Result<()> {
	let cli = Cli::parse();

	match &cli.command {
		Commands::Analyze { input, manifest, target } => {
			analyze::execute(input, manifest, target)?;
		}
		Commands::Seal { base, manifest, out, private_key, cert, inject } => {
			seal::execute(base, manifest, out, private_key, cert, inject)?;
		}
	}

	Ok(())
}

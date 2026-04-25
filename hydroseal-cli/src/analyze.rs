use std::fs::{self, File};
use std::path::Path;

use anyhow::{Context, ensure};
use hydroseal::{HashAlgo, apk};

pub fn execute(
	apk_path: &Path,
	out_path: &Path,
	targets: &[String],
	algo: HashAlgo,
) -> anyhow::Result<()> {
	println!("Analyzing base APK: {}", apk_path.display());

	ensure!(!targets.is_empty(), "At least one --target must be provided");

	let archive = File::open(apk_path).context("Failed to open APK archive for reading")?;
	let manifest = apk::analyze(archive, targets, algo).context("Failed to analyze APK")?;

	serde_json::to_writer(fs::File::create(out_path)?, &manifest)
		.context("Failed to write manifest JSON")?;

	Ok(())
}

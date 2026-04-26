use std::{fs::File, path::Path};

use hydroseal::apk::{self, Action, Manifest};

use crate::common::{ingest_certificate, ingest_private_key};

pub fn execute(
	base_path: &Path,
	manifest_path: &Path,
	out_path: &Path,
	private_key_path: &Path,
	cert_path: &Path,
	injections: &[(String, String)],
) -> anyhow::Result<()> {
	let manifest: Manifest = serde_json::from_reader(File::open(manifest_path)?)?;
	let private_key_der = ingest_private_key(private_key_path)?;
	let cert_der = ingest_certificate(cert_path)?;

	let start_time = std::time::Instant::now();
	let blueprint = apk::seal(base_path, &manifest, &private_key_der, &cert_der, injections)?;
	let duration = start_time.elapsed();

	println!("Blueprint generated in {:2?} with {} actions:", duration, blueprint.actions.len());
	for (i, action) in blueprint.actions.iter().enumerate() {
		match action {
			Action::Copy { offset, size } => println!("  {}: Copy from {offset} (size {size})", i + 1),
			Action::Inject { data } => println!("  {}: Inject {} bytes", i + 1, data.len()),
		}
	}

	println!("Writing output to `{}`...", out_path.display());
	let mut base_apk = File::open(base_path)?;
	let mut out_file = File::create(out_path)?;
	blueprint.execute(&mut base_apk, &mut out_file)?;

	Ok(())
}

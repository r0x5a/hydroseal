use std::{fs::File, path::Path};

use anyhow::bail;
use hydroseal::{Action, Manifest};
use pkcs8::der::{Decode, Encode};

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

	let blueprint = hydroseal::seal(base_path, &manifest, &private_key_der, &cert_der, injections)?;

	println!("Blueprint generated with {} actions:", blueprint.actions.len());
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

pub fn ingest_private_key(path: &Path) -> anyhow::Result<Vec<u8>> {
	let data = std::fs::read(path)?;

	if let Ok(der) = pkcs8::PrivateKeyInfo::from_der(&data) {
		Ok(der.to_der()?)
	} else if let Ok(pem) = pem::parse(&data) {
		Ok(pem.contents().to_vec())
	} else {
		bail!("File is neither valid DER nor PEM");
	}
}

pub fn ingest_certificate(path: &Path) -> anyhow::Result<Vec<u8>> {
	let data = std::fs::read(path)?;

	if let Ok(der) = x509_cert::Certificate::from_der(&data) {
		Ok(der.to_der()?)
	} else if let Ok(pem) = pem::parse(&data) {
		Ok(pem.contents().to_vec())
	} else {
		bail!("File is neither valid DER nor PEM");
	}
}

use std::{fs::File, io::Cursor, path::Path};

use hydroseal::{apk, jar};

use crate::common::{ingest_certificate, ingest_private_key};

pub fn execute(
	base_path: &Path,
	out_path: &Path,
	private_key_path: &Path,
	cert_path: &Path,
) -> anyhow::Result<()> {
	let private_key_der = ingest_private_key(private_key_path)?;
	let cert_der = ingest_certificate(cert_path)?;

	let mut base = File::open(base_path)?;
	let mut v1_only_apk = Cursor::new(Vec::new());
	jar::prepare(&mut base, &mut v1_only_apk, &private_key_der, &cert_der)?;

	v1_only_apk.set_position(0);
	let mut out = File::create(out_path)?;
	apk::sign_v2_v3(&mut v1_only_apk, &mut out, &private_key_der, &cert_der)?;

	Ok(())
}

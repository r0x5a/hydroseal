use std::path::Path;

use anyhow::bail;
use pkcs8::der::{Decode, Encode};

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

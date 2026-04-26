use crate::sign::SignKey;

impl SignKey {
	pub fn sig_size(&self) -> usize {
		match self {
			SignKey::EcdsaP256(_) => 72,
			SignKey::EcdsaP384(_) => 104,
			SignKey::RsaSha256(_) => 256,
			SignKey::RsaSha512(_) => 256,
		}
	}

	pub fn cms_name(&self) -> &'static str {
		match self {
			SignKey::RsaSha256(_) | SignKey::RsaSha512(_) => "CERT.RSA",
			SignKey::EcdsaP256(_) | SignKey::EcdsaP384(_) => "CERT.EC",
		}
	}
}

use crate::sign::SignKey;

impl SignKey {
	pub fn cms_size(&self) -> Option<usize> {
		match self {
			SignKey::EcdsaP256(_) | SignKey::EcdsaP384(_) => None,
			_ => None,
		}
	}

	pub fn cms_name(&self) -> &'static str {
		match self {
			SignKey::RsaSha256(_) | SignKey::RsaSha512(_) => "CERT.RSA",
			SignKey::EcdsaP256(_) | SignKey::EcdsaP384(_) => "CERT.EC",
		}
	}
}

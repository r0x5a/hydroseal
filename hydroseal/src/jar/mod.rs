use crate::HashAlgo;

mod prepare;
mod sign;

pub use prepare::{patch_v1_signatures, prepare};

impl HashAlgo {
	fn digest_attr(&self) -> &'static str {
		match self {
			HashAlgo::Sha256 => "SHA-256-Digest",
			HashAlgo::Sha512 => "SHA-512-Digest",
		}
	}

	fn manifest_attr(&self) -> &'static str {
		match self {
			HashAlgo::Sha256 => "SHA-256-Digest-Manifest",
			HashAlgo::Sha512 => "SHA-512-Digest-Manifest",
		}
	}

	fn main_attributes_attr(&self) -> &'static str {
		match self {
			HashAlgo::Sha256 => "SHA-256-Digest-Manifest-Main-Attributes",
			HashAlgo::Sha512 => "SHA-512-Digest-Manifest-Main-Attributes",
		}
	}

	fn oid(&self) -> const_oid::ObjectIdentifier {
		match self {
			HashAlgo::Sha256 => const_oid::db::rfc5912::ID_SHA_256,
			HashAlgo::Sha512 => const_oid::db::rfc5912::ID_SHA_512,
		}
	}
}

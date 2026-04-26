use serde::{Deserialize, Serialize};

pub mod apk;
pub mod jar;

pub mod sign;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HashAlgo {
	Sha256,
	Sha512,
}

impl HashAlgo {
	fn hash_b64(&self, data: &[u8]) -> String {
		use base64::{Engine, prelude::BASE64_STANDARD as BASE64};
		use sha2::{Digest, Sha256, Sha512};

		match self {
			HashAlgo::Sha256 => BASE64.encode(Sha256::digest(data)),
			HashAlgo::Sha512 => BASE64.encode(Sha512::digest(data)),
		}
	}
}

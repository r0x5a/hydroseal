use serde::{Deserialize, Serialize};

pub mod apk;

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub enum HashAlgo {
	Sha256,
	Sha512,
}

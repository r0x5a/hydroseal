use std::{
	collections::BTreeMap,
	io::{Read, Seek, SeekFrom},
};

use serde::{Deserialize, Serialize};
use sha2::Digest;
use thiserror::Error;

mod analyze;
mod fresh;
mod layout;
mod seal;
mod sign;

pub use analyze::{analyze, AnalyzeError};
pub use fresh::{sign_v2_v3, FreshSignError};
pub use seal::{seal, SealError};

use crate::HashAlgo;

pub const EOCD_MAGIC: [u8; 4] = [0x50, 0x4b, 0x05, 0x06];
pub const APK_SIG_BLOCK_MAGIC: [u8; 16] = *b"APK Sig Block 42";
pub const CHUNK_SIZE: u64 = 0x100000;

#[derive(Debug, Error)]
pub enum SignatureBuildError {
	#[error("IO error: {0}")]
	Io(#[from] std::io::Error),

	#[error("Generated signature block is too large (actual: {actual} bytes, max: {max} bytes)")]
	BlockTooLarge { actual: u64, max: u64 },

	#[error("Padding needed ({padding} bytes) is too small to form a valid ID-Value pair")]
	InsufficientPadding { padding: u64 },

	#[error("DER encoding failed: {0}")]
	DerEncodingFailed(String),

	#[error("Signing signing failed: {0}")]
	SigningOperationFailed(String),

	#[error("Invalid key material: {0}")]
	InvalidKeyMaterial(String),
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct Region {
	pub offset: u64,
	pub size: u64,
}

// section 1: everything up to the signing block
// section 2: the signing block itself
// section 3: the central directory
// section 4: the EoCD

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Manifest {
	pub targets: BTreeMap<String, Region>,

	pub section1_size: u64,
	pub section2_size: u64,

	pub sha256_hashes: Hashes,
	pub sha512_hashes: Hashes,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Hashes {
	pub section1_hashes: Vec<Vec<u8>>,
	pub section3_hashes: Vec<Vec<u8>>,
	pub section4_hashes: Vec<Vec<u8>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Action {
	Copy { offset: u64, size: u64 },
	Inject { data: Vec<u8> },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Blueprint {
	pub size: u64,
	pub actions: Vec<Action>,
}

impl Blueprint {
	pub fn execute(
		&self,
		base: &mut (impl Read + Seek),
		out: &mut impl std::io::Write,
	) -> std::io::Result<()> {
		for action in &self.actions {
			match action {
				Action::Copy { offset, size } => {
					base.seek(SeekFrom::Start(*offset))?;
					let mut chunk = base.take(*size);
					std::io::copy(&mut chunk, out)?;
				}
				Action::Inject { data } => out.write_all(data)?,
			}
		}
		out.flush()?;
		Ok(())
	}
}

fn hash_chunk(data: &[u8], algo: HashAlgo) -> Vec<u8> {
	match algo {
		HashAlgo::Sha256 => _hash_chunk::<sha2::Sha256>(data),
		HashAlgo::Sha512 => _hash_chunk::<sha2::Sha512>(data),
	}
}

fn hash_top_level(hashes: &[&Vec<u8>], algo: HashAlgo) -> Vec<u8> {
	match algo {
		HashAlgo::Sha256 => _hash_top_level::<sha2::Sha256>(hashes),
		HashAlgo::Sha512 => _hash_top_level::<sha2::Sha512>(hashes),
	}
}

fn _hash_chunk<S: Digest>(data: &[u8]) -> Vec<u8> {
	let mut hasher = S::new();
	hasher.update([0xa5]);
	hasher.update((data.len() as u32).to_le_bytes());
	hasher.update(data);
	hasher.finalize().to_vec()
}

fn _hash_top_level<S: Digest>(hashes: &[&Vec<u8>]) -> Vec<u8> {
	let mut hasher = S::new();
	hasher.update([0x5a]);
	hasher.update((hashes.len() as u32).to_le_bytes());
	for hash in hashes {
		hasher.update(hash);
	}
	hasher.finalize().to_vec()
}

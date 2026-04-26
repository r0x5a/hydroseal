use std::io::{Read, Seek, SeekFrom, Write};

use thiserror::Error;

use super::{
	SignatureBuildError, hash_top_level,
	layout::{
		LayoutError, find_eocd_offset, hash_eocd_section, hash_section, read_cd_offset,
		read_patched_eocd,
	},
	sign::SignerConfig,
};
use crate::{
	apk::sign::gen_signing_block,
	sign::{KeyParseError, SignKey},
};

#[derive(Debug, Error)]
pub enum FreshSignError {
	#[error("I/O error: {0}")]
	Io(#[from] std::io::Error),

	#[error("Signature generation error: {0}")]
	Signature(#[from] SignatureBuildError),

	#[error("APK layout error: {0}")]
	Layout(#[from] LayoutError),

	#[error("Key parsing error: {0}")]
	KeyParse(#[from] KeyParseError),

	#[error("Central directory offset ({cd_offset}) is after EOCD ({eocd_offset})")]
	InvalidCentralDirectoryOffset { cd_offset: u64, eocd_offset: u64 },

	#[error("Adjusted central directory offset does not fit into EOCD: {0}")]
	AdjustedCentralDirectoryOffsetTooLarge(u64),
}

pub fn sign_v2_v3(
	base: &mut (impl Read + Seek),
	out: &mut (impl Write + Seek),
	private_key_der: &[u8],
	cert_der: &[u8],
) -> Result<(), FreshSignError> {
	let sign_key = SignKey::from_der(cert_der, private_key_der)?;
	let hash_algo = sign_key.hash_algo();

	let file_len = base.seek(SeekFrom::End(0))?;
	let eocd_offset = find_eocd_offset(base, file_len)?;

	let cd_offset = read_cd_offset(base, eocd_offset)?;
	if cd_offset > eocd_offset {
		return Err(FreshSignError::InvalidCentralDirectoryOffset { cd_offset, eocd_offset });
	}

	let section1_hashes = hash_section(base, 0, cd_offset, hash_algo)?;
	let section3_hashes = hash_section(base, cd_offset, eocd_offset, hash_algo)?;
	let section4_hashes = hash_eocd_section(base, eocd_offset, file_len, cd_offset, hash_algo)?;

	let mut all_hashes: Vec<&Vec<u8>> = Vec::new();
	all_hashes.extend(section1_hashes.iter());
	all_hashes.extend(section3_hashes.iter());
	all_hashes.extend(section4_hashes.iter());
	let top_level_digest = hash_top_level(&all_hashes, hash_algo);

	let signer_config = SignerConfig {
		sign_key: &sign_key,
		certificates_der: vec![cert_der],
		min_sdk_version: 28,
		max_sdk_version: 0x7FFFFFFF,
		proof_of_rotation_der: None,
	};
	// FIXME: magic heuristic target size for padding
	let section2 = gen_signing_block(&signer_config, &top_level_digest, Some(16384))?;

	let new_cd_offset = cd_offset + section2.len() as u64;
	if new_cd_offset > u32::MAX as u64 {
		return Err(FreshSignError::AdjustedCentralDirectoryOffsetTooLarge(new_cd_offset));
	}

	copy_range(base, out, 0, cd_offset)?;
	out.write_all(&section2)?;
	copy_range(base, out, cd_offset, eocd_offset)?;

	let section4 = read_patched_eocd(base, eocd_offset, file_len, new_cd_offset)?;
	out.write_all(&section4)?;
	out.flush()?;

	Ok(())
}

fn copy_range(
	base: &mut (impl Read + Seek),
	out: &mut impl Write,
	start: u64,
	end: u64,
) -> Result<(), FreshSignError> {
	if end <= start {
		return Ok(());
	}

	base.seek(SeekFrom::Start(start))?;
	let mut chunk = base.take(end - start);
	std::io::copy(&mut chunk, out)?;
	Ok(())
}

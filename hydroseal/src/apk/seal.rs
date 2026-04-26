use std::{
	collections::BTreeSet,
	fs::File,
	io::{Read, Seek, SeekFrom},
	path::Path,
};

use thiserror::Error;

use super::{
	Action, Blueprint, CHUNK_SIZE, HashAlgo, Manifest, Region, SignatureBuildError, hash_chunk,
	hash_top_level,
	layout::{LayoutError, find_eocd_offset, hash_eocd_section, read_cd_offset},
	sign::{SignerConfig, gen_signing_block},
};
use crate::{
	jar::patch_v1_signatures,
	sign::{KeyParseError, SignKey},
};

#[derive(Debug, Error)]
pub enum SealError {
	#[error("IO error: {0}")]
	Io(#[from] std::io::Error),

	#[error("Signature generation error: {0}")]
	Signature(#[from] SignatureBuildError),

	#[error("Key parsing error: {0}")]
	KeyParse(#[from] KeyParseError),

	#[error("APK layout error: {0}")]
	Layout(#[from] LayoutError),

	#[error("Expected central directory at offset {expected}, but found at {found}")]
	CentralDirectoryMismatch { expected: u64, found: u64 },

	#[error("Inject target `{0}` not found in manifest")]
	InjectTargetNotFound(String),

	#[error(
		"File `{path}` is too large for target `{key}` ({available} bytes available, but file is {file_size} bytes)"
	)]
	FileTooLarge { path: String, key: String, available: u64, file_size: u64 },

	#[error("Manifest hash algorithm ({manifest:?}) does not match key hash algorithm ({key:?})")]
	HashAlgorithmMismatch { manifest: HashAlgo, key: HashAlgo },
}

pub fn seal(
	base_path: &Path,
	manifest: &Manifest,
	private_key_der: &[u8],
	cert_der: &[u8],
	injections: &[(String, String)],
) -> Result<Blueprint, SealError> {
	let sign_key = SignKey::from_der(cert_der, private_key_der)?;
	let hash_algo = sign_key.hash_algo();
	let hashes = match hash_algo {
		HashAlgo::Sha256 => &manifest.sha256_hashes,
		HashAlgo::Sha512 => &manifest.sha512_hashes,
	};

	let apk_size = std::fs::metadata(base_path)?.len();

	let mut digest_file = File::open(base_path)?;
	let eocd_offset = find_eocd_offset(&mut digest_file, apk_size)?;
	let cd_offset = read_cd_offset(&mut digest_file, eocd_offset)?;

	if cd_offset != manifest.section1_size + manifest.section2_size {
		return Err(SealError::CentralDirectoryMismatch {
			expected: manifest.section1_size + manifest.section2_size,
			found: cd_offset,
		});
	}

	let section4_hashes =
		hash_eocd_section(&mut digest_file, eocd_offset, apk_size, manifest.section1_size, hash_algo)?;

	let mut regions = Vec::new();
	let mut v1_injection_data = Vec::new();

	for (key, path) in injections {
		let Some(&Region { offset, size }) = manifest.targets.get(key) else {
			return Err(SealError::InjectTargetNotFound(key.clone()));
		};

		let file_size = std::fs::metadata(path)?.len() as u64;
		if file_size > size {
			return Err(SealError::FileTooLarge {
				path: path.to_string(),
				key: key.clone(),
				available: size,
				file_size,
			});
		}

		let mut data = std::fs::read(path)?;
		if (data.len() as u64) < size {
			data.resize(size as usize, 0);
		}
		regions.push((offset, size, data.clone()));
		v1_injection_data.push((key.clone(), offset, size, data));
	}

	// --- NEW: Process V1 Signatures ---
	let mut base_apk = File::open(base_path)?;
	if let Some(v1_regions) =
		patch_v1_signatures(&mut base_apk, manifest, &sign_key, cert_der, &v1_injection_data)?
	{
		regions.extend(v1_regions);
	} else {
		eprintln!("No V1 signature files found or V1 signatures are compressed.");
	}
	regions.sort_by_key(|x| x.0);

	// List all affected chunk indices
	let mut affected_chunks = BTreeSet::new();
	for &(offset, size, _) in &regions {
		let l = offset / CHUNK_SIZE;
		let r = (offset + size - 1) / CHUNK_SIZE;
		affected_chunks.extend(l..=r);
	}

	// Re-hash affected chunks with injected data
	let mut base_apk = File::open(base_path)?;
	let mut new_section1_hashes = hashes.section1_hashes.clone();

	for &chunk_idx in &affected_chunks {
		// c for chunk, r for region
		let cbegin = chunk_idx * CHUNK_SIZE;
		let cend = manifest.section1_size.min(cbegin + CHUNK_SIZE);
		let csize = (cend - cbegin) as usize;

		let mut cdata = vec![0u8; csize];
		base_apk.seek(SeekFrom::Start(cbegin))?;
		base_apk.read_exact(&mut cdata)?;

		for &(rbegin, rsize, ref rdata) in &regions {
			let rend = rbegin + rsize;

			if rbegin < cend && cbegin < rend {
				let dst_begin = (rbegin.max(cbegin) - cbegin) as usize;
				let dst_end = (rend.min(cend) - cbegin) as usize;

				let src_begin = (cbegin.max(rbegin) - rbegin) as usize;
				let src_end = src_begin + (dst_end - dst_begin);

				cdata[dst_begin..dst_end].copy_from_slice(&rdata[src_begin..src_end]);
			}
		}

		new_section1_hashes[chunk_idx as usize] = hash_chunk(&cdata, hash_algo);
	}

	let mut new_hashes = Vec::new();
	new_hashes.extend(&new_section1_hashes);
	new_hashes.extend(&hashes.section3_hashes);
	new_hashes.extend(&section4_hashes);

	// Compute new top-level digest and signatures
	let top_level_digest = hash_top_level(&new_hashes, hash_algo);

	println!("Algorithm determined from certificate: {:?}", hash_algo);
	let signer_config = SignerConfig {
		sign_key: &sign_key,
		certificates_der: vec![cert_der],
		min_sdk_version: 24,
		max_sdk_version: 0x7FFFFFFF,
		proof_of_rotation_der: None,
	};
	let new_section2 =
		gen_signing_block(&signer_config, &top_level_digest, Some(manifest.section2_size))?;

	// Create blueprint
	let mut blueprint = Blueprint { actions: Vec::new(), size: apk_size };
	let mut cur = 0;
	for (offset, size, data) in regions.into_iter() {
		if cur < offset {
			blueprint.actions.push(Action::Copy { offset: cur, size: offset - cur });
		}

		blueprint.actions.push(Action::Inject { data });
		cur = offset + size;
	}
	if cur < manifest.section1_size {
		blueprint.actions.push(Action::Copy { offset: cur, size: manifest.section1_size - cur });
	}

	blueprint.actions.push(Action::Inject { data: new_section2 });

	let section3_offset = manifest.section1_size + manifest.section2_size;
	blueprint
		.actions
		.push(Action::Copy { offset: section3_offset, size: apk_size - section3_offset });

	Ok(blueprint)
}

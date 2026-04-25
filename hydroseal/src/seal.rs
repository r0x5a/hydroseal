use std::{
	collections::BTreeSet,
	fs::File,
	io::{Read, Seek, SeekFrom},
	path::Path,
};

use byteorder::{LE, ReadBytesExt};
use thiserror::Error;
use x509_cert::{Certificate, der::Decode};

use crate::{
	Action, Blueprint, CHUNK_SIZE, EOCD_MAGIC, HashAlgo, Manifest, Region, SignatureBuildError, hash_chunk, hash_top_level, sign::{SignatureAlgorithmId, SignerConfig, gen_signing_block}
};

#[derive(Debug, Error)]
pub enum SealError {
	#[error("IO error: {0}")]
	Io(#[from] std::io::Error),

	#[error("DER decoding error: {0}")]
	Der(#[from] x509_cert::der::Error),

	#[error("Signature generation error: {0}")]
	Signature(#[from] SignatureBuildError),

	#[error("Expected central directory at offset {expected}, but found at {found}")]
	CentralDirectoryMismatch { expected: u64, found: u64 },

	#[error("Inject target `{0}` not found in manifest")]
	InjectTargetNotFound(String),

	#[error(
		"File `{path}` is too large for target `{key}` ({available} bytes available, but file is {file_size} bytes)"
	)]
	FileTooLarge { path: String, key: String, available: u64, file_size: u64 },

	#[error("Unsupported Public Key OID in certificate: {0}")]
	UnsupportedPublicKeyOid(String),

	#[error("File too small to contain EOCD")]
	FileTooSmall,

	#[error("EOCD signature not found in the last {0} bytes of the file")]
	EocdNotFound(usize),

	#[error("Signing block does not fit in EOCD")]
	SigningBlockTooLarge,

	#[error("EOCD is too short to contain required fields")]
	EocdTooShort,
}

pub fn seal(
	base_path: &Path,
	manifest: &Manifest,
	private_key_der: &[u8],
	cert_der: &[u8],
	injections: &[(String, String)],
) -> Result<Blueprint, SealError> {
	let hash_algo = manifest.hash_algo;
	let sign_algo = determine_algo(cert_der, hash_algo)?;
	let apk_size = std::fs::metadata(base_path)?.len();

	let mut digest_file = File::open(base_path)?;
	let eocd_offset = find_eocd_offset(&mut digest_file, apk_size)?;
	digest_file.seek(SeekFrom::Start(eocd_offset + 16))?;
	let cd_offset = digest_file.read_u32::<LE>()? as u64;

	if cd_offset != manifest.section1_size + manifest.section2_size {
		return Err(SealError::CentralDirectoryMismatch {
			expected: manifest.section1_size + manifest.section2_size,
			found: cd_offset,
		});
	}

	let section4_hashes =
		hash_eocd_section(&mut digest_file, eocd_offset, apk_size, manifest.section1_size, hash_algo)?;

	let mut regions = Vec::new();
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
		regions.push((offset, size, data));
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
	let mut new_section1_hashes = manifest.section1_hashes.clone();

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
	new_hashes.extend(&manifest.section3_hashes);
	new_hashes.extend(&section4_hashes);

	// Compute new top-level digest and signatures
	let top_level_digest = hash_top_level(&new_hashes, hash_algo);

	println!("Algorithm determined from certificate: {:?}", sign_algo);
	let signer_config = SignerConfig {
		private_key_der,
		certificates_der: vec![&cert_der],
		signature_algorithm: sign_algo,
		min_sdk_version: 24,
		max_sdk_version: 0x7FFFFFFF,
		proof_of_rotation_der: None,
	};
	let new_section2 = gen_signing_block(&signer_config, &top_level_digest, manifest.section2_size)?;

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

fn determine_algo(cert_der: &[u8], hash_algo: HashAlgo) -> Result<SignatureAlgorithmId, SealError> {
	let cert = Certificate::from_der(cert_der)?;
	let oid_str = cert.tbs_certificate.subject_public_key_info.algorithm.oid.to_string();

	match oid_str.as_str() {
		"1.2.840.113549.1.1.1" => Ok(match hash_algo {
			HashAlgo::Sha256 => SignatureAlgorithmId::RsaPkcs1V15Sha256,
			HashAlgo::Sha512 => SignatureAlgorithmId::RsaPkcs1V15Sha512,
		}),
		"1.2.840.10045.2.1" => Ok(match hash_algo {
			HashAlgo::Sha256 => SignatureAlgorithmId::EcdsaP256Sha256,
			HashAlgo::Sha512 => SignatureAlgorithmId::EcdsaP384Sha512,
		}),
		_ => Err(SealError::UnsupportedPublicKeyOid(oid_str)),
	}
}

fn find_eocd_offset(file: &mut File, file_len: u64) -> Result<u64, SealError> {
	let min_eocd_size = 22;
	let max_eocd_size = min_eocd_size + 65535;

	if file_len < min_eocd_size {
		return Err(SealError::FileTooSmall);
	}

	let search_size = std::cmp::min(file_len, max_eocd_size) as usize;
	let search_start = file_len - (search_size as u64);

	let mut buffer = vec![0u8; search_size];
	file.seek(SeekFrom::Start(search_start))?;
	file.read_exact(&mut buffer)?;

	for i in (0..=(search_size - min_eocd_size as usize)).rev() {
		if buffer[i..i + 4] == EOCD_MAGIC {
			return Ok(search_start + i as u64);
		}
	}
	Err(SealError::EocdNotFound(search_size))
}

fn hash_eocd_section(
	file: &mut File,
	eocd_offset: u64,
	file_len: u64,
	signing_block_offset: u64,
	algo: HashAlgo,
) -> Result<Vec<Vec<u8>>, SealError> {
	if signing_block_offset > u32::MAX as u64 {
		return Err(SealError::SigningBlockTooLarge);
	}

	let section4_size = (file_len - eocd_offset) as usize;
	let mut section4 = vec![0u8; section4_size];
	file.seek(SeekFrom::Start(eocd_offset))?;
	file.read_exact(&mut section4)?;

	if section4.len() < 20 {
		return Err(SealError::EocdTooShort);
	}
	section4[16..20].copy_from_slice(&(signing_block_offset as u32).to_le_bytes());

	let mut hashes = Vec::new();
	for chunk in section4.chunks(CHUNK_SIZE as usize) {
		hashes.push(hash_chunk(chunk, algo));
	}

	Ok(hashes)
}

use std::{
	collections::BTreeMap,
	io::{Read, Seek, SeekFrom},
};

use byteorder::{LE, ReadBytesExt};
use thiserror::Error;
use zip::{CompressionMethod, ZipArchive};

use crate::{APK_SIG_BLOCK_MAGIC, CHUNK_SIZE, EOCD_MAGIC, HashAlgo, Manifest, Region, hash_chunk};

#[derive(Debug, Error)]
pub enum AnalyzeError {
	#[error("ZIP archive error: {0}")]
	Zip(#[from] zip::result::ZipError),

	#[error("I/O error: {0}")]
	Io(#[from] std::io::Error),

	#[error("Target file `{0}` not found in APK")]
	TargetNotFound(String),

	#[error("Compression method for target `{0}` is not Stored")]
	UnsupportedCompression(String),

	#[error("Failed to read data for target `{0}`")]
	ReadData(String),

	#[error("File too small to contain EOCD")]
	FileTooSmall,

	#[error("EOCD signature not found in the last part of the file")]
	EocdNotFound,

	#[error("APK Sig Block magic not found at expected location")]
	ApkSigBlockNotFound,

	#[error("Signing block offset does not fit in EOCD")]
	SigningBlockOffsetTooLarge,

	#[error("EOCD section is too short to contain required fields")]
	EocdSectionTooShort,

	#[error("Sanity check failed: {0}")]
	SanityCheckFailed(String),
}

pub fn analyze(
	rdr: impl Read + Seek,
	targets: &[String],
	algo: HashAlgo,
) -> Result<Manifest, AnalyzeError> {
	let mut archive = ZipArchive::new(rdr)?;

	println!("Locating target files in APK...");
	let mut regions = BTreeMap::new();
	for target in targets {
		let entry =
			archive.by_name(target).map_err(|_| AnalyzeError::TargetNotFound(target.clone()))?;

		let compression = entry.compression();
		if compression != CompressionMethod::Stored {
			return Err(AnalyzeError::UnsupportedCompression(target.clone()));
		}

		let offset = entry.data_start().ok_or_else(|| AnalyzeError::ReadData(target.clone()))?;
		regions.insert(target.clone(), Region { offset, size: entry.size() });
	}

	let zip_cd = archive.central_directory_start();
	let mut file = archive.into_inner();
	let file_len = file.seek(SeekFrom::End(0))?;

	// Section 4
	let eocd_offset = find_eocd_offset(&mut file, file_len)?;
	println!("EOCD found at offset {eocd_offset}");

	// Section 3
	file.seek(SeekFrom::Start(eocd_offset + 16))?;
	let cd_offset = file.read_u32::<LE>()? as u64;
	if cd_offset != zip_cd {
		return Err(AnalyzeError::SanityCheckFailed(format!(
			"Central Directory offset in EOCD ({cd_offset}) does not match ZIP library's value ({zip_cd})",
		)));
	}
	println!("Central Directory found at offset {cd_offset}");

	// Section 2
	file.seek(SeekFrom::Start(cd_offset - 24))?;
	let mut buf = [0u8; 24];
	file.read_exact(&mut buf)?;
	if buf[8..24] != APK_SIG_BLOCK_MAGIC {
		return Err(AnalyzeError::ApkSigBlockNotFound);
	}

	let sig_block_size = u64::from_le_bytes(buf[0..8].try_into().unwrap());
	let sig_block_offset = cd_offset - (sig_block_size + 8);
	println!("APK Sig Block found at offset {sig_block_offset} with size {sig_block_size}");

	Ok(Manifest {
		targets: regions,
		hash_algo: algo,

		section1_size: sig_block_offset,
		section1_hashes: hash_section(&mut file, 0, sig_block_offset, algo)?,
		section2_size: sig_block_size + 8,
		section3_hashes: hash_section(&mut file, cd_offset, eocd_offset, algo)?,
		section4_hashes: hash_eocd_section(&mut file, eocd_offset, file_len, sig_block_offset, algo)?,
	})
}

fn find_eocd_offset(file: &mut (impl Read + Seek), file_len: u64) -> Result<u64, AnalyzeError> {
	let min_eocd_size = 22;
	let max_eocd_size = min_eocd_size + 65535;

	if file_len < min_eocd_size {
		return Err(AnalyzeError::FileTooSmall);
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
	Err(AnalyzeError::EocdNotFound)
}

fn hash_section(
	file: &mut (impl Read + Seek),
	start: u64,
	end: u64,
	algo: HashAlgo,
) -> std::io::Result<Vec<Vec<u8>>> {
	let mut hashes = Vec::new();
	let mut cur = start;

	while cur < end {
		let size = (end - cur).min(CHUNK_SIZE);
		let mut buf = vec![0u8; size as usize];

		file.seek(SeekFrom::Start(cur))?;
		file.read_exact(&mut buf)?;
		hashes.push(hash_chunk(&buf, algo));

		cur += size;
	}
	Ok(hashes)
}

fn hash_eocd_section(
	file: &mut (impl Read + Seek),
	eocd_offset: u64,
	file_len: u64,
	signing_block_offset: u64,
	algo: HashAlgo,
) -> Result<Vec<Vec<u8>>, AnalyzeError> {
	if signing_block_offset > u32::MAX as u64 {
		return Err(AnalyzeError::SigningBlockOffsetTooLarge);
	}

	let section4_size = (file_len - eocd_offset) as usize;
	let mut section4 = vec![0u8; section4_size];
	file.seek(SeekFrom::Start(eocd_offset))?;
	file.read_exact(&mut section4)?;

	if section4.len() < 20 {
		return Err(AnalyzeError::EocdSectionTooShort);
	}
	section4[16..20].copy_from_slice(&(signing_block_offset as u32).to_le_bytes());

	let mut hashes = Vec::new();
	for chunk in section4.chunks(CHUNK_SIZE as usize) {
		hashes.push(hash_chunk(chunk, algo));
	}

	Ok(hashes)
}

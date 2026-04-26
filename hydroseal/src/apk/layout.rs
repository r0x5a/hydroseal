use std::io::{Read, Seek, SeekFrom};

use byteorder::{LE, ReadBytesExt};
use thiserror::Error;

use super::{CHUNK_SIZE, EOCD_MAGIC, HashAlgo, hash_chunk};

#[derive(Debug, Error)]
pub enum LayoutError {
	#[error("I/O error: {0}")]
	Io(#[from] std::io::Error),

	#[error("File too small to contain EOCD")]
	FileTooSmall,

	#[error("EOCD signature not found in the last part of the file")]
	EocdNotFound,

	#[error("EOCD section is too short to contain required fields")]
	EocdSectionTooShort,

	#[error("Signing block offset does not fit in EOCD")]
	SigningBlockOffsetTooLarge,
}

pub fn find_eocd_offset(file: &mut (impl Read + Seek), file_len: u64) -> Result<u64, LayoutError> {
	let min_eocd_size = 22;
	let max_eocd_size = min_eocd_size + 65535;

	if file_len < min_eocd_size {
		return Err(LayoutError::FileTooSmall);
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

	Err(LayoutError::EocdNotFound)
}

pub fn read_cd_offset(file: &mut (impl Read + Seek), eocd_offset: u64) -> Result<u64, LayoutError> {
	file.seek(SeekFrom::Start(eocd_offset + 16))?;
	Ok(file.read_u32::<LE>()? as u64)
}

pub fn hash_section(
	file: &mut (impl Read + Seek),
	start: u64,
	end: u64,
	algo: HashAlgo,
) -> Result<Vec<Vec<u8>>, LayoutError> {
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

pub fn hash_eocd_section(
	file: &mut (impl Read + Seek),
	eocd_offset: u64,
	file_len: u64,
	signing_block_offset: u64,
	algo: HashAlgo,
) -> Result<Vec<Vec<u8>>, LayoutError> {
	let section4 = read_patched_eocd(file, eocd_offset, file_len, signing_block_offset)?;

	let mut hashes = Vec::new();
	for chunk in section4.chunks(CHUNK_SIZE as usize) {
		hashes.push(hash_chunk(chunk, algo));
	}

	Ok(hashes)
}

pub fn read_patched_eocd(
	file: &mut (impl Read + Seek),
	eocd_offset: u64,
	file_len: u64,
	new_cd_offset: u64,
) -> Result<Vec<u8>, LayoutError> {
	if new_cd_offset > u32::MAX as u64 {
		return Err(LayoutError::SigningBlockOffsetTooLarge);
	}

	let section4_size = (file_len - eocd_offset) as usize;
	let mut section4 = vec![0u8; section4_size];
	file.seek(SeekFrom::Start(eocd_offset))?;
	file.read_exact(&mut section4)?;

	if section4.len() < 20 {
		return Err(LayoutError::EocdSectionTooShort);
	}
	section4[16..20].copy_from_slice(&(new_cd_offset as u32).to_le_bytes());

	Ok(section4)
}

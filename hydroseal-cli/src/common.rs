use std::{
	fs::File,
	io::{Read, Seek, SeekFrom},
};

use anyhow::{bail, ensure};
use hydroseal::{HashAlgo, hash_chunk};

pub const EOCD_MAGIC: [u8; 4] = [0x50, 0x4b, 0x05, 0x06];
pub const APK_SIG_BLOCK_MAGIC: [u8; 16] = *b"APK Sig Block 42";

pub const CHUNK_SIZE: u64 = 0x100000;

pub fn find_eocd_offset(file: &mut File, file_len: u64) -> anyhow::Result<u64> {
	let min_eocd_size = 22;
	let max_eocd_size = min_eocd_size + 65535;

	ensure!(file_len >= min_eocd_size, "File too small to contain EOCD");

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
	bail!("EOCD signature not found in the last {search_size} bytes of the file");
}

pub fn hash_section(
	file: &mut File,
	start: u64,
	end: u64,
	algo: HashAlgo,
) -> anyhow::Result<Vec<Vec<u8>>> {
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
	file: &mut File,
	eocd_offset: u64,
	file_len: u64,
	signing_block_offset: u64,
	algo: HashAlgo,
) -> anyhow::Result<Vec<Vec<u8>>> {
	ensure!(signing_block_offset <= u32::MAX as u64, "Signing block offset does not fit in EOCD");

	let section4_size = (file_len - eocd_offset) as usize;
	let mut section4 = vec![0u8; section4_size];
	file.seek(SeekFrom::Start(eocd_offset))?;
	file.read_exact(&mut section4)?;

	ensure!(section4.len() >= 20, "EOCD section is too short");
	section4[16..20].copy_from_slice(&(signing_block_offset as u32).to_le_bytes());

	let mut hashes = Vec::new();
	for chunk in section4.chunks(CHUNK_SIZE as usize) {
		hashes.push(hash_chunk(chunk, algo));
	}

	Ok(hashes)
}

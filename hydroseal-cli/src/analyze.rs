use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use anyhow::{Context, bail, ensure};
use byteorder::{LE, ReadBytesExt};
use hydroseal::{HashAlgo, Manifest, Region};
use zip::{CompressionMethod, ZipArchive};

use crate::common::{APK_SIG_BLOCK_MAGIC, find_eocd_offset, hash_eocd_section, hash_section};

pub fn execute(
	apk_path: &Path,
	out_path: &Path,
	targets: &[String],
	algo: HashAlgo,
) -> anyhow::Result<()> {
	println!("Analyzing base APK: {}", apk_path.display());

	ensure!(!targets.is_empty(), "At least one --target must be provided");

	let archive = File::open(apk_path).context("Failed to open APK archive for reading")?;
	let mut archive = ZipArchive::new(archive).context("Failed to parse ZIP archive")?;

	println!("Locating target files in APK...");
	let mut regions = BTreeMap::new();
	for target in targets {
		let entry =
			archive.by_name(target).with_context(|| format!("Target not found in APK: {target}"))?;

		let compression = entry.compression();
		if compression != CompressionMethod::Stored {
			bail!("Compression method for target `{target}` is {compression}; expected Stored")
		}

		let offset =
			entry.data_start().with_context(|| format!("Failed to get read data for `{target}`"))?;
		regions.insert(target.clone(), Region { offset, size: entry.size() });
	}

	let mut file = File::open(apk_path).context("Failed to open APK file for hashing")?;
	let file_len = file.seek(SeekFrom::End(0))?;

	// Section 4
	let eocd_offset = find_eocd_offset(&mut file, file_len)?;
	println!("EOCD found at offset {eocd_offset}");

	// Section 3
	file.seek(SeekFrom::Start(eocd_offset + 16))?;
	let cd_offset = file.read_u32::<LE>()? as u64;
	println!("Central Directory found at offset {cd_offset}");

	// Section 2
	file.seek(SeekFrom::Start(cd_offset - 24))?;
	let mut buf = [0u8; 24];
	file.read_exact(&mut buf)?;
	ensure!(buf[8..] == APK_SIG_BLOCK_MAGIC, "APK Sig Block magic not found at expected location");
	let sig_block_size = u64::from_le_bytes(buf[0..8].try_into().unwrap());
	let sig_block_offset = cd_offset - (sig_block_size + 8);
	println!("APK Sig Block found at offset {sig_block_offset} with size {sig_block_size}");

	let manifest = Manifest {
		targets: regions,
		hash_algo: algo,

		section1_size: sig_block_offset,
		section1_hashes: hash_section(&mut file, 0, sig_block_offset, algo)?,
		section2_size: sig_block_size + 8,
		section3_hashes: hash_section(&mut file, cd_offset, eocd_offset, algo)?,
		section4_hashes: hash_eocd_section(&mut file, eocd_offset, file_len, sig_block_offset, algo)?,
	};
	serde_json::to_writer(fs::File::create(out_path)?, &manifest)
		.context("Failed to write manifest JSON")?;

	Ok(())
}

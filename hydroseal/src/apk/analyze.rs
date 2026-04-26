use std::{
	collections::BTreeMap,
	io::{Read, Seek, SeekFrom},
};

use thiserror::Error;
use zip::{CompressionMethod, ZipArchive};

use crate::apk::Hashes;

use super::{
	APK_SIG_BLOCK_MAGIC, HashAlgo, Manifest, Region,
	layout::{LayoutError, find_eocd_offset, hash_eocd_section, hash_section, read_cd_offset},
};

#[derive(Debug, Error)]
pub enum AnalyzeError {
	#[error("ZIP archive error: {0}")]
	Zip(#[from] zip::result::ZipError),

	#[error("I/O error: {0}")]
	Io(#[from] std::io::Error),

	#[error("APK layout error: {0}")]
	Layout(#[from] LayoutError),

	#[error("Target file `{0}` not found in APK")]
	TargetNotFound(String),

	#[error("Compression method for target `{0}` is not Stored")]
	UnsupportedCompression(String),

	#[error("Failed to read data for target `{0}`")]
	ReadData(String),

	#[error("APK Sig Block magic not found at expected location")]
	ApkSigBlockNotFound,

	#[error("Sanity check failed: {0}")]
	SanityCheckFailed(String),
}

pub fn analyze(rdr: impl Read + Seek, targets: &[String]) -> Result<Manifest, AnalyzeError> {
	let mut archive = ZipArchive::new(rdr)?;

	println!("Locating target files in APK...");
	let mut regions = BTreeMap::new();

	let mut proc = |target| -> Result<(), AnalyzeError> {
		let entry =
			archive.by_name(target).map_err(|_| AnalyzeError::TargetNotFound(target.to_string()))?;

		let compression = entry.compression();
		if compression != CompressionMethod::Stored {
			return Err(AnalyzeError::UnsupportedCompression(target.to_string()));
		}

		let offset = entry.data_start().ok_or_else(|| AnalyzeError::ReadData(target.to_string()))?;
		regions.insert(target.to_string(), Region { offset, size: entry.size() });
		Ok(())
	};

	for target in targets {
		proc(target)?;
	}
	let _ = proc("META-INF/MANIFEST.MF");
	let _ = proc("META-INF/CERT.SF");
	let _ = proc("META-INF/CERT.RSA");
	let _ = proc("META-INF/CERT.EC");

	let zip_cd = archive.central_directory_start();
	let mut file = archive.into_inner();
	let file_len = file.seek(SeekFrom::End(0))?;

	// Section 4
	let eocd_offset = find_eocd_offset(&mut file, file_len)?;
	println!("EOCD found at offset {eocd_offset}");

	// Section 3
	let cd_offset = read_cd_offset(&mut file, eocd_offset)?;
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

	let mut calc_hashes = |h| -> Result<Hashes, AnalyzeError> {
		Ok(Hashes {
			section1_hashes: hash_section(&mut file, 0, sig_block_offset, h)?,
			section3_hashes: hash_section(&mut file, cd_offset, eocd_offset, h)?,
			section4_hashes: hash_eocd_section(&mut file, eocd_offset, file_len, sig_block_offset, h)?,
		})
	};

	Ok(Manifest {
		targets: regions,

		section1_size: sig_block_offset,
		section2_size: sig_block_size + 8,

		sha256_hashes: calc_hashes(HashAlgo::Sha256)?,
		sha512_hashes: calc_hashes(HashAlgo::Sha512)?,
	})
}

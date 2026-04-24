use std::{
	collections::BTreeSet,
	fs::File,
	io::{Read, Seek, SeekFrom},
	path::Path,
};

use anyhow::{bail, ensure};
use byteorder::{LE, ReadBytesExt};
use hydroseal::{
	Action, Blueprint, HashAlgo, Manifest, Region, hash_chunk, hash_top_level, sign::{SignatureAlgorithmId, SignerConfig, gen_signing_block}
};
use pkcs8::der::{Decode, Encode};
use x509_cert::Certificate;

use crate::common::{CHUNK_SIZE, find_eocd_offset, hash_eocd_section};

pub fn execute(
	base_path: &Path,
	manifest_path: &Path,
	out_path: &Path,
	private_key_path: &Path,
	cert_path: &Path,
	injections: &[(String, String)],
) -> anyhow::Result<()> {
	let manifest: Manifest = serde_json::from_reader(File::open(manifest_path)?)?;
	let private_key_der = ingest_private_key(private_key_path)?;
	let cert_der = ingest_certificate(cert_path)?;

	let hash_algo = manifest.hash_algo;
	let sign_algo = determine_algo(&cert_der, hash_algo)?;
	let apk_size = std::fs::metadata(base_path)?.len();

	let mut digest_file = File::open(base_path)?;
	let eocd_offset = find_eocd_offset(&mut digest_file, apk_size)?;
	digest_file.seek(SeekFrom::Start(eocd_offset + 16))?;
	let cd_offset = digest_file.read_u32::<LE>()? as u64;
	ensure!(
		cd_offset == manifest.section1_size + manifest.section2_size,
		"Manifest does not match base APK layout: expected central directory at {}, found {}",
		manifest.section1_size + manifest.section2_size,
		cd_offset
	);
	let section4_hashes =
		hash_eocd_section(&mut digest_file, eocd_offset, apk_size, manifest.section1_size, hash_algo)?;

	let mut regions = Vec::new();
	for (key, path) in injections {
		let Some(&Region { offset, size }) = manifest.targets.get(key) else {
			bail!("Injection target `{key}` not found in manifest")
		};

		let file_size = std::fs::metadata(path)?.len() as u64;
		ensure!(
			file_size <= size,
			"File `{path}` is too large for target `{key}` ({size} bytes available, but file is {file_size} bytes)",
		);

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
				let src_end = src_begin + (dst_end - dst_begin) as usize;

				cdata[dst_begin..dst_end].copy_from_slice(&rdata[src_begin..src_end]);
			}
		}

		new_section1_hashes[chunk_idx as usize] = hash_chunk(&cdata, hash_algo);
	}

	// Compute new top-level digest and signatures
	let top_level_digest = hash_top_level(
		&[new_section1_hashes, manifest.section3_hashes, section4_hashes].concat(),
		hash_algo,
	);

	println!("Algorithm determined from certificate: {:?}", sign_algo);
	let signer_config = SignerConfig {
		private_key_der: &private_key_der,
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

	println!("Blueprint generated with {} actions:", blueprint.actions.len());
	for (i, action) in blueprint.actions.iter().enumerate() {
		match action {
			Action::Copy { offset, size } => println!("  {}: Copy from {offset} (size {size})", i + 1),
			Action::Inject { data } => println!("  {}: Inject {} bytes", i + 1, data.len()),
		}
	}

	// Write output
	println!("Writing output to `{}`...", out_path.display());
	let mut out_file = File::create(out_path)?;
	blueprint.execute(&mut base_apk, &mut out_file)?;

	Ok(())
}

pub fn ingest_private_key(path: &Path) -> anyhow::Result<Vec<u8>> {
	let data = std::fs::read(path)?;

	if let Ok(der) = pkcs8::PrivateKeyInfo::from_der(&data) {
		Ok(der.to_der()?)
	} else if let Ok(pem) = pem::parse(&data) {
		Ok(pem.contents().to_vec())
	} else {
		bail!("File is neither valid DER nor PEM");
	}
}

pub fn ingest_certificate(path: &Path) -> anyhow::Result<Vec<u8>> {
	let data = std::fs::read(path)?;

	if let Ok(der) = x509_cert::Certificate::from_der(&data) {
		Ok(der.to_der()?)
	} else if let Ok(pem) = pem::parse(&data) {
		Ok(pem.contents().to_vec())
	} else {
		bail!("File is neither valid DER nor PEM");
	}
}

pub fn determine_algo(cert_der: &[u8], hash_algo: HashAlgo) -> anyhow::Result<SignatureAlgorithmId> {
	let cert = Certificate::from_der(cert_der)?;
	let oid_str = cert.tbs_certificate.subject_public_key_info.algorithm.oid.to_string();

	Ok(match oid_str.as_str() {
		"1.2.840.113549.1.1.1" => match hash_algo {
			HashAlgo::Sha256 => SignatureAlgorithmId::RsaPkcs1V15Sha256,
			HashAlgo::Sha512 => SignatureAlgorithmId::RsaPkcs1V15Sha512,
		},
		"1.2.840.10045.2.1" => match hash_algo {
			HashAlgo::Sha256 => SignatureAlgorithmId::EcdsaP256Sha256,
			HashAlgo::Sha512 => SignatureAlgorithmId::EcdsaP384Sha512,
		},
		_ => bail!("Unsupported Public Key OID in certificate: {}", oid_str),
	})
}

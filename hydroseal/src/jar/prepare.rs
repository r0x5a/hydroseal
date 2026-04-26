use std::io::{Read, Seek, SeekFrom, Write};

use cms::{
	content_info::{CmsVersion, ContentInfo},
	signed_data::{
		CertificateSet, EncapsulatedContentInfo, SignedData, SignerIdentifier, SignerInfo, SignerInfos,
	},
};
use thiserror::Error;
use x509_cert::{
	Certificate,
	der::{
		Any, Decode, Encode,
		asn1::{OctetString, SetOfVec},
	},
	spki,
};
use zip::{CompressionMethod, ZipArchive, ZipWriter, write::SimpleFileOptions};

use crate::{
	HashAlgo,
	apk::{SealError, SignatureBuildError},
	sign::{KeyParseError, SignKey},
};

#[derive(Debug, Error)]
pub enum PrepareError {
	#[error("IO error: {0}")]
	Io(#[from] std::io::Error),

	#[error("ZIP archive error: {0}")]
	Zip(#[from] zip::result::ZipError),

	#[error("DER error: {0}")]
	Der(#[from] x509_cert::der::Error),

	#[error("PKCS8 decoding error: {0}")]
	Pkcs8(#[from] rsa::pkcs8::Error),

	#[error("Key parsing error: {0}")]
	KeyParse(#[from] KeyParseError),

	#[error("Signing operation failed: {0}")]
	Sign(#[from] signature::Error),

	#[error("Unsupported public key OID: {0}")]
	UnsupportedPublicKeyOid(String),

	#[error("Unpadded signature size exceeds target size, and cannot be reduced by padding")]
	UnpaddedSignatureTooLarge,

	#[error("Cannot converge to target signature size within reasonable iterations")]
	SignatureSizeConvergenceFailure,

	#[error(
		"Generated signature size does not match expected size (expected {expected} bytes, but got {actual} bytes)"
	)]
	SignatureSizeMismatch { expected: usize, actual: usize },
}

struct Entry {
	name: String,
	data: Vec<u8>,
	compression: CompressionMethod,
}

impl Entry {
	fn new_stored(name: String, data: Vec<u8>) -> Self {
		Self { name, data, compression: CompressionMethod::Stored }
	}
}

pub fn prepare(
	base: &mut (impl Read + Seek),
	out: &mut (impl Write + Seek),
	private_key_der: &[u8],
	cert_der: &[u8],
) -> Result<(), PrepareError> {
	// Note: key.hash_algo() should only be used for signing CERT.RSA/CERT.EC attributes, not for hashing the JAR entries.
	//       Default to SHA-256 for JAR entry hashing, as that's what Android's apksigner uses regardless of the signing key type.
	let key = SignKey::from_der(cert_der, private_key_der)?;
	let hash_algo = HashAlgo::Sha256;

	let mut zip = ZipArchive::new(base)?;
	let mut entries = Vec::new();

	for i in 0..zip.len() {
		let mut file = zip.by_index(i)?;
		let name = file.name().to_string();
		if name.starts_with("META-INF/") {
			continue; // Strip existing signatures
		}

		let mut data = Vec::new();
		file.read_to_end(&mut data)?;

		entries.push(Entry { name, data, compression: file.compression() });
	}

	let mut manifest_mf = ManifestSection::new();
	manifest_mf.add("Manifest-Version", "1.0");
	manifest_mf.add("Created-By", "hydroseal");

	let mut manifest_mf = manifest_mf.finalize();
	let manifest_main_hash = hash_algo.hash_b64(&manifest_mf);

	let mut cert_sf_body: Vec<u8> = Vec::new();

	let digest_attr = hash_algo.digest_attr();

	for entry in &entries {
		let mut mf_block = ManifestSection::new();
		mf_block.add("Name", &entry.name);
		mf_block.add(digest_attr, &hash_algo.hash_b64(&entry.data));
		let mf_block = mf_block.finalize();

		let mut sf_block = ManifestSection::new();
		sf_block.add("Name", &entry.name);
		sf_block.add(digest_attr, &hash_algo.hash_b64(&mf_block));
		let sf_block = sf_block.finalize();

		manifest_mf.extend(&mf_block);
		cert_sf_body.extend(&sf_block);
	}

	let mut cert_sf = ManifestSection::new();
	cert_sf.add("Signature-Version", "1.0");
	cert_sf.add("Created-By", "hydroseal");
	cert_sf.add(hash_algo.main_attributes_attr(), &manifest_main_hash);
	cert_sf.add(hash_algo.manifest_attr(), &hash_algo.hash_b64(&manifest_mf));
	cert_sf.add("X-Android-APK-Signed", "2, 3");

	let mut cert_sf = cert_sf.finalize();
	cert_sf.extend(cert_sf_body);

	// 1218 is the size of a CMS block with a RSA signature, which is the largest signature type we support.
	let cms = generate_fixed_cms(&key, cert_der, &cert_sf, Some(1218))?;

	entries.insert(0, Entry::new_stored("META-INF/MANIFEST.MF".into(), manifest_mf));
	entries.insert(1, Entry::new_stored("META-INF/CERT.SF".into(), cert_sf));
	entries.insert(2, Entry::new_stored(format!("META-INF/{}", key.cms_name()), cms));

	let mut writer = ZipWriter::new(out);
	for entry in entries {
		let compression = match entry.compression {
			CompressionMethod::Stored | CompressionMethod::Deflated => entry.compression,
			_ => CompressionMethod::Stored,
		};
		let options = SimpleFileOptions::default().compression_method(compression).with_alignment(4);

		writer.start_file(entry.name, options)?;
		writer.write_all(&entry.data)?;
	}

	let out = writer.finish()?;
	out.flush()?;

	Ok(())
}

pub fn create_line(key: &str, value: &str) -> Vec<u8> {
	const FIRST_LINE_MAX: usize = 70;
	const CONTINUATION_MAX: usize = 69;

	let line = format!("{}: {}", key, value).into_bytes();
	if line.len() <= FIRST_LINE_MAX {
		let mut out = Vec::with_capacity(line.len() + 2);
		out.extend(line);
		out.extend(b"\r\n");
		return out;
	}

	let num_folds = 1 + (line.len() - FIRST_LINE_MAX - 1) / CONTINUATION_MAX;
	let mut output = Vec::with_capacity(line.len() + num_folds * 3 + 2);

	let (first, rest) = line.split_at(FIRST_LINE_MAX);
	output.extend(first);

	for chunk in rest.chunks(CONTINUATION_MAX) {
		output.extend(b"\r\n ");
		output.extend(chunk);
	}

	output.extend(b"\r\n");
	output
}

struct ManifestSection(Vec<u8>);

impl ManifestSection {
	fn new() -> Self {
		ManifestSection(Vec::new())
	}

	fn add(&mut self, key: &str, value: &str) {
		self.0.extend(create_line(key, value));
	}

	fn finalize(mut self) -> Vec<u8> {
		self.0.extend(b"\r\n");
		self.0
	}
}

fn generate_fixed_cms(
	key: &SignKey,
	cert_der: &[u8],
	cert_sf_body: &[u8],
	target_size: Option<usize>,
) -> Result<Vec<u8>, PrepareError> {
	let cert = Certificate::from_der(cert_der)?;
	let sig = key.sign(cert_sf_body)?;
	let result = build_converged_cms_block(&cert, &sig, key.hash_algo(), target_size)?;

	Ok(result)
}

fn build_converged_cms_block(
	cert: &Certificate,
	sig: &[u8],
	algo: HashAlgo,
	target_size: Option<usize>,
) -> Result<Vec<u8>, PrepareError> {
	let Some(target) = target_size else {
		return build_cms_block(cert, sig, algo, 0);
	};

	let mut current_pad_len = 0;
	let mut iterations = 0;

	loop {
		let cms_bytes = build_cms_block(cert, sig, algo, current_pad_len)?;
		let current_size = cms_bytes.len();

		println!(
			"Iteration {}: Generated CMS size = {} bytes (target: {} bytes, pad length: {})",
			iterations, current_size, target, current_pad_len
		);

		if current_size == target {
			return Ok(cms_bytes);
		} else if current_size > target {
			if current_pad_len == 0 {
				return Err(PrepareError::UnpaddedSignatureTooLarge);
			}
			current_pad_len -= 1;
		} else {
			// 27 is the overhead of the padding attribute with an empty value,
			// which is the minimum increase we can get from adding padding.
			current_pad_len += target - current_size - 27;
		}

		iterations += 1;
		if iterations > 100 {
			return Err(PrepareError::SignatureSizeConvergenceFailure);
		}
	}
}

fn build_cms_block(
	cert: &Certificate,
	sig: &[u8],
	algo: HashAlgo,
	padding_len: usize,
) -> Result<Vec<u8>, PrepareError> {
	let oid = algo.oid();

	let sid = SignerIdentifier::IssuerAndSerialNumber(cms::cert::IssuerAndSerialNumber {
		issuer: cert.tbs_certificate.subject.clone(),
		serial_number: cert.tbs_certificate.serial_number.clone(),
	});

	let unsigned_attrs = if padding_len > 0 {
		let padding_oid = const_oid::ObjectIdentifier::new_unwrap("1.3.6.1.4.1.99999.1");
		let pad_bytes = vec![0u8; padding_len];
		let pad_any = Any::encode_from(&OctetString::new(pad_bytes)?)?;

		let mut attr_values = SetOfVec::new();
		attr_values.insert(pad_any)?;

		let mut attrs = SetOfVec::new();
		attrs.insert(x509_cert::attr::Attribute { oid: padding_oid, values: attr_values })?;
		Some(attrs)
	} else {
		None
	};

	let signer_info = SignerInfo {
		version: CmsVersion::V1,
		sid,
		digest_alg: spki::AlgorithmIdentifier { oid, parameters: None },
		signed_attrs: None,
		signature_algorithm: spki::AlgorithmIdentifier {
			oid: cert.tbs_certificate.signature.oid,
			parameters: None,
		},
		signature: OctetString::new(sig)?,
		unsigned_attrs,
	};

	let signed_data = SignedData {
		version: CmsVersion::V1,
		digest_algorithms: {
			let mut algs = SetOfVec::new();
			algs.insert(spki::AlgorithmIdentifier { oid, parameters: None })?;
			algs
		},
		encap_content_info: EncapsulatedContentInfo {
			econtent_type: const_oid::db::rfc5911::ID_DATA,
			econtent: None,
		},
		certificates: {
			let mut certs = SetOfVec::new();
			certs.insert(cms::cert::CertificateChoices::Certificate(cert.clone()))?;
			Some(CertificateSet(certs))
		},
		crls: None,
		signer_infos: {
			let mut sis = SetOfVec::new();
			sis.insert(signer_info)?;
			SignerInfos(sis)
		},
	};

	let content_info = ContentInfo {
		content_type: const_oid::db::rfc5911::ID_SIGNED_DATA,
		content: Any::encode_from(&signed_data)?,
	};

	Ok(content_info.to_der()?)
}

type Region = (u64, u64, Vec<u8>); // (offset, size, new_data)
pub fn patch_v1_signatures(
	base_apk: &mut std::fs::File,
	manifest: &crate::apk::Manifest,
	sign_key: &SignKey,
	cert_der: &[u8],
	injections: &[(String, u64, u64, Vec<u8>)],
) -> Result<Option<Vec<Region>>, SealError> {
	// 1. Locate V1 metadata files in the base APK
	// If not found, return an empty vec to indicate no V1 processing is needed.
	let Some(mf_region) = manifest.targets.get("META-INF/MANIFEST.MF") else { return Ok(None) };
	let Some(sf_region) = manifest.targets.get("META-INF/CERT.SF") else { return Ok(None) };
	let cms_region = 'a: {
		for name in ["META-INF/CERT.RSA", "META-INF/CERT.EC", "META-INF/CERT.DSA"] {
			if let Some(region) = manifest.targets.get(name) {
				break 'a region;
			}
		}
		return Ok(None);
	};

	// 2. Read existing uncompressed metadata
	let mut mf_bytes = vec![0u8; mf_region.size as usize];
	base_apk.seek(SeekFrom::Start(mf_region.offset))?;
	base_apk.read_exact(&mut mf_bytes)?;
	let old_mf_bytes = mf_bytes.clone(); // Preserved for the overall hash check

	let mut sf_bytes = vec![0u8; sf_region.size as usize];
	base_apk.seek(SeekFrom::Start(sf_region.offset))?;
	base_apk.read_exact(&mut sf_bytes)?;
	let hash_algo = detect_v1_hash_algo(&mf_bytes, &sf_bytes)?;

	let digest_attr = hash_algo.digest_attr();

	// 3. Iteratively patch MANIFEST.MF and CERT.SF
	for (key, offset, size, new_data) in injections {
		// Read the original unpatched file to compute its old hash
		let mut old_data = vec![0u8; *size as usize];
		base_apk.seek(SeekFrom::Start(*offset))?;
		base_apk.read_exact(&mut old_data)?;

		let old_hash = hash_algo.hash_b64(&old_data);
		let new_hash = hash_algo.hash_b64(new_data);

		// -- Patch MANIFEST.MF --
		let old_line = create_line(digest_attr, &old_hash);
		let new_line = create_line(digest_attr, &new_hash);
		mf_bytes = replace_bytes(&mf_bytes, &old_line, &new_line).map_err(|_| {
			SealError::InjectTargetNotFound(format!("Hash for {} not found in MANIFEST.MF", key))
		})?;

		// -- Patch CERT.SF --
		// To find the hash in CERT.SF, we must reconstruct the old MANIFEST.MF block
		let mut old_mf_block = ManifestSection::new();
		old_mf_block.add("Name", key);
		old_mf_block.add(digest_attr, &old_hash);
		let old_sf_hash = hash_algo.hash_b64(&old_mf_block.finalize());

		let mut new_mf_block = ManifestSection::new();
		new_mf_block.add("Name", key);
		new_mf_block.add(digest_attr, &new_hash);
		let new_sf_hash = hash_algo.hash_b64(&new_mf_block.finalize());

		let old_sf_line = create_line(digest_attr, &old_sf_hash);
		let new_sf_line = create_line(digest_attr, &new_sf_hash);
		sf_bytes = replace_bytes(&sf_bytes, &old_sf_line, &new_sf_line).map_err(|_| {
			SealError::InjectTargetNotFound(format!("Hash for {} not found in CERT.SF", key))
		})?;
	}

	// 4. Update the Top-Level MANIFEST.MF Hash in CERT.SF
	let old_mf_main_hash = hash_algo.hash_b64(&old_mf_bytes);
	let new_mf_main_hash = hash_algo.hash_b64(&mf_bytes);

	let manifest_attr = hash_algo.manifest_attr();
	let old_main_line = create_line(manifest_attr, &old_mf_main_hash);
	let new_main_line = create_line(manifest_attr, &new_mf_main_hash);
	sf_bytes = replace_bytes(&sf_bytes, &old_main_line, &new_main_line).map_err(|_| {
		SealError::InjectTargetNotFound("Main MANIFEST.MF hash not found in CERT.SF".into())
	})?;

	// 5. Generate the tightly-bounded PKCS#7 CMS block
	// Passing Some(size) forces brute_force_ecdsa to iterate until it finds the exact length match.
	let new_cms = generate_fixed_cms(sign_key, cert_der, &sf_bytes, Some(cms_region.size as usize))
		.map_err(|e| SignatureBuildError::SigningOperationFailed(e.to_string()))?;

	// Return the V1 files as generic regions to be processed by the V2/V3 hasher
	Ok(Some(vec![
		(mf_region.offset, mf_region.size, mf_bytes),
		(sf_region.offset, sf_region.size, sf_bytes),
		(cms_region.offset, cms_region.size, new_cms),
	]))
}

/// Exact-byte slice substitution
fn replace_bytes(haystack: &[u8], needle: &[u8], replacement: &[u8]) -> Result<Vec<u8>, ()> {
	if let Some(pos) = haystack.windows(needle.len()).position(|w| w == needle) {
		let mut res = haystack.to_vec();
		res[pos..pos + needle.len()].copy_from_slice(replacement);
		Ok(res)
	} else {
		Err(())
	}
}

fn detect_v1_hash_algo(mf_bytes: &[u8], sf_bytes: &[u8]) -> Result<HashAlgo, SealError> {
	let sf = String::from_utf8_lossy(sf_bytes);
	if sf.contains("SHA-512-Digest-Manifest:") {
		return Ok(HashAlgo::Sha512);
	}
	if sf.contains("SHA-256-Digest-Manifest:") {
		return Ok(HashAlgo::Sha256);
	}

	let mf = String::from_utf8_lossy(mf_bytes);
	if mf.contains("SHA-512-Digest:") {
		return Ok(HashAlgo::Sha512);
	}
	if mf.contains("SHA-256-Digest:") {
		return Ok(HashAlgo::Sha256);
	}

	Err(SealError::InjectTargetNotFound(
		"Could not determine digest algorithm from META-INF/MANIFEST.MF or META-INF/CERT.SF".into(),
	))
}

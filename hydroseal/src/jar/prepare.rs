use std::io::{Read, Seek, Write};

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

	#[error("Exhausted nonce space without hitting target CMS size")]
	NonceExhaustion,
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
	let key = SignKey::from_der(cert_der, private_key_der)?;
	let algo = key.hash_algo();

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
	let manifest_main_hash = algo.hash_b64(&manifest_mf);

	let mut cert_sf_body: Vec<u8> = Vec::new();

	let digest_attr = algo.digest_attr();

	for entry in &entries {
		let mut mf_block = ManifestSection::new();
		mf_block.add("Name", &entry.name);
		mf_block.add(digest_attr, &algo.hash_b64(&entry.data));
		let mf_block = mf_block.finalize();

		let mut sf_block = ManifestSection::new();
		sf_block.add("Name", &entry.name);
		sf_block.add(digest_attr, &algo.hash_b64(&mf_block));
		let sf_block = sf_block.finalize();

		manifest_mf.extend(&mf_block);
		cert_sf_body.extend(&sf_block);
	}

	let mut cert_sf = ManifestSection::new();
	cert_sf.add("Signature-Version", "1.0");
	cert_sf.add("Created-By", "hydroseal");
	cert_sf.add(algo.main_attributes_attr(), &manifest_main_hash);
	cert_sf.add(algo.manifest_attr(), &algo.hash_b64(&manifest_mf));
	cert_sf.add("X-Android-APK-Signed", "2, 3");

	let mut cert_sf = cert_sf.finalize();
	cert_sf.extend(cert_sf_body);

	let (cert_sf, cms) = generate_fixed_cms(&key, cert_der, cert_sf, key.cms_size())?;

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

fn create_line(key: &str, value: &str) -> Vec<u8> {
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
	cert_sf_body: Vec<u8>,
	target_cms_size: Option<usize>,
) -> Result<(Vec<u8>, Vec<u8>), PrepareError> {
	// Returns (Modified SF bytes, CMS bytes)

	let x509_cert = Certificate::from_der(cert_der)?;
	let algo = key.hash_algo();

	match key {
		SignKey::RsaSha256(_)
		| SignKey::RsaSha512(_)
		| SignKey::EcdsaP256(_)
		| SignKey::EcdsaP384(_)
			if target_cms_size.is_none() =>
		{
			let signature = key.sign(&cert_sf_body)?;
			let cms = build_cms_block(x509_cert, signature.as_ref(), algo)?;
			Ok((cert_sf_body, cms))
		}
		SignKey::EcdsaP256(_) | SignKey::EcdsaP384(_) => {
			brute_force_ecdsa(key, x509_cert, cert_sf_body, algo, target_cms_size)
		}
		_ => unreachable!("all key variants are covered"),
	}
}

fn brute_force_ecdsa(
	key: &SignKey,
	cert: x509_cert::Certificate,
	cert_sf_body: Vec<u8>,
	algo: HashAlgo,
	target_cms_size: Option<usize>,
) -> Result<(Vec<u8>, Vec<u8>), PrepareError> {
	let target_size = target_cms_size;
	let mut nonce: u32 = 0;
	let mut fallback: Option<(Vec<u8>, Vec<u8>)> = None;

	loop {
		let nonce_line = format!("X-Hydroseal-Nonce: {}\r\n", nonce).into_bytes();
		let mut mutated_sf = cert_sf_body.clone();
		mutated_sf.extend(&nonce_line);

		let sig = key.sign(&mutated_sf)?;
		let cms = build_cms_block(cert.clone(), &sig, algo)?;
		if fallback.is_none() {
			fallback = Some((mutated_sf.clone(), cms.clone()));
		}

		if target_size.is_none_or(|size| cms.len() == size) {
			return Ok((mutated_sf, cms));
		}
		if nonce == 1024 {
			return Ok(fallback.expect("ECDSA brute-force should always produce at least one candidate"));
		}
		nonce += 1;
	}
}

fn build_cms_block(cert: Certificate, sig: &[u8], algo: HashAlgo) -> Result<Vec<u8>, PrepareError> {
	let oid = algo.oid();

	let sid = SignerIdentifier::IssuerAndSerialNumber(cms::cert::IssuerAndSerialNumber {
		issuer: cert.tbs_certificate.subject.clone(),
		serial_number: cert.tbs_certificate.serial_number.clone(),
	});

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
		unsigned_attrs: None,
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
			certs.insert(cms::cert::CertificateChoices::Certificate(cert))?;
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

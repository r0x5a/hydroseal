use std::io::Write;

use byteorder::{LE, WriteBytesExt};
use sha2::{Sha256, Sha512};

use crate::{HashAlgo, SignatureBuildError};

pub const V2_BLOCK_ID: u32 = 0x7109871a;
pub const V3_BLOCK_ID: u32 = 0xf05368c0;
pub const PADDING_BLOCK_ID: u32 = 0x42726577;
pub const SIGNING_BLOCK_MAGIC: &[u8; 16] = b"APK Sig Block 42";

pub fn gen_signing_block(
	signer_config: &SignerConfig,
	top_level_digest: &[u8],
	target_block_size: u64,
) -> Result<Vec<u8>, SignatureBuildError> {
	let v2_payload = generate_v2_payload(top_level_digest, signer_config)?;
	let v3_payload = generate_v3_payload(top_level_digest, signer_config)?;

	let pairs = vec![(V2_BLOCK_ID, v2_payload), (V3_BLOCK_ID, v3_payload)];
	assemble_signing_block(pairs, Some(target_block_size))
}

fn assemble_signing_block(
	pairs: Vec<(u32, Vec<u8>)>,
	size: Option<u64>,
) -> Result<Vec<u8>, SignatureBuildError> {
	let mut block = Vec::new();

	block.write_u64::<LE>(0)?;
	for (id, value) in pairs {
		write_pair(&mut block, id, &value)?;
	}

	let cur_size = block.len() as u64 + 8 + 16;
	if let Some(target) = size {
		if cur_size > target {
			return Err(SignatureBuildError::BlockTooLarge { actual: cur_size, max: target });
		}

		let padding_needed = target - cur_size;
		if padding_needed > 0 {
			if padding_needed < 12 {
				return Err(SignatureBuildError::InsufficientPadding { padding: padding_needed });
			}
			let value_size = padding_needed - 12;
			let value = vec![0u8; value_size as usize];
			write_pair(&mut block, PADDING_BLOCK_ID, &value)?;
		}
	}

	let block_field_size = block.len() as u64 + 16;
	block[..8].copy_from_slice(&block_field_size.to_le_bytes());
	block.write_u64::<LE>(block_field_size)?;

	block.extend_from_slice(SIGNING_BLOCK_MAGIC);

	if let Some(size) = size {
		// Sanity check
		assert_eq!(block.len() as u64, size);
	}

	Ok(block)
}

fn write_pair(mut writer: impl Write, id: u32, value: &[u8]) -> std::io::Result<()> {
	let pair_len = (value.len() + 4) as u64;
	writer.write_u64::<LE>(pair_len)?;
	writer.write_u32::<LE>(id)?;
	writer.write_all(value)?;
	Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum SignatureAlgorithmId {
	RsaPssSha256 = 0x0101,
	RsaPssSha512 = 0x0102,
	RsaPkcs1V15Sha256 = 0x0103,
	RsaPkcs1V15Sha512 = 0x0104,
	EcdsaP256Sha256 = 0x0201,
	EcdsaP384Sha512 = 0x0202,
	DsaSha256 = 0x0301,
}

impl SignatureAlgorithmId {
	pub fn hash_algorithm(&self) -> HashAlgo {
		match self {
			Self::RsaPssSha256 | Self::RsaPkcs1V15Sha256 | Self::EcdsaP256Sha256 | Self::DsaSha256 => {
				HashAlgo::Sha256
			}
			Self::RsaPssSha512 | Self::RsaPkcs1V15Sha512 | Self::EcdsaP384Sha512 => HashAlgo::Sha512,
		}
	}
}

/// The immutable configuration required to generate a signature block.
pub struct SignerConfig<'a> {
	pub private_key_der: &'a [u8],
	pub certificates_der: Vec<&'a [u8]>,
	pub signature_algorithm: SignatureAlgorithmId,
	pub min_sdk_version: u32,
	pub max_sdk_version: u32,
	pub proof_of_rotation_der: Option<&'a [u8]>,
}

/// Helper to unify signing based on algorithm matching.
fn sign_data(
	data: &[u8],
	algo: SignatureAlgorithmId,
	priv_key_der: &[u8],
) -> Result<Vec<u8>, SignatureBuildError> {
	use p256::ecdsa::SigningKey as P256SigningKey;
	use p384::ecdsa::SigningKey as P384SigningKey;
	use rsa::RsaPrivateKey;
	use rsa::pkcs8::DecodePrivateKey as RsaDecodePrivateKey;
	use rsa::rand_core::OsRng;
	use signature::{RandomizedSigner, SignatureEncoding, Signer};

	let invalid_key = |e: rsa::pkcs8::Error| SignatureBuildError::InvalidKeyMaterial(e.to_string());

	match algo {
		SignatureAlgorithmId::RsaPssSha256 => {
			let key = RsaPrivateKey::from_pkcs8_der(priv_key_der).map_err(invalid_key)?;
			Ok(rsa::pss::BlindedSigningKey::<Sha256>::new(key).sign_with_rng(&mut OsRng, data).to_vec())
		}
		SignatureAlgorithmId::RsaPssSha512 => {
			let key = RsaPrivateKey::from_pkcs8_der(priv_key_der).map_err(invalid_key)?;
			Ok(rsa::pss::BlindedSigningKey::<Sha512>::new(key).sign_with_rng(&mut OsRng, data).to_vec())
		}
		SignatureAlgorithmId::RsaPkcs1V15Sha256 => {
			let key = RsaPrivateKey::from_pkcs8_der(priv_key_der).map_err(invalid_key)?;
			Ok(rsa::pkcs1v15::SigningKey::<Sha256>::new(key).sign(data).to_vec())
		}
		SignatureAlgorithmId::RsaPkcs1V15Sha512 => {
			let key = RsaPrivateKey::from_pkcs8_der(priv_key_der).map_err(invalid_key)?;
			Ok(rsa::pkcs1v15::SigningKey::<Sha512>::new(key).sign(data).to_vec())
		}
		SignatureAlgorithmId::EcdsaP256Sha256 => {
			let key = P256SigningKey::from_pkcs8_der(priv_key_der).map_err(invalid_key)?;
			let sig: p256::ecdsa::Signature = key.sign(data);
			Ok(sig.to_vec())
		}
		SignatureAlgorithmId::EcdsaP384Sha512 => {
			let key = P384SigningKey::from_pkcs8_der(priv_key_der).map_err(invalid_key)?;
			let sig: p384::ecdsa::Signature = key.sign(data);
			Ok(sig.to_vec())
		}
		SignatureAlgorithmId::DsaSha256 => {
			Err(SignatureBuildError::SigningOperationFailed("DSA is deprecated and unsupported".into()))
		}
	}
}

/// Helper to zero-copy extract raw DER of the SPKI.
fn extract_spki(cert_der: &[u8]) -> Result<&[u8], SignatureBuildError> {
	let (_, cert) = x509_parser::parse_x509_certificate(cert_der)
		.map_err(|e| SignatureBuildError::InvalidKeyMaterial(e.to_string()))?;
	Ok(cert.tbs_certificate.subject_pki.raw)
}

#[inline]
fn encode_len_prefixed(data: &[u8]) -> Vec<u8> {
	let mut out = Vec::with_capacity(4 + data.len());
	out.extend_from_slice(&(data.len() as u32).to_le_bytes());
	out.extend_from_slice(data);
	out
}

fn generate_v2_payload(
	top_level_digest: &[u8],
	config: &SignerConfig,
) -> Result<Vec<u8>, SignatureBuildError> {
	let alg_id_bytes = (config.signature_algorithm as u32).to_le_bytes();

	// 1. Digests Sequence
	let mut digest_body = Vec::new();
	digest_body.extend_from_slice(&alg_id_bytes);
	digest_body.extend_from_slice(&encode_len_prefixed(top_level_digest));
	let digests_seq = encode_len_prefixed(&encode_len_prefixed(&digest_body));

	// 2. Certificates Sequence
	let mut certs_list = Vec::new();
	for cert in &config.certificates_der {
		certs_list.extend_from_slice(&encode_len_prefixed(cert));
	}
	let certs_seq = encode_len_prefixed(&certs_list);

	// 3. Additional Attributes Sequence (Empty for standard v2)
	let attrs_seq = encode_len_prefixed(&[]);

	// 4. Construct SignedData & Sign
	let mut signed_data = Vec::new();
	signed_data.extend_from_slice(&digests_seq);
	signed_data.extend_from_slice(&certs_seq);
	signed_data.extend_from_slice(&attrs_seq);

	let signature = sign_data(&signed_data, config.signature_algorithm, config.private_key_der)?;

	// 5. Signatures Sequence
	let mut sig_body = Vec::new();
	sig_body.extend_from_slice(&alg_id_bytes);
	sig_body.extend_from_slice(&encode_len_prefixed(&signature));
	let signatures_seq = encode_len_prefixed(&encode_len_prefixed(&sig_body));

	// 6. Public Key
	let first_cert = config
		.certificates_der
		.first()
		.ok_or_else(|| SignatureBuildError::InvalidKeyMaterial("No certificates provided".into()))?;
	let public_key_spki = extract_spki(first_cert)?;
	let public_key_prefixed = encode_len_prefixed(public_key_spki);

	// 7. Assemble final Signer block
	let mut signer_block = Vec::new();
	signer_block.extend_from_slice(&encode_len_prefixed(&signed_data));
	signer_block.extend_from_slice(&signatures_seq);
	signer_block.extend_from_slice(&public_key_prefixed);

	// 8. Return wrapped sequence of signers (v2_payload is a sequence of signer blocks)
	Ok(encode_len_prefixed(&encode_len_prefixed(&signer_block)))
}

pub fn generate_v3_payload(
	top_level_digest: &[u8],
	config: &SignerConfig,
) -> Result<Vec<u8>, SignatureBuildError> {
	let alg_id_bytes = (config.signature_algorithm as u32).to_le_bytes();

	// 1. Digests Sequence
	let mut digest_body = Vec::new();
	digest_body.extend_from_slice(&alg_id_bytes);
	digest_body.extend_from_slice(&encode_len_prefixed(top_level_digest));
	let digests_seq = encode_len_prefixed(&encode_len_prefixed(&digest_body));

	// 2. Certificates Sequence
	let mut certs_list = Vec::new();
	for cert in &config.certificates_der {
		certs_list.extend_from_slice(&encode_len_prefixed(cert));
	}
	let certs_seq = encode_len_prefixed(&certs_list);

	// 3. V3 Specific Attributes (Proof of Rotation, ID: 0x3ba06f8c)
	let mut attrs_list = Vec::new();
	if let Some(por) = config.proof_of_rotation_der {
		let mut attr_body = Vec::new();
		attr_body.extend_from_slice(&0x3ba06f8c_u32.to_le_bytes());
		attr_body.extend_from_slice(por);
		attrs_list.extend_from_slice(&encode_len_prefixed(&attr_body));
	}
	let attrs_seq = encode_len_prefixed(&attrs_list);

	// 4. Construct SignedData
	let mut signed_data = Vec::new();
	signed_data.extend_from_slice(&digests_seq);
	signed_data.extend_from_slice(&certs_seq);
	signed_data.extend_from_slice(&config.min_sdk_version.to_le_bytes());
	signed_data.extend_from_slice(&config.max_sdk_version.to_le_bytes());
	signed_data.extend_from_slice(&attrs_seq);

	// 5. Sign the Authenticated Data
	let signature = sign_data(&signed_data, config.signature_algorithm, config.private_key_der)?;

	// 6. Signatures Sequence
	let mut sig_body = Vec::new();
	sig_body.extend_from_slice(&alg_id_bytes);
	sig_body.extend_from_slice(&encode_len_prefixed(&signature));
	let signatures_seq = encode_len_prefixed(&encode_len_prefixed(&sig_body));

	// 7. Public Key
	let first_cert = config
		.certificates_der
		.first()
		.ok_or_else(|| SignatureBuildError::InvalidKeyMaterial("No certificates provided".into()))?;
	let public_key_spki = extract_spki(first_cert)?;
	let public_key_prefixed = encode_len_prefixed(public_key_spki);

	// 8. Assemble final Signer block
	let mut signer_block = Vec::new();
	signer_block.extend_from_slice(&encode_len_prefixed(&signed_data));

	// CRITICAL FIX: V3 requires unauthenticated SDK bounds in the outer Signer block
	signer_block.extend_from_slice(&config.min_sdk_version.to_le_bytes());
	signer_block.extend_from_slice(&config.max_sdk_version.to_le_bytes());

	signer_block.extend_from_slice(&signatures_seq);
	signer_block.extend_from_slice(&public_key_prefixed);

	// 9. Return wrapped sequence of signers
	Ok(encode_len_prefixed(&encode_len_prefixed(&signer_block)))
}

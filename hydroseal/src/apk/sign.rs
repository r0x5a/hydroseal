use std::io::Write;

use byteorder::{LE, WriteBytesExt};

use super::SignatureBuildError;
use crate::sign::SignKey;

pub const V2_BLOCK_ID: u32 = 0x7109871a;
pub const V3_BLOCK_ID: u32 = 0xf05368c0;
pub const PADDING_BLOCK_ID: u32 = 0x42726577;
pub const SIGNING_BLOCK_MAGIC: &[u8; 16] = b"APK Sig Block 42";

pub fn gen_signing_block(
	signer_config: &SignerConfig,
	top_level_digest: &[u8],
	target_block_size: Option<u64>,
) -> Result<Vec<u8>, SignatureBuildError> {
	let v2_payload = generate_v2_payload(top_level_digest, signer_config)?;
	let v3_payload = generate_v3_payload(top_level_digest, signer_config)?;

	let pairs = vec![(V2_BLOCK_ID, v2_payload), (V3_BLOCK_ID, v3_payload)];
	assemble_signing_block(pairs, target_block_size)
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

impl SignKey {
	fn apk_signature_algorithm_id(&self) -> u32 {
		match self {
			SignKey::RsaSha256(_) => 0x0103,
			SignKey::RsaSha512(_) => 0x0104,
			SignKey::EcdsaP256(_) => 0x0201,
			SignKey::EcdsaP384(_) => 0x0202,
		}
	}
}

/// The immutable configuration required to generate a signature block.
pub struct SignerConfig<'a> {
	pub sign_key: &'a SignKey,
	pub certificates_der: Vec<&'a [u8]>,
	pub min_sdk_version: u32,
	pub max_sdk_version: u32,
	pub proof_of_rotation_der: Option<&'a [u8]>,
}

#[inline]
fn sign_data(data: &[u8], key: &SignKey) -> Result<Vec<u8>, SignatureBuildError> {
	key.sign(data).map_err(|e| SignatureBuildError::SigningOperationFailed(e.to_string()))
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

fn build_digests_seq(top_level_digest: &[u8], alg_id_bytes: &[u8; 4]) -> Vec<u8> {
	let mut digest_body = Vec::new();
	digest_body.extend_from_slice(alg_id_bytes);
	digest_body.extend_from_slice(&encode_len_prefixed(top_level_digest));
	encode_len_prefixed(&encode_len_prefixed(&digest_body))
}

fn build_certs_seq(certificates_der: &[&[u8]]) -> Vec<u8> {
	let mut certs_list = Vec::new();
	for cert in certificates_der {
		certs_list.extend_from_slice(&encode_len_prefixed(cert));
	}
	encode_len_prefixed(&certs_list)
}

fn build_signatures_seq(signature: &[u8], alg_id_bytes: &[u8; 4]) -> Vec<u8> {
	let mut sig_body = Vec::new();
	sig_body.extend_from_slice(alg_id_bytes);
	sig_body.extend_from_slice(&encode_len_prefixed(signature));
	encode_len_prefixed(&encode_len_prefixed(&sig_body))
}

fn build_public_key_prefixed(config: &SignerConfig) -> Result<Vec<u8>, SignatureBuildError> {
	let first_cert = config
		.certificates_der
		.first()
		.ok_or_else(|| SignatureBuildError::InvalidKeyMaterial("No certificates provided".into()))?;
	let public_key_spki = extract_spki(first_cert)?;
	Ok(encode_len_prefixed(public_key_spki))
}

fn concat_slices(parts: &[&[u8]]) -> Vec<u8> {
	let total_len: usize = parts.iter().map(|part| part.len()).sum();
	let mut out = Vec::with_capacity(total_len);
	for part in parts {
		out.extend_from_slice(part);
	}
	out
}

fn build_signer_payload(
	signed_data: &[u8],
	outer_sdk_bounds: Option<(u32, u32)>,
	signatures_seq: &[u8],
	public_key_prefixed: &[u8],
) -> Vec<u8> {
	let mut signer_block = Vec::new();
	signer_block.extend_from_slice(&encode_len_prefixed(signed_data));

	if let Some((min_sdk, max_sdk)) = outer_sdk_bounds {
		signer_block.extend_from_slice(&min_sdk.to_le_bytes());
		signer_block.extend_from_slice(&max_sdk.to_le_bytes());
	}

	signer_block.extend_from_slice(signatures_seq);
	signer_block.extend_from_slice(public_key_prefixed);

	encode_len_prefixed(&encode_len_prefixed(&signer_block))
}

fn generate_v2_payload(
	top_level_digest: &[u8],
	config: &SignerConfig,
) -> Result<Vec<u8>, SignatureBuildError> {
	let alg_id_bytes = config.sign_key.apk_signature_algorithm_id().to_le_bytes();

	let digests_seq = build_digests_seq(top_level_digest, &alg_id_bytes);
	let certs_seq = build_certs_seq(&config.certificates_der);

	// 3. Additional Attributes Sequence (Empty for standard v2)
	let attrs_seq = encode_len_prefixed(&[]);

	// 4. Construct SignedData & Sign
	let signed_data = concat_slices(&[&digests_seq, &certs_seq, &attrs_seq]);

	let signature = sign_data(&signed_data, config.sign_key)?;
	let signatures_seq = build_signatures_seq(&signature, &alg_id_bytes);
	let public_key_prefixed = build_public_key_prefixed(config)?;

	Ok(build_signer_payload(
		&signed_data,
		None,
		&signatures_seq,
		&public_key_prefixed,
	))
}

fn generate_v3_payload(
	top_level_digest: &[u8],
	config: &SignerConfig,
) -> Result<Vec<u8>, SignatureBuildError> {
	let alg_id_bytes = config.sign_key.apk_signature_algorithm_id().to_le_bytes();
	let digests_seq = build_digests_seq(top_level_digest, &alg_id_bytes);
	let certs_seq = build_certs_seq(&config.certificates_der);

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
	let min_sdk_bytes = config.min_sdk_version.to_le_bytes();
	let max_sdk_bytes = config.max_sdk_version.to_le_bytes();
	let signed_data = concat_slices(&[
		&digests_seq,
		&certs_seq,
		&min_sdk_bytes,
		&max_sdk_bytes,
		&attrs_seq,
	]);

	// 5. Sign the Authenticated Data
	let signature = sign_data(&signed_data, config.sign_key)?;
	let signatures_seq = build_signatures_seq(&signature, &alg_id_bytes);
	let public_key_prefixed = build_public_key_prefixed(config)?;

	Ok(build_signer_payload(
		&signed_data,
		Some((config.min_sdk_version, config.max_sdk_version)),
		&signatures_seq,
		&public_key_prefixed,
	))
}

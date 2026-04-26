use const_oid::ObjectIdentifier as Oid;
use p256::ecdsa::SigningKey as P256SigningKey;
use p384::ecdsa::SigningKey as P384SigningKey;
use rsa::pkcs1v15::SigningKey as RsaSigningKey;
use rsa::pkcs8::DecodePrivateKey;
use sha2::{Digest, Sha256, Sha512};
use signature::{SignatureEncoding, Signer, hazmat::PrehashSigner};
use thiserror::Error;
use x509_cert::{Certificate, der::Decode};

use crate::HashAlgo;

pub struct OidRegistry;

impl OidRegistry {
	pub const RSA_ENCRYPTION: Oid = Oid::new_unwrap("1.2.840.113549.1.1.1");
	pub const EC_PUBLIC_KEY: Oid = Oid::new_unwrap("1.2.840.10045.2.1");

	pub const SECP256R1: Oid = Oid::new_unwrap("1.2.840.10045.3.1.7");
	pub const SECP384R1: Oid = Oid::new_unwrap("1.3.132.0.34");

	pub const SHA256_WITH_RSA: Oid = Oid::new_unwrap("1.2.840.113549.1.1.11");
	pub const SHA512_WITH_RSA: Oid = Oid::new_unwrap("1.2.840.113549.1.1.13");
}

#[derive(Debug, Error)]
pub enum KeyParseError {
	#[error("DER parsing error: {0}")]
	Der(#[from] x509_cert::der::Error),

	#[error("PKCS8 decoding error: {0}")]
	Pkcs8(#[from] rsa::pkcs8::Error),

	#[error("Unsupported public key algorithm OID: {0}")]
	UnsupportedPublicKeyAlgorithm(String),

	#[error("Missing EC parameters in certificate")]
	MissingEcParameters,
}

#[derive(Debug, Clone)]
pub enum SignKey {
	RsaSha256(RsaSigningKey<Sha256>),
	RsaSha512(RsaSigningKey<Sha512>),
	EcdsaP256(P256SigningKey),
	EcdsaP384(P384SigningKey),
}

impl SignKey {
	pub fn from_der(cert: &[u8], key: &[u8]) -> Result<Self, KeyParseError> {
		let cert = Certificate::from_der(cert)?;
		let spki = &cert.tbs_certificate.subject_public_key_info;

		match spki.algorithm.oid {
			OidRegistry::RSA_ENCRYPTION => match cert.signature_algorithm.oid {
				// heuristically determine the hash algorithm from the signature OID in the certificate
				OidRegistry::SHA256_WITH_RSA => Ok(Self::RsaSha256(RsaSigningKey::from_pkcs8_der(key)?)),
				OidRegistry::SHA512_WITH_RSA => Ok(Self::RsaSha512(RsaSigningKey::from_pkcs8_der(key)?)),
				oid => Err(KeyParseError::UnsupportedPublicKeyAlgorithm(oid.to_string())),
			},
			OidRegistry::EC_PUBLIC_KEY => {
				let params =
					spki.algorithm.parameters.as_ref().ok_or(KeyParseError::MissingEcParameters)?;

				match params.decode_as::<Oid>()? {
					OidRegistry::SECP256R1 => Ok(Self::EcdsaP256(P256SigningKey::from_pkcs8_der(key)?)),
					OidRegistry::SECP384R1 => Ok(Self::EcdsaP384(P384SigningKey::from_pkcs8_der(key)?)),
					oid => Err(KeyParseError::UnsupportedPublicKeyAlgorithm(oid.to_string())),
				}
			}
			_ => Err(KeyParseError::UnsupportedPublicKeyAlgorithm(spki.algorithm.oid.to_string())),
		}
	}

	pub fn sign(&self, data: &[u8]) -> Result<Vec<u8>, signature::Error> {
		match self {
			Self::RsaSha256(key) => Ok(key.sign(data).to_vec()),
			Self::RsaSha512(key) => Ok(key.sign(data).to_vec()),
			Self::EcdsaP256(key) => {
				let digest = Sha256::digest(data);
				let sig: p256::ecdsa::Signature = key.sign_prehash(&digest)?;
				Ok(sig.to_der().as_bytes().to_vec())
			}
			Self::EcdsaP384(key) => {
				let digest = Sha512::digest(data);
				let sig: p384::ecdsa::Signature = key.sign_prehash(&digest)?;
				Ok(sig.to_der().as_bytes().to_vec())
			}
		}
	}

	pub fn hash_algo(&self) -> HashAlgo {
		match self {
			SignKey::RsaSha256(_) | SignKey::EcdsaP256(_) => HashAlgo::Sha256,
			SignKey::RsaSha512(_) | SignKey::EcdsaP384(_) => HashAlgo::Sha512,
		}
	}
}

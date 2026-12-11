use crate::{agent::EnvelopeContent, export::Principal, Identity, Signature};

#[cfg(feature = "pem")]
use crate::identity::error::PemError;

use ic_ed25519::PrivateKey;

use std::fmt;

use super::Delegation;

/// A cryptographic identity which signs using an Ed25519 key pair.
///
/// The caller will be represented via [`Principal::self_authenticating`], which contains the SHA-224 hash of the public key.
pub struct BasicIdentity {
    private_key: KeyCompat,
    der_encoded_public_key: Vec<u8>,
}

impl fmt::Debug for BasicIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BasicIdentity")
            .field("der_encoded_public_key", &self.der_encoded_public_key)
            .finish_non_exhaustive()
    }
}

impl BasicIdentity {
    /// Create a `BasicIdentity` from reading a PEM file at the path.
    #[cfg(feature = "pem")]
    pub fn from_pem_file<P: AsRef<std::path::Path>>(file_path: P) -> Result<Self, PemError> {
        Self::from_pem(std::fs::read(file_path)?)
    }

    /// Create a `BasicIdentity` from reading a PEM File from a Reader.
    #[cfg(feature = "pem")]
    pub fn from_pem<B: AsRef<[u8]>>(pem_contents: B) -> Result<Self, PemError> {
        use pkcs8::der::{asn1::OctetString, Decode, ErrorKind, SliceReader, Tag, TagNumber};
        use pkcs8::PrivateKeyInfoRef as PrivateKeyInfo;

        let bytes = pem_contents.as_ref();
        let pem = pem::parse(bytes)?;
        let pki_res = PrivateKeyInfo::decode(&mut SliceReader::new(pem.contents())?);
        let mut truncated;
        let pki = match pki_res {
            Ok(pki) => pki,
            Err(e) => {
                if e.kind()
                    == (ErrorKind::Noncanonical {
                        tag: Tag::ContextSpecific {
                            constructed: true,
                            number: TagNumber(1),
                        },
                    })
                {
                    // Very old versions of dfx generated nonconforming containers. They can only be imported if the extra data is removed.
                    truncated = pem.into_contents();
                    if truncated[48..52] != *b"\xA1\x23\x03\x21" {
                        return Err(e.into());
                    }
                    // hatchet surgery
                    truncated.truncate(48);
                    truncated[1] = 46;
                    truncated[4] = 0;
                    PrivateKeyInfo::decode(&mut SliceReader::new(&truncated)?).map_err(|_| e)?
                } else {
                    return Err(e.into());
                }
            }
        };
        let decoded_key = OctetString::from_der(pki.private_key.as_bytes())?; // ed25519 uses an octet string within another octet string
        let key_len = decoded_key.as_bytes().len();
        if key_len != 32 {
            Err(PemError::InvalidPrivateKey(format!(
                "Ed25519 expects a 32 octets private key, but got {key_len} octets",
            )))
        } else {
            let raw_key: [u8; 32] = decoded_key.as_bytes().try_into().unwrap();
            Ok(Self::from_raw_key(&raw_key))
        }
    }

    /// Create a `BasicIdentity` from a raw 32-byte private key as described in RFC 8032 5.1.5.
    pub fn from_raw_key(key: &[u8; 32]) -> Self {
        let private_key = PrivateKey::deserialize_raw_32(key);
        let public_key = private_key.public_key();
        let der_encoded_public_key = public_key.serialize_rfc8410_der();
        Self {
            private_key: KeyCompat::Standard(private_key),
            der_encoded_public_key,
        }
    }

    /// Create a `BasicIdentity` from a `SigningKey` from `ed25519-consensus`.
    ///
    /// # Note
    ///
    /// This constructor is kept for backwards compatibility.
    /// The signing won't use `ed25519-consensus` anymore.
    #[deprecated(since = "0.41.0", note = "use BasicIdentity::from_raw_key instead")]
    pub fn from_signing_key(key: ed25519_consensus::SigningKey) -> Self {
        let raw_key = key.to_bytes();
        Self::from_raw_key(&raw_key)
    }

    /// Create a `BasicIdentity` from an `Ed25519KeyPair` from `ring`.
    #[cfg(feature = "ring")]
    pub fn from_key_pair(key_pair: ring::signature::Ed25519KeyPair) -> Self {
        use ic_ed25519::PublicKey;
        use ring::signature::KeyPair;
        let raw_public_key = key_pair.public_key().as_ref().to_vec();
        // Unwrap safe: we trust that the public key is valid, as it comes from a valid key pair.
        let public_key = PublicKey::deserialize_raw(&raw_public_key).unwrap();
        let der_encoded_public_key = public_key.serialize_rfc8410_der();
        Self {
            private_key: KeyCompat::Ring(key_pair),
            der_encoded_public_key,
        }
    }
}

enum KeyCompat {
    /// ic_ed25519::PrivateKey
    Standard(PrivateKey),
    #[cfg(feature = "ring")]
    Ring(ring::signature::Ed25519KeyPair),
}

impl KeyCompat {
    fn sign(&self, payload: &[u8]) -> Vec<u8> {
        match self {
            Self::Standard(k) => k.sign_message(payload).to_vec(),
            #[cfg(feature = "ring")]
            Self::Ring(k) => k.sign(payload).as_ref().to_vec(),
        }
    }
}

impl Identity for BasicIdentity {
    fn sender(&self) -> Result<Principal, String> {
        Ok(Principal::self_authenticating(&self.der_encoded_public_key))
    }

    fn public_key(&self) -> Option<Vec<u8>> {
        Some(self.der_encoded_public_key.clone())
    }

    fn sign(&self, content: &EnvelopeContent) -> Result<Signature, String> {
        self.sign_arbitrary(&content.to_request_id().signable())
    }

    fn sign_delegation(&self, content: &Delegation) -> Result<Signature, String> {
        self.sign_arbitrary(&content.signable())
    }

    fn sign_arbitrary(&self, content: &[u8]) -> Result<Signature, String> {
        let signature = self.private_key.sign(content);
        Ok(Signature {
            signature: Some(signature),
            public_key: self.public_key(),
            delegations: None,
        })
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use candid::Encode;

    // An RFC 8410 DER-encoded Ed25519 public key is this prefix followed by the raw key.
    const DER_PREFIX: &str = "302a300506032b6570032100";

    // TEST 1 to TEST 3 of RFC 8032, section 7.1: secret key, public key, message and
    // signature, each followed by the principal of the DER-encoded public key.
    const RFC8032_TEST_VECTORS: [(&str, &str, &str, &str, &str); 3] = [
        (
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            "",
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
            "e73il-iz5tp-nkgt7-idxyw-ngkah-47bpv-qdase-pzde6-g6vwc-a3eql-jae",
        ),
        (
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            "72",
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
            "h5ag3-gxvkr-a3wjw-wfhg4-ysa3d-z56v7-i26nf-2qscz-k2vmc-6yvhj-bqe",
        ),
        (
            "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
            "af82",
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
            "7aqep-svv4x-5rv7s-n2acu-s7itm-qaxex-ajg5k-tbfaw-4hewh-rbzkl-bqe",
        ),
    ];

    // IDENTITY_FILE was generated with the following command:
    // > openssl genpkey -algorithm ed25519 -out identity.pem
    #[cfg(feature = "pem")]
    const IDENTITY_FILE: &str = "-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIDkP5lDhlXWl9pyCgxQKXcDvNBZRU1o3mC4gEk33LZHw
-----END PRIVATE KEY-----
";

    // The same key as IDENTITY_FILE, as PKCS#8 v2 (RFC 5958), which also holds the public key.
    #[cfg(feature = "pem")]
    const IDENTITY_FILE_PKCS8_V2: &str = "-----BEGIN PRIVATE KEY-----
MFECAQEwBQYDK2VwBCIEIDkP5lDhlXWl9pyCgxQKXcDvNBZRU1o3mC4gEk33LZHw
gSEAT/DHQpfTtW/f4vq6Dmn4VDCCgCOaf0605qB7Aua47YI=
-----END PRIVATE KEY-----
";

    // The same key as IDENTITY_FILE, in the nonconforming PKCS#8 v2 container that very old
    // versions of dfx generated, with an explicitly tagged public key.
    #[cfg(feature = "pem")]
    const IDENTITY_FILE_LEGACY_DFX: &str = "-----BEGIN PRIVATE KEY-----
MFMCAQEwBQYDK2VwBCIEIDkP5lDhlXWl9pyCgxQKXcDvNBZRU1o3mC4gEk33LZHw
oSMDIQBP8MdCl9O1b9/i+roOafhUMIKAI5p/TrTmoHsC5rjtgg==
-----END PRIVATE KEY-----
";

    // The raw private key in IDENTITY_FILE:
    // > openssl pkey -in identity.pem -outform DER | tail -c 32 | xxd -p -c 32
    const PRIVATE_KEY: &str = "390fe650e19575a5f69c8283140a5dc0ef341651535a37982e20124df72d91f0";

    // DER_ENCODED_PUBLIC_KEY was generated with the following command:
    // > openssl pkey -in identity.pem -pubout -outform DER | xxd -p -c 44
    const DER_ENCODED_PUBLIC_KEY: &str =
        "302a300506032b65700321004ff0c74297d3b56fdfe2faba0e69f854308280239a7f4eb4e6a07b02e6b8ed82";

    // The self-authenticating principal of DER_ENCODED_PUBLIC_KEY.
    const PRINCIPAL: &str = "zngzh-fwyej-hiswe-r5wif-ge43p-x4avv-rauwb-ocxyr-gcatj-wdob3-sqe";

    const MESSAGE: &[u8] = b"BasicIdentity test message";

    // MESSAGE_SIGNATURE was generated with the following commands:
    // > printf 'BasicIdentity test message' > message.bin
    // > openssl pkeyutl -sign -inkey identity.pem -rawin -in message.bin | xxd -p -c 64
    const MESSAGE_SIGNATURE: &str = "f06aa0d00d1682c89a28dd5f3d9f3936f1088882ba06f1957aaf6e365862caca98cd44c8f8f015f407579832ce762ef590fc379d48983b64e2dfed6c89ee820c";

    // The signature of `greet_call`. OpenSSL makes the same signature of its signable bytes,
    // `\x0Aic-request` followed by its request ID, the same way as MESSAGE_SIGNATURE.
    const CALL_SIGNATURE: &str = "048caaf13dd4dc03e0088c6e257e991823b3a0db268492676d81a2b7e13fc772ee4b8bd10f6ae92062b46069642bae8f78ad71d977d0ca9eeb974f3e7c1fea07";

    fn private_key() -> [u8; 32] {
        hex::decode(PRIVATE_KEY).unwrap().try_into().unwrap()
    }

    fn greet_call(sender: Principal) -> EnvelopeContent {
        EnvelopeContent::Call {
            nonce: None,
            ingress_expiry: 0,
            sender,
            canister_id: "bkyz2-fmaaa-aaaaa-qaaaq-cai".parse().unwrap(),
            method_name: "greet".to_string(),
            arg: Encode!(&"world").unwrap(),
            sender_info: None,
        }
    }

    /// Asserts that `identity` holds the key of IDENTITY_FILE: the same public key, principal
    /// and signatures.
    fn assert_identity_file_key(identity: &BasicIdentity) {
        assert_eq!(
            hex::encode(identity.public_key().unwrap()),
            DER_ENCODED_PUBLIC_KEY
        );
        assert_eq!(identity.sender().unwrap().to_text(), PRINCIPAL);

        let signature = identity.sign_arbitrary(MESSAGE).unwrap();
        assert_eq!(hex::encode(signature.signature.unwrap()), MESSAGE_SIGNATURE);
        assert_eq!(
            hex::encode(signature.public_key.unwrap()),
            DER_ENCODED_PUBLIC_KEY
        );
        assert!(signature.delegations.is_none());

        let signature = identity
            .sign(&greet_call(identity.sender().unwrap()))
            .unwrap();
        assert_eq!(hex::encode(signature.signature.unwrap()), CALL_SIGNATURE);
    }

    #[test]
    fn test_ed25519_from_raw_key() {
        assert_identity_file_key(&BasicIdentity::from_raw_key(&private_key()));
    }

    #[test]
    fn test_ed25519_rfc8032_test_vectors() {
        for (secret_key, public_key, message, signature, principal) in RFC8032_TEST_VECTORS {
            let secret_key = hex::decode(secret_key).unwrap().try_into().unwrap();
            let identity = BasicIdentity::from_raw_key(&secret_key);
            assert_eq!(
                hex::encode(identity.public_key().unwrap()),
                format!("{DER_PREFIX}{public_key}")
            );
            assert_eq!(identity.sender().unwrap().to_text(), principal);
            let actual = identity
                .sign_arbitrary(&hex::decode(message).unwrap())
                .unwrap();
            assert_eq!(hex::encode(actual.signature.unwrap()), signature);
        }
    }

    #[test]
    #[allow(deprecated)]
    fn test_ed25519_from_signing_key() {
        let key = ed25519_consensus::SigningKey::from(private_key());
        assert_identity_file_key(&BasicIdentity::from_signing_key(key));
    }

    #[cfg(feature = "ring")]
    #[test]
    fn test_ed25519_from_key_pair() {
        let key_pair =
            ring::signature::Ed25519KeyPair::from_seed_unchecked(&private_key()).unwrap();
        assert_identity_file_key(&BasicIdentity::from_key_pair(key_pair));
    }

    #[cfg(feature = "pem")]
    #[test]
    fn test_ed25519_from_pem() {
        assert_identity_file_key(&BasicIdentity::from_pem(IDENTITY_FILE).unwrap());
    }

    #[cfg(feature = "pem")]
    #[test]
    fn test_ed25519_from_pem_pkcs8_v2() {
        assert_identity_file_key(&BasicIdentity::from_pem(IDENTITY_FILE_PKCS8_V2).unwrap());
    }

    #[cfg(feature = "pem")]
    #[test]
    fn test_ed25519_from_pem_legacy_dfx() {
        assert_identity_file_key(&BasicIdentity::from_pem(IDENTITY_FILE_LEGACY_DFX).unwrap());
    }

    #[cfg(feature = "pem")]
    #[test]
    fn test_ed25519_from_pem_errors() {
        fn pem_error(contents: &str) -> PemError {
            BasicIdentity::from_pem(contents).unwrap_err()
        }

        let err = pem_error("not a PEM file");
        assert!(
            matches!(err, PemError::PemError(pem::PemError::MalformedFraming)),
            "{err:?}"
        );
        assert_eq!(
            err.to_string(),
            "An error occurred while reading the file: malformedframing"
        );

        let err = pem_error("-----BEGIN PRIVATE KEY-----\n!!!!\n-----END PRIVATE KEY-----\n");
        assert!(
            matches!(err, PemError::PemError(pem::PemError::InvalidData(_))),
            "{err:?}"
        );
        assert_eq!(
            err.to_string(),
            "An error occurred while reading the file: invalid data: Invalid symbol 33, offset 0."
        );

        let err = pem_error("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n");
        assert!(matches!(err, PemError::DerError(_)), "{err:?}");
        assert_eq!(
            err.to_string(),
            "An error occurred while reading the file: unknown/unsupported ASN.1 DER tag: 0x00 at DER byte 1"
        );

        // IDENTITY_FILE with the last byte of the private key cut off, and with a zero byte
        // appended to it.
        let err = pem_error(
            "-----BEGIN PRIVATE KEY-----
MC0CAQAwBQYDK2VwBCEEHzkP5lDhlXWl9pyCgxQKXcDvNBZRU1o3mC4gEk33LZE=
-----END PRIVATE KEY-----
",
        );
        assert!(matches!(err, PemError::InvalidPrivateKey(_)), "{err:?}");
        assert_eq!(
            err.to_string(),
            "Invalid private key: Ed25519 expects a 32 octets private key, but got 31 octets"
        );
        let err = pem_error(
            "-----BEGIN PRIVATE KEY-----
MC8CAQAwBQYDK2VwBCMEITkP5lDhlXWl9pyCgxQKXcDvNBZRU1o3mC4gEk33LZHw
AA==
-----END PRIVATE KEY-----
",
        );
        assert!(matches!(err, PemError::InvalidPrivateKey(_)), "{err:?}");
        assert_eq!(
            err.to_string(),
            "Invalid private key: Ed25519 expects a 32 octets private key, but got 33 octets"
        );

        // IDENTITY_FILE_LEGACY_DFX with an OCTET STRING instead of a BIT STRING in the
        // explicitly tagged public key, which the legacy fallback doesn't accept.
        let err = pem_error(
            "-----BEGIN PRIVATE KEY-----
MFMCAQEwBQYDK2VwBCIEIDkP5lDhlXWl9pyCgxQKXcDvNBZRU1o3mC4gEk33LZHw
oSMEIQBP8MdCl9O1b9/i+roOafhUMIKAI5p/TrTmoHsC5rjtgg==
-----END PRIVATE KEY-----
",
        );
        assert!(matches!(err, PemError::DerError(_)), "{err:?}");
        assert_eq!(
            err.to_string(),
            "An error occurred while reading the file: ASN.1 CONTEXT-SPECIFIC [1] (constructed) not canonically encoded as DER at DER byte 50"
        );

        // The secp256k1 key of the secp256k1 identity tests, as PKCS#8 and as SEC1.
        let err = pem_error(
            "-----BEGIN PRIVATE KEY-----
MIGEAgEAMBAGByqGSM49AgEGBSuBBAAKBG0wawIBAQQgCDLudkRxUeRDhnUp2pvL
xLDICLIoNCa1sQdMgz5Y14GhRANCAASA7zusnWjPN0y8nJlD4YAEOpTEYu+CcCdO
VwidXc26G4+/g7dUbMwbN4E3d3bpxHEP31M+2by6jY67MqFKKroR
-----END PRIVATE KEY-----
",
        );
        assert!(matches!(err, PemError::DerError(_)), "{err:?}");
        assert_eq!(
            err.to_string(),
            "An error occurred while reading the file: unexpected ASN.1 DER tag: expected OCTET STRING, got SEQUENCE"
        );
        let err = pem_error(
            "-----BEGIN EC PRIVATE KEY-----
MHQCAQEEIAgy7nZEcVHkQ4Z1Kdqby8SwyAiyKDQmtbEHTIM+WNeBoAcGBSuBBAAK
oUQDQgAEgO87rJ1ozzdMvJyZQ+GABDqUxGLvgnAnTlcInV3NuhuPv4O3VGzMGzeB
N3d26cRxD99TPtm8uo2OuzKhSiq6EQ==
-----END EC PRIVATE KEY-----
",
        );
        assert!(matches!(err, PemError::DerError(_)), "{err:?}");
        assert_eq!(
            err.to_string(),
            "An error occurred while reading the file: unexpected ASN.1 DER tag: expected SEQUENCE, got OCTET STRING"
        );
    }
}
